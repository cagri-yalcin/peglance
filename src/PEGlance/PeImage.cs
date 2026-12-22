using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace PEGlance;

/// <summary>The file is not a PE image, or is cut short where it matters.</summary>
public sealed class PeFormatException(string message) : Exception(message);

public sealed record Section(
    string Name, uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, uint Characteristics, double Entropy)
{
    public bool Executable => (Characteristics & 0x2000_0000) != 0;
    public bool Writable => (Characteristics & 0x8000_0000) != 0;
    public bool Contains(uint rva) => rva >= VirtualAddress && rva - VirtualAddress < Math.Max(VirtualSize, RawSize);
}

public sealed record Import(string Library, string? Name, int? Ordinal);

/// <summary>
/// Reads the headers of a Windows executable without running it.
/// Every offset in the file is chosen by whoever made it, so every read goes
/// through <see cref="Slice"/>, which checks bounds, and every loop has a limit.
/// </summary>
public sealed class PeImage
{
    private const int MaxImports = 100_000;
    private const int MaxNameCharacters = 16 << 20;
    private const int MaxOverlap = 16;
    private readonly byte[] _data;

    public ushort Machine { get; }
    public bool Is64Bit { get; }
    public bool IsDll { get; }
    public uint Timestamp { get; }
    public ushort FileCharacteristics { get; }
    public ushort DllCharacteristics { get; }
    public ushort Subsystem { get; }
    public uint EntryPoint { get; }
    public uint SizeOfHeaders { get; }
    public uint StoredChecksum { get; }
    public IReadOnlyList<Section> Sections { get; }
    public IReadOnlyList<Import> Imports { get; }
    public bool ImportsComplete { get; private set; } = true;
    public bool IsDotNet { get; }
    public bool IsILOnly { get; }
    public bool GuardCfInstrumented { get; }
    public bool HasSafeSehTable { get; }
    public bool CetCompatible { get; private set; }
    public bool ReproducibleBuild { get; private set; }
    public bool HasTlsCallbacks { get; }
    public string? PdbPath { get; private set; }
    public (uint Offset, uint Size) CertificateTable { get; }
    public (uint Rva, uint Size) RelocationDirectory { get; }
    internal int ChecksumOffset { get; }
    internal int? SecurityDirectoryOffset { get; }

    public ReadOnlySpan<byte> Data => _data;

    public PeImage(byte[] data)
    {
        _data = data;
        if (data.Length < 64 || data[0] != 'M' || data[1] != 'Z') throw new PeFormatException("not a Windows executable (no MZ header)");
        uint pe = U32(0x3c);
        if (!Has(pe, 24) || U32(pe) != 0x0000_4550) throw new PeFormatException("no PE header (a DOS program, or a damaged file)");

        Machine = U16(pe + 4);
        int sectionCount = U16(pe + 6);
        Timestamp = U32(pe + 8);
        uint optionalSize = U16(pe + 20);
        FileCharacteristics = U16(pe + 22);
        IsDll = (FileCharacteristics & 0x2000) != 0;

        uint opt = pe + 24;
        ushort magic = Has(opt, 2) ? U16(opt) : (ushort)0;
        Is64Bit = magic switch
        {
            0x10b => false,
            0x20b => true,
            _ => throw new PeFormatException("the optional header is missing or unknown"),
        };
        uint directories = opt + (Is64Bit ? 112u : 96u);
        if (!Has(opt, directories - opt)) throw new PeFormatException("the optional header is cut short");
        EntryPoint = U32(opt + 16);
        SizeOfHeaders = U32(opt + 60);
        ChecksumOffset = (int)opt + 64;
        StoredChecksum = U32(opt + 64);
        Subsystem = U16(opt + 68);
        DllCharacteristics = U16(opt + 70);
        uint directoryCount = Math.Min(16, U32(directories - 4));

        (uint Rva, uint Size) Directory(uint index)
        {
            uint at = directories + index * 8;
            return index < directoryCount && Has(at, 8) ? (U32(at), U32(at + 4)) : (0, 0);
        }

        var sections = new List<Section>();
        uint table = opt + optionalSize;
        long measured = 0;
        for (uint i = 0; i < sectionCount; i++)
        {
            uint at = table + i * 40;
            if (!Has(at, 40)) throw new PeFormatException("the section table is cut short");
            uint rawSize = U32(at + 16), rawOffset = U32(at + 20);
            // 65,535 sections that all cover the whole file would take hours to measure.
            var content = Available(rawOffset, rawSize);
            if ((measured += content.Length) > (long)MaxOverlap * data.Length) throw new PeFormatException("the sections overlap many times over");
            sections.Add(new Section(
                Encoding.Latin1.GetString(Slice(at, 8)).TrimEnd('\0'),
                U32(at + 12), U32(at + 8), rawOffset, rawSize, U32(at + 36),
                Entropy(content)));
        }
        Sections = sections;

        SecurityDirectoryOffset = directoryCount > 4 && Has(directories + 32, 8) ? (int)directories + 32 : null;
        CertificateTable = Directory(4); // the one directory that holds a file offset, not an address
        RelocationDirectory = Directory(5);
        Imports = ReadImports(Directory(1).Rva);
        (IsDotNet, IsILOnly) = ReadClrHeader(Directory(14));
        (GuardCfInstrumented, HasSafeSehTable) = ReadLoadConfig(Directory(10));
        HasTlsCallbacks = ReadTls(Directory(9));
        ReadDebug(Directory(6));
    }

    // ------------------------------------------------------------- safe reads

    private bool Has(ulong offset, ulong count) => offset + count <= (ulong)_data.Length;

    private ReadOnlySpan<byte> Slice(uint offset, uint count) =>
        Has(offset, count) ? _data.AsSpan((int)offset, (int)count) : throw new PeFormatException($"the file ends before offset 0x{offset:x}");

    /// <summary>As much of a range as the file really has.</summary>
    private ReadOnlySpan<byte> Available(uint offset, uint count) =>
        offset >= _data.Length ? [] : _data.AsSpan((int)offset, (int)Math.Min(count, _data.Length - offset));

    private ushort U16(uint offset) => BinaryPrimitives.ReadUInt16LittleEndian(Slice(offset, 2));
    private uint U32(uint offset) => BinaryPrimitives.ReadUInt32LittleEndian(Slice(offset, 4));
    private ulong U64(uint offset) => BinaryPrimitives.ReadUInt64LittleEndian(Slice(offset, 8));

    /// <summary>Address in memory to offset in the file; null when nothing in the file backs it.</summary>
    private uint? ToOffset(uint rva)
    {
        foreach (var s in Sections)
        {
            if (rva < s.VirtualAddress || rva - s.VirtualAddress >= s.RawSize) continue;
            ulong offset = (ulong)(s.RawOffset & ~0x1ffu) + (rva - s.VirtualAddress);
            return offset < (ulong)_data.Length ? (uint)offset : null;
        }
        return rva < SizeOfHeaders && rva < _data.Length ? rva : null;
    }

    private string? Text(uint rva, int max)
    {
        if (ToOffset(rva) is not { } offset) return null;
        var span = Available(offset, (uint)max);
        int end = span.IndexOf((byte)0);
        return end < 0 ? null : Encoding.Latin1.GetString(span[..end]);
    }

    // ------------------------------------------------------------ directories

    private List<Import> ReadImports(uint rva)
    {
        var found = new List<Import>();
        if (rva == 0) return found;
        if (ToOffset(rva) is not { } at)
        {
            ImportsComplete = false;
            return found;
        }
        uint width = Is64Bit ? 8u : 4u;
        int characters = 0;
        for (; found.Count < MaxImports && Has(at, 20); at += 20)
        {
            uint lookup = U32(at), name = U32(at + 12), addresses = U32(at + 16);
            if (name == 0 && addresses == 0) return found;
            string? library = Text(name, 512);
            if (library is null || ToOffset(lookup != 0 ? lookup : addresses) is not { } thunk) break;
            bool ended = false;
            for (; found.Count < MaxImports && characters < MaxNameCharacters && Has(thunk, width); thunk += width)
            {
                ulong value = Is64Bit ? U64(thunk) : U32(thunk);
                if (value == 0)
                {
                    ended = true;
                    break;
                }
                bool byOrdinal = value >> (Is64Bit ? 63 : 31) != 0;
                if (byOrdinal) found.Add(new Import(library, null, (int)(value & 0xffff)));
                else if (Text((uint)(value & 0x7fff_ffff) + 2, 4096) is { } function)
                {
                    found.Add(new Import(library, function, null));
                    characters += function.Length;
                }
                else ImportsComplete = false;
            }
            if (!ended) break;
        }
        ImportsComplete = false; // no terminating entry
        return found;
    }

    private (bool, bool) ReadClrHeader((uint Rva, uint Size) directory)
    {
        if (directory.Rva == 0 || ToOffset(directory.Rva) is not { } at || !Has(at, 20)) return (false, false);
        return (true, (U32(at + 16) & 1) != 0);
    }

    private (bool, bool) ReadLoadConfig((uint Rva, uint Size) directory)
    {
        if (directory.Rva == 0 || ToOffset(directory.Rva) is not { } at || !Has(at, 4)) return (false, false);
        uint size = U32(at); // the structure states its own size; older ones end earlier
        uint flags = Is64Bit ? 0x90u : 0x58u;
        bool guard = size >= flags + 4 && Has(at, flags + 4) && (U32(at + flags) & 0x100) != 0;
        bool safeSeh = !Is64Bit && size >= 0x48 && Has(at, 0x48) && U32(at + 0x40) != 0 && U32(at + 0x44) != 0;
        return (guard, safeSeh);
    }

    private bool ReadTls((uint Rva, uint Size) directory)
    {
        if (directory.Rva == 0 || ToOffset(directory.Rva) is not { } at) return false;
        uint field = Is64Bit ? 24u : 12u;
        if (!Has(at, field + 8)) return false;
        ulong address = Is64Bit ? U64(at + field) : U32(at + field);
        if (address < ImageBase) return false;
        ulong rva = address - ImageBase;
        // The list may exist and be empty; only a first entry means code runs early.
        return rva <= uint.MaxValue && ToOffset((uint)rva) is { } list && Has(list, 8) && (Is64Bit ? U64(list) : U32(list)) != 0;
    }

    private ulong ImageBase => Is64Bit ? U64(U32(0x3c) + 24 + 24) : U32(U32(0x3c) + 24 + 28);

    private void ReadDebug((uint Rva, uint Size) directory)
    {
        if (directory.Rva == 0 || ToOffset(directory.Rva) is not { } at) return;
        for (uint i = 0; i < Math.Min(directory.Size / 28, 64) && Has(at + i * 28, 28); i++)
        {
            uint entry = at + i * 28;
            uint type = U32(entry + 12), size = U32(entry + 16), offset = U32(entry + 24);
            if (type == 16) ReproducibleBuild = true;
            if (type == 20 && size >= 4 && Has(offset, 4)) CetCompatible = (U32(offset) & 1) != 0;
            if (type != 2 || PdbPath is not null || size <= 24 || !Has(offset, 24) || U32(offset) != 0x5344_5352) continue; // "RSDS"
            var path = Available(offset + 24, Math.Min(size - 24, 4096));
            int end = path.IndexOf((byte)0);
            PdbPath = Encoding.UTF8.GetString(end < 0 ? path : path[..end]);
        }
    }

    // ------------------------------------------------------------- calculated

    /// <summary>Bits per byte: about 6 for machine code, close to 8 for compressed or encrypted data.</summary>
    public static double Entropy(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (byte b in bytes) counts[b]++;
        double sum = 0;
        foreach (int n in counts)
        {
            if (n == 0) continue;
            double p = (double)n / bytes.Length;
            sum -= p * Math.Log2(p);
        }
        return sum;
    }

    /// <summary>The checksum Windows expects for a driver.</summary>
    public uint ComputeChecksum()
    {
        ulong sum = 0;
        for (int i = 0; i < _data.Length; i += 2)
        {
            if (i >= ChecksumOffset && i < ChecksumOffset + 4) continue;
            sum += (uint)(_data[i] | (i + 1 < _data.Length ? _data[i + 1] << 8 : 0));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        return (uint)((sum & 0xffff) + (sum >> 16)) + (uint)_data.Length;
    }

    /// <summary>
    /// MD5 over the ordered import list, the value threat reports call "imphash".
    /// Null when the import table is damaged: half a list would give a wrong value.
    /// </summary>
    public string? ImpHash()
    {
        if (Imports.Count == 0 || !ImportsComplete) return null;
        var parts = new List<string>(Imports.Count);
        foreach (var import in Imports)
        {
#pragma warning disable CA1308 // the published algorithm is defined on lower case
            string library = import.Library.ToLowerInvariant();
            string function = (import.Name ?? Ordinals.Name(library, import.Ordinal!.Value))?.ToLowerInvariant() ?? $"ord{import.Ordinal}";
#pragma warning restore CA1308
            int dot = library.LastIndexOf('.');
            if (dot >= 0 && library[(dot + 1)..] is "dll" or "ocx" or "sys") library = library[..dot];
            parts.Add($"{library}.{function}");
        }
#pragma warning disable CA5351 // an identifier shared with other tools, not a protection
        return Hashes.Hex(MD5.HashData(Encoding.Latin1.GetBytes(string.Join(',', parts))));
#pragma warning restore CA5351
    }

    /// <summary>Where the last section ends: anything after it is not loaded by Windows.</summary>
    public long OverlayOffset
    {
        get
        {
            long end = SizeOfHeaders;
            foreach (var s in Sections) if (s.RawSize > 0) end = Math.Max(end, (long)s.RawOffset + s.RawSize);
            return Math.Min(end, _data.Length);
        }
    }

    /// <summary>Extra data after the last section, without the signature.</summary>
    public long OverlaySize
    {
        get
        {
            long start = OverlayOffset, size = _data.Length - start;
            var (offset, length) = CertificateTable;
            if (length > 0 && offset >= start) size -= Math.Min(length, Math.Max(0, _data.Length - offset));
            return Math.Max(0, size);
        }
    }
}
