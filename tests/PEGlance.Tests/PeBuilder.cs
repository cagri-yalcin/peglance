using System.Buffers.Binary;
using System.Text;

namespace PEGlance.Tests;

/// <summary>
/// Writes small Windows programs from nothing. They hold no real code, only
/// headers, so nothing in this repository can run or needs to be trusted.
/// Layout: headers at 0, .text at 0x1000, .rdata at 0x2000 (imports, load config,
/// TLS, debug), each address backed by the file.
/// </summary>
internal sealed class PeBuilder
{
    public bool Is64 { get; init; } = true;
    public bool Dll { get; init; }
    public ushort DllCharacteristics { get; init; } = 0x4160; // CFG, NX, ASLR, high entropy
    public bool Relocations { get; init; } = true;
    public bool GuardCf { get; init; } = true;
    public bool TlsCallback { get; init; }
    public uint Entry { get; init; } = 0x1010;
    public uint TextCharacteristics { get; init; } = 0x6000_0020;
    public string TextName { get; init; } = ".text";
    public byte[]? Code { get; init; }
    public string? Pdb { get; init; }
    public byte[] Overlay { get; init; } = [];
    public (string Library, string[] Functions)[] Imports { get; init; } = [("KERNEL32.dll", ["ExitProcess", "GetLastError"])];

    private const uint Pe = 0x80, Rdata = 0x2000, RdataSize = 0x2000;
    public const uint Optional = Pe + 24;
    private readonly List<(uint At, byte[] Bytes)> _patches = [];

    public byte[] Build()
    {
        uint word = Is64 ? 8u : 4u, codeSize = Align((uint)(Code?.Length ?? 0x200));
        uint directories = Optional + (Is64 ? 112u : 96u), table = directories + 128;
        const uint headers = 0x400;
        uint rdataFile = headers + codeSize;
        var file = new byte[rdataFile + RdataSize + Overlay.Length];
        void Put16(uint at, int v) => BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan((int)at), (ushort)v);
        void Put32(uint at, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan((int)at), v);
        void PutWord(uint at, ulong v)
        {
            if (Is64) BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan((int)at), v);
            else Put32(at, (uint)v);
        }
        void PutText(uint at, string s) => Encoding.UTF8.GetBytes(s).CopyTo(file.AsSpan((int)at));
        uint InFile(uint rva) => rva - Rdata + rdataFile;
        void Directory(uint index, uint rva, uint size)
        {
            Put32(directories + index * 8, rva);
            Put32(directories + index * 8 + 4, size);
        }

        const ulong imageBase = 0x40_0000;
        PutText(0, "MZ");
        Put32(0x3c, Pe);
        PutText(Pe, "PE");
        Put16(Pe + 4, Is64 ? 0x8664 : 0x14c);
        Put16(Pe + 6, 2);
        Put32(Pe + 8, 1_700_000_000);
        Put16(Pe + 20, (int)(table - Optional));
        Put16(Pe + 22, 0x0002 | (Dll ? 0x2000 : 0) | (Relocations ? 0 : 1));
        Put16(Optional, Is64 ? 0x20b : 0x10b);
        Put32(Optional + 16, Entry);
        PutWord(Optional + (Is64 ? 24u : 28u), imageBase);
        Put32(Optional + 32, 0x1000);
        Put32(Optional + 36, 0x200);
        Put32(Optional + 56, 0x4000);
        Put32(Optional + 60, headers);
        Put16(Optional + 68, 3);
        Put16(Optional + 70, DllCharacteristics);
        Put32(directories - 4, 16);

        void Section(uint index, string name, uint rva, uint offset, uint size, uint flags)
        {
            uint at = table + index * 40;
            Encoding.Latin1.GetBytes(name).CopyTo(file.AsSpan((int)at));
            Put32(at + 8, size);
            Put32(at + 12, rva);
            Put32(at + 16, size);
            Put32(at + 20, offset);
            Put32(at + 36, flags);
        }
        // A large body of code is placed after .rdata in memory, so that addresses stay fixed.
        Section(0, TextName, 0x1000, headers, Math.Min(codeSize, 0x1000), TextCharacteristics);
        Section(1, ".rdata", Rdata, rdataFile, RdataSize, 0x4000_0040);
        Code?.CopyTo(file, headers);

        // Imports: descriptors at 0x2000, lookup tables from 0x2200, names from 0x2800.
        uint lookup = Rdata + 0x200, text = Rdata + 0x800;
        for (uint i = 0; i < Imports.Length; i++)
        {
            uint descriptor = InFile(Rdata) + i * 20;
            Put32(descriptor, lookup);
            Put32(descriptor + 12, text);
            Put32(descriptor + 16, lookup);
            PutText(InFile(text), Imports[i].Library);
            text += (uint)Imports[i].Library.Length + 1;
            foreach (string function in Imports[i].Functions)
            {
                if (function[0] == '#') PutWord(InFile(lookup), (Is64 ? 1ul << 63 : 1ul << 31) | ulong.Parse(function.AsSpan(1), null));
                else
                {
                    PutWord(InFile(lookup), text);
                    PutText(InFile(text) + 2, function);
                    text += (uint)function.Length + 3;
                }
                lookup += word;
            }
            lookup += word;
        }
        if (Imports.Length > 0) Directory(1, Rdata, (uint)(Imports.Length + 1) * 20);
        if (Relocations) Directory(5, Rdata + 0x1f00, 12);

        const uint config = Rdata + 0x1000, tls = Rdata + 0x1400, debug = Rdata + 0x1800;
        Directory(10, config, 0x100);
        Put32(InFile(config), 0x100);
        if (GuardCf) Put32(InFile(config) + (Is64 ? 0x90u : 0x58u), 0x100);
        Directory(9, tls, 40);
        PutWord(InFile(tls) + 3 * word, imageBase + tls + 0x100);
        if (TlsCallback) PutWord(InFile(tls) + 0x100, imageBase + 0x1010);
        if (Pdb is not null)
        {
            uint size = (uint)Encoding.UTF8.GetByteCount(Pdb) + 25;
            Directory(6, debug, 28);
            Put32(InFile(debug) + 12, 2);
            Put32(InFile(debug) + 16, size);
            Put32(InFile(debug) + 24, InFile(debug) + 0x100);
            PutText(InFile(debug) + 0x100, "RSDS");
            PutText(InFile(debug) + 0x118, Pdb);
        }
        Overlay.CopyTo(file, file.Length - Overlay.Length);
        foreach (var (at, bytes) in _patches) bytes.CopyTo(file, at);
        return file;
    }

    /// <summary>Overwrites bytes of the finished file, to make damaged ones.</summary>
    public PeBuilder Patch(uint at, params byte[] bytes)
    {
        _patches.Add((at, bytes));
        return this;
    }

    private static uint Align(uint size) => (size + 0x1ff) & ~0x1ffu;
}
