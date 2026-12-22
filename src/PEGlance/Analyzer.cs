using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace PEGlance;

public enum Level { Info, Medium, High }

public sealed record Finding(Level Level, string Code, string Title, string Why);

public sealed record Analysis(string Path, long Size, string Sha256, PeImage Image, Signature Signature, IReadOnlyList<Finding> Findings);

/// <summary>Turns header facts into findings. Each says what it is, and what else could explain it.</summary>
public static partial class Analyzer
{
    private const double PackedEntropy = 7.2;

    [GeneratedRegex(@"[\\/](?:Users|home)[\\/]([^\\/]+)[\\/]", RegexOptions.IgnoreCase)]
    private static partial Regex HomeFolder();

    public static Analysis Analyze(string path, byte[] data)
    {
        var image = new PeImage(data);
        var signature = Authenticode.Check(image);
        var findings = new List<Finding>();
        CheckSignature(signature, findings);
        CheckLayout(image, findings);
        CheckHardening(image, findings);
        CheckBehaviour(image, findings);
        CheckLeftovers(image, findings);
        findings.Sort((a, b) => b.Level != a.Level ? b.Level.CompareTo(a.Level) : string.CompareOrdinal(a.Code, b.Code));
        return new Analysis(path, data.Length, Hashes.Hex(SHA256.HashData(data)), image, signature, findings);
    }

    private static void CheckSignature(Signature s, List<Finding> found)
    {
        switch (s.State)
        {
            case SignatureState.FileChanged:
                found.Add(new(Level.High, "changed-after-signing", "The file was changed after it was signed",
                    $"{s.Signer} signed a different {s.DigestAlgorithm} hash. Windows will reject this signature too."));
                break;
            case SignatureState.Broken:
                found.Add(new(Level.High, "broken-signature", "The signature does not verify",
                    $"It names {s.Signer}, but their key did not make it. It may have been copied from another file or edited."));
                break;
            case SignatureState.Unreadable:
                found.Add(new(Level.Medium, "unreadable-signature", "There is a signature that cannot be read", s.Problem ?? "unknown reason"));
                break;
            case SignatureState.None:
                found.Add(new(Level.Info, "unsigned", "No signature inside the file",
                    "Common for small tools. Files that belong to Windows are often signed in a separate catalog."));
                break;
        }
        if (s.HiddenBytes > 0)
            found.Add(new(Level.Medium, "data-in-signature", $"{s.HiddenBytes:N0} bytes sit behind the signature",
                "Windows does not check that area by default, so data can be added there without breaking the signature. Some installers use it for settings; malware has too."));
    }

    private static void CheckLayout(PeImage image, List<Finding> found)
    {
        foreach (var s in image.Sections)
            if (s is { Writable: true, Executable: true })
                found.Add(new(Level.Medium, "writable-code", $"Section {Name(s)} can be written and executed",
                    "Code that can rewrite itself. Packers need it; a normal compiler does not produce it."));

        var entry = image.Sections.FirstOrDefault(s => s.Contains(image.EntryPoint));
        if (image.EntryPoint != 0 && !image.IsILOnly && entry is not { Executable: true })
            found.Add(new(Level.High, "entry-outside-code", "The program starts outside its code",
                entry is null ? "The entry point is in no section at all." : $"The entry point is in {Name(entry)}, which is not marked as code."));

        var packed = image.Sections.FirstOrDefault(s => s.Executable && s.RawSize >= 4096 && s.Entropy >= PackedEntropy);
        bool upx = image.Sections.Any(s => s.Name.StartsWith("UPX", StringComparison.Ordinal));
        if (upx || packed is not null)
            found.Add(new(Level.Medium, "packed", upx ? "Packed with UPX" : $"The code in {Name(packed!)} looks compressed or encrypted",
                (packed is null ? "The section names give it away." : $"Entropy {packed.Entropy:F2} of 8; ordinary code stays near 6.")
                + " The real code appears only at run time, so what you see here is not the whole program."));
    }

    private static void CheckHardening(PeImage image, List<Finding> found)
    {
        int flags = image.DllCharacteristics;
        if ((flags & 0x0040) == 0)
            found.Add(new(Level.Medium, "no-aslr", "Loads at a predictable address (no ASLR)",
                "Makes memory bugs easier to exploit. Linker option: /DYNAMICBASE."));
        else if (!image.IsDotNet && image is { IsDll: false } && ((image.FileCharacteristics & 1) != 0 || image.RelocationDirectory.Size == 0))
            found.Add(new(Level.Medium, "aslr-without-relocations", "ASLR is requested but cannot work",
                "The relocation table is missing, so Windows cannot move the program. Linker option: /FIXED:NO."));
        if (!image.Is64Bit && (flags & 0x0100) == 0)
            found.Add(new(Level.Medium, "no-dep", "Data can be executed (no DEP)",
                "A 32-bit program without this flag may run code from its stack. Linker option: /NXCOMPAT."));
        if (image is { Is64Bit: true, IsDotNet: false } && (flags & 0x0060) == 0x0040)
            found.Add(new(Level.Info, "low-entropy-aslr", "ASLR uses less randomness than it could",
                "Linker option: /HIGHENTROPYVA."));
        if (image.IsDotNet) return; // what follows is about native code
        if ((flags & 0x4000) == 0 || !image.GuardCfInstrumented)
            found.Add(new(Level.Info, "no-cfg", "No Control Flow Guard",
                "Indirect calls are not checked. Compiler and linker option: /guard:cf."));
        if (!image.Is64Bit && (flags & 0x0400) == 0 && !image.HasSafeSehTable && image.Machine == 0x14c)
            found.Add(new(Level.Info, "no-safeseh", "Exception handlers are not registered (no SafeSEH)",
                "Applies to 32-bit programs only. Linker option: /SAFESEH."));
    }

    private static void CheckBehaviour(PeImage image, List<Finding> found)
    {
        var names = image.Imports.Where(i => i.Name is not null).Select(i => TrimSuffix(i.Name!)).ToHashSet(StringComparer.Ordinal);
        if (names.Contains("WriteProcessMemory") && names.Overlaps(["VirtualAllocEx", "NtAllocateVirtualMemory", "NtMapViewOfSection"])
            && names.Overlaps(["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "SetThreadContext"]))
            found.Add(new(Level.Medium, "can-inject", "Can place code in other programs and run it",
                "Imports the functions for process injection. Debuggers and some security tools need them as well."));
        if (names.Contains("URLDownloadToFile") && names.Overlaps(["WinExec", "ShellExecute", "ShellExecuteEx", "CreateProcess"]))
            found.Add(new(Level.Medium, "can-download-and-run", "Can download a file and start it",
                "Simple updaters do this. So do droppers."));
        if (image.HasTlsCallbacks)
            found.Add(new(Level.Info, "early-code", "Some code runs before the entry point",
                "TLS callbacks. Many runtimes use them; a debugger that stops at the entry point misses them."));
        if (!image.ImportsComplete)
            found.Add(new(Level.Medium, "damaged-imports", "The import table is damaged or cut short",
                "The list of functions shown is not complete."));
    }

    private static string TrimSuffix(string name) => name.Length > 4 && name[^1] is 'A' or 'W' && char.IsAsciiLetterLower(name[^2]) ? name[..^1] : name;

    private static void CheckLeftovers(PeImage image, List<Finding> found)
    {
        if (image.OverlaySize > 0)
            found.Add(new(Level.Info, "extra-data", $"{image.OverlaySize:N0} bytes follow the program",
                "Windows does not load them. Installers keep their files there; so can anything else."));
        if (image.StoredChecksum != 0 && image.StoredChecksum != image.ComputeChecksum())
            found.Add(new(Level.Info, "checksum", "The header checksum is wrong",
                "Windows checks it only for drivers. It shows that the file changed after it was linked, for example when an icon was added."));
        if (image.PdbPath is { } pdb && HomeFolder().Match(pdb) is { Success: true } home)
            found.Add(new(Level.Info, "build-path", $"The build path names a user: {home.Groups[1].Value}",
                "Left by the compiler. Avoid it with /PDBALTPATH, or PathMap for .NET."));
    }

    private static string Name(Section s) => s.Name.Length == 0 ? "(no name)" : s.Name;
}
