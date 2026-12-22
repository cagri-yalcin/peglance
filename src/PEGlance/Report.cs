using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PEGlance;

public static class Report
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    /// <summary>
    /// Section names, paths and certificate names come from the file. Shown raw, an
    /// escape sequence in one could repaint the terminal.
    /// </summary>
    public static string Printable(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            var category = char.GetUnicodeCategory(c);
            if (category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                sb.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}");
            else sb.Append(c);
        }
        return sb.ToString();
    }

    public static string Machine(PeImage image) => image.Machine switch
    {
        0x14c => "x86", 0x8664 => "x64", 0xaa64 => "ARM64", 0x1c4 => "ARM", 0x200 => "Itanium", var m => $"machine 0x{m:x}",
    };

    private static string Kind(PeImage image) => image.Subsystem switch
    {
        1 => "driver", _ when image.IsDll => "DLL", 2 => "window program", 3 => "console program", >= 10 and <= 13 => "EFI program", _ => "program",
    };

    private static string Built(PeImage image) =>
        image.ReproducibleBuild ? "reproducible build, no date"
        : DateTimeOffset.FromUnixTimeSeconds(image.Timestamp).ToString("yyyy-MM-dd HH:mm 'UTC (as claimed)'", CultureInfo.InvariantCulture);

    private static string Describe(Signature s) => s.State switch
    {
        SignatureState.None => "none",
        SignatureState.Intact => $"intact, by {s.Signer} (issued by {s.Issuer}; trust not checked)",
        SignatureState.FileChanged => $"DOES NOT MATCH THE FILE, by {s.Signer}",
        SignatureState.Broken => $"BROKEN, names {s.Signer}",
        _ => "unreadable",
    };

    public static string Text(Analysis a, bool color, bool verbose)
    {
        string Paint(string text, string code) => color ? $"\u001b[{code}m{text}\u001b[0m" : text;
        var sb = new StringBuilder();
        void Line(string text = "") => sb.Append(text).Append('\n');
        void Fact(string name, string value) => Line($"  {name,-10} {Printable(value)}");

        Line(Paint(Printable(a.Path), "1"));
        Fact("type", $"{Machine(a.Image)} {Kind(a.Image)}{(a.Image.IsDotNet ? ", .NET" : "")}, {a.Size:N0} bytes");
        Fact("built", Built(a.Image));
        Fact("sha256", a.Sha256);
        if (a.Image.ImpHash() is { } imphash) Fact("imphash", imphash);
        Fact("signature", Describe(a.Signature));
        if (a.Image.PdbPath is { } pdb) Fact("pdb", pdb);
        if (verbose)
        {
            Line();
            Line(Paint($"  {"section",-10} {"size",12} {"entropy",8}  access", "2"));
            foreach (var s in a.Image.Sections)
                Line($"  {Printable(s.Name),-10} {s.RawSize,12:N0} {s.Entropy,8:F2}  r{(s.Writable ? 'w' : '-')}{(s.Executable ? 'x' : '-')}");
            Line();
            foreach (var library in a.Image.Imports.GroupBy(i => i.Library, StringComparer.OrdinalIgnoreCase))
                Line($"  {Printable(library.Key)}: {library.Count()} functions");
        }
        Line();
        foreach (var f in a.Findings)
        {
            string code = f.Level switch { Level.High => "1;31", Level.Medium => "33", _ => "2" };
            Line($"  {Paint(f.Level.ToString().ToUpperInvariant().PadRight(6), code)}  {Printable(f.Title)}");
            Line($"          {Paint(Printable(f.Why), "2")}");
        }
        if (a.Findings.Count == 0) Line("  Nothing to report.");
        return sb.ToString();
    }

    public static string ToJson(IEnumerable<Analysis> analyses, IEnumerable<(string Path, string Reason)> skipped) =>
        JsonSerializer.Serialize(
            new
            {
                Tool = "peglance",
                Files = analyses.Select(a => new
                {
                    a.Path, a.Size, a.Sha256,
                    Machine = Machine(a.Image), Kind = Kind(a.Image), a.Image.IsDotNet,
                    a.Image.Timestamp, a.Image.ReproducibleBuild, a.Image.EntryPoint, a.Image.DllCharacteristics,
                    a.Image.GuardCfInstrumented, a.Image.CetCompatible, a.Image.HasSafeSehTable, a.Image.HasTlsCallbacks, a.Image.PdbPath,
                    Checksum = new { Stored = a.Image.StoredChecksum, Computed = a.Image.ComputeChecksum() },
                    a.Image.OverlaySize, ImpHash = a.Image.ImpHash(), a.Image.ImportsComplete,
                    a.Signature,
                    Sections = a.Image.Sections.Select(s => new
                    {
                        s.Name, s.VirtualAddress, s.VirtualSize, s.RawOffset, s.RawSize, Entropy = Math.Round(s.Entropy, 4), s.Writable, s.Executable,
                    }),
                    Imports = a.Image.Imports.GroupBy(i => i.Library).Select(g => new { Library = g.Key, Functions = g.Select(i => i.Name ?? $"#{i.Ordinal}") }),
                    a.Findings,
                }),
                Skipped = skipped.Select(s => new { s.Path, s.Reason }),
            }, Json) + "\n";
}
