using System.Security.Cryptography;

namespace PEGlance.Tests;

internal static class AnalyzerTests
{
    private static string Codes(PeBuilder b) => string.Join(' ', Analyzer.Analyze("t", b.Build()).Findings.Where(f => f.Code != "unsigned").Select(f => f.Code));

    public static void Well_built_program_has_no_findings()
    {
        Check.Equal("", Codes(new PeBuilder()), "x64");
        Check.Equal("", Codes(new PeBuilder { Is64 = false, DllCharacteristics = 0x4540 }), "x86");
        Check.Equal("", Codes(new PeBuilder { Dll = true, Entry = 0 }), "DLL without entry point");
    }

    public static void Missing_protections_are_named()
    {
        Check.Equal("no-aslr", Codes(new PeBuilder { DllCharacteristics = 0x4100 }));
        Check.Equal("aslr-without-relocations", Codes(new PeBuilder { Relocations = false }));
        Check.Equal("low-entropy-aslr", Codes(new PeBuilder { DllCharacteristics = 0x4140 }));
        Check.Equal("no-cfg", Codes(new PeBuilder { DllCharacteristics = 0x0160 }), "flag missing");
        Check.Equal("no-cfg", Codes(new PeBuilder { GuardCf = false }), "flag set, but code not instrumented");
        Check.Equal("no-dep no-safeseh", Codes(new PeBuilder { Is64 = false, DllCharacteristics = 0x4040 }));
    }

    public static void Dep_flag_does_not_matter_on_x64() => Check.Equal("", Codes(new PeBuilder { DllCharacteristics = 0x4060 }));

    public static void Packing_is_recognised()
    {
        byte[] noise = new byte[4096];
        new Random(1).NextBytes(noise);
        Check.Equal("packed", Codes(new PeBuilder { Code = noise }));
        Check.Equal("packed", Codes(new PeBuilder { TextName = "UPX1" }));
        Check.Equal("writable-code", Codes(new PeBuilder { TextCharacteristics = 0xe000_0020 }));
    }

    public static void Entry_point_outside_code_is_high()
    {
        Check.Equal("entry-outside-code", Codes(new PeBuilder { Entry = 0x2010 }), "in data");
        Check.Equal("entry-outside-code", Codes(new PeBuilder { Entry = 0x9000 }), "nowhere");
    }

    public static void Function_combinations_matter_not_single_ones()
    {
        string With(params string[] f) => Codes(new PeBuilder { Imports = [("KERNEL32.dll", f)] });
        Check.Equal("can-inject", With("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"));
        Check.Equal("", With("WriteProcessMemory"));
        Check.Equal("", With("VirtualAllocEx", "CreateRemoteThread"));
        Check.Equal("can-download-and-run", Codes(new PeBuilder { Imports = [("urlmon.dll", ["URLDownloadToFileW"]), ("SHELL32.dll", ["ShellExecuteExW"])] }));
    }

    public static void Leftovers_are_reported()
    {
        Check.Equal("extra-data", Codes(new PeBuilder { Overlay = new byte[10] }));
        Check.Equal("early-code", Codes(new PeBuilder { TlsCallback = true }));
        Check.Equal("checksum", Codes(new PeBuilder().Patch(PeBuilder.Optional + 64, 1)));
        Check.Equal("build-path", Codes(new PeBuilder { Pdb = @"C:\Users\example\project\a.pdb" }));
        Check.Equal("", Codes(new PeBuilder { Pdb = @"D:\a\project\a.pdb" }), "a build server path names nobody");
    }

    public static void Right_checksum_is_silent()
    {
        uint sum = new PeImage(new PeBuilder().Build()).ComputeChecksum();
        Check.Equal("", Codes(new PeBuilder().Patch(PeBuilder.Optional + 64, BitConverter.GetBytes(sum))));
    }
}

internal static class ParserTests
{
    public static void Imports_by_name_and_number_are_read()
    {
        foreach (bool is64 in new[] { true, false })
        {
            var image = new PeImage(new PeBuilder { Is64 = is64, Imports = [("KERNEL32.dll", ["Sleep"]), ("foo.dll", ["#7", "bar"])] }.Build());
            Check.Equal("KERNEL32.dll!Sleep foo.dll!#7 foo.dll!bar", string.Join(' ', image.Imports.Select(i => $"{i.Library}!{i.Name ?? $"#{i.Ordinal}"}")));
            Check.True(image.ImportsComplete, "complete");
        }
    }

    /// <summary>Expected values worked out from the published algorithm: MD5 of "library.function,...".</summary>
    public static void Imphash_follows_the_published_algorithm()
    {
        string Of(params (string, string[])[] imports) => new PeImage(new PeBuilder { Imports = imports }.Build()).ImpHash()!;
        static string Md5(string s) => Convert.ToHexString(MD5.HashData(System.Text.Encoding.ASCII.GetBytes(s))).ToLowerInvariant();
        Check.Equal(Md5("kernel32.sleep,foo.ord7"), Of(("KERNEL32.dll", ["Sleep"]), ("foo.dll", ["#7"])));
        Check.Equal(Md5("ws2_32.socket,oleaut32.sysfreestring"), Of(("WS2_32.dll", ["#23"]), ("OLEAUT32.dll", ["#6"])), "well-known numbers get names");
        Check.Equal(Md5("winspool.drv.openprintera"), Of(("WINSPOOL.DRV", ["OpenPrinterA"])), "only dll, ocx and sys are cut off");
    }

    public static void Damaged_import_table_gives_no_imphash()
    {
        var image = new PeImage(new PeBuilder().Patch(PeBuilder.Optional + 120, 0, 0, 0xff, 0x7f).Build());
        Check.True(!image.ImportsComplete && image.ImpHash() is null, "marked as incomplete");
    }

    public static void Entropy_has_known_values()
    {
        Check.Equal(0.0, PeImage.Entropy(new byte[100]));
        Check.Equal(8.0, PeImage.Entropy([.. Enumerable.Range(0, 256).Select(i => (byte)i)]));
        Check.Equal(1.0, PeImage.Entropy([1, 2, 1, 2]));
        Check.Equal(0.0, PeImage.Entropy([]));
    }

    public static void Other_files_are_refused_politely()
    {
        foreach (byte[] data in new byte[][] { [], "MZ"u8.ToArray(), new byte[200], [.. "MZ"u8, .. new byte[200]], [.. "\u007fELF"u8, .. new byte[200]] })
            _ = Check.Throws<PeFormatException>(() => _ = new PeImage(data));
    }

    /// <summary>A crash on a crafted file would end a scan of a whole folder.</summary>
    public static void Damaged_files_never_crash()
    {
        using var key = Signer.Certificate("Test");
        byte[][] seeds =
        [
            Signer.Sign(new PeBuilder { Pdb = "a.pdb", TlsCallback = true }.Build(), key),
            new PeBuilder { Is64 = false, Overlay = new byte[33] }.Build(),
        ];
        var random = new Random(20261222);
        byte[] nasty = [0, 1, 0x7f, 0x80, 0xff];
        int read = 0;
        for (int round = 0; round < 40_000; round++)
        {
            byte[] data = [.. seeds[round % 2]];
            // Mostly the headers and the signature, where the structure is.
            for (int n = random.Next(1, 6); n > 0; n--)
            {
                int at = random.Next(3) switch { 0 => random.Next(0x3c, 0x300), 1 => random.Next(0x600, data.Length), _ => random.Next(data.Length) };
                data[at] = random.Next(2) == 0 ? nasty[random.Next(nasty.Length)] : (byte)random.Next(256);
            }
            if (random.Next(8) == 0) data = data[..random.Next(data.Length)];
            try
            {
                var a = Analyzer.Analyze("t", data);
                _ = Report.Text(a, false, true);
                _ = Report.ToJson([a], []);
                read++;
            }
            catch (PeFormatException) { }
            catch (Exception e) { throw new CheckFailed($"round {round}: {e}"); }
        }
        Check.True(read > 20_000, $"most damaged files still get an answer ({read})");
    }

    public static void Endless_looking_tables_end()
    {
        // Every lookup entry points at a name again and again until the file ends.
        byte[] data = new PeBuilder().Build();
        for (int i = 0x600 + 0x200; i < data.Length; i += 8) BitConverter.GetBytes(0x2002ul).CopyTo(data, i);
        var image = new PeImage(data);
        Check.True(!image.ImportsComplete, "cut short");
    }

    public static void Overlapping_sections_do_not_eat_time()
    {
        byte[] data = [.. new PeBuilder().Build(), .. new byte[4_000_000]];
        const int table = (int)PeBuilder.Optional + 240;
        BitConverter.GetBytes((ushort)60_000).CopyTo(data, 0x86);
        for (int i = 0; i < 60_000; i++) BitConverter.GetBytes(data.Length).CopyTo(data, table + i * 40 + 16);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        _ = Check.Throws<PeFormatException>(() => _ = new PeImage(data));
        Check.True(watch.Elapsed.TotalSeconds < 5, $"took {watch.Elapsed.TotalSeconds:F1} s");
    }
}

internal static class ProgramTests
{
    private static (int Code, string Out, string Error) Run(params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        return (Program.Run(args, output, error, color: false), output.ToString(), error.ToString());
    }

    private static void InFolder(Action<string> test)
    {
        string folder = Directory.CreateTempSubdirectory("peglance").FullName;
        try { test(folder); }
        finally { Directory.Delete(folder, true); }
    }

    public static void Exit_codes_match_the_help() => InFolder(folder =>
    {
        string good = Path.Combine(folder, "good.exe"), weak = Path.Combine(folder, "weak.exe"), text = Path.Combine(folder, "a.txt");
        File.WriteAllBytes(good, new PeBuilder().Build());
        File.WriteAllBytes(weak, new PeBuilder { DllCharacteristics = 0x4100 }.Build());
        File.WriteAllText(text, "hello");
        Check.Equal(0, Run(weak).Code, "findings alone do not fail");
        Check.Equal(1, Run("--fail-on", "medium", weak).Code);
        Check.Equal(0, Run("--fail-on", "HIGH", weak).Code);
        Check.Equal(0, Run("--fail-on", "medium", good).Code);
        Check.Equal(2, Run(text).Code, "not a program");
        Check.Equal(2, Run(Path.Combine(folder, "missing.exe")).Code);
        Check.Equal(2, Run().Code);
        Check.Equal(2, Run("--what").Code);
        Check.Equal(2, Run("--fail-on", "3", good).Code);
        Check.Equal(2, Run("--fail-on").Code);
        Check.Equal(0, Run("--help").Code);
    });

    public static void Folders_are_searched_and_other_files_passed_over() => InFolder(folder =>
    {
        Directory.CreateDirectory(Path.Combine(folder, "sub"));
        File.WriteAllBytes(Path.Combine(folder, "sub", "weak.bin"), new PeBuilder { DllCharacteristics = 0x4100 }.Build());
        File.WriteAllBytes(Path.Combine(folder, "good.exe"), new PeBuilder().Build());
        File.WriteAllText(Path.Combine(folder, "a.txt"), "hello");
        var all = Run(folder);
        Check.True(all.Out.Contains("2 program(s), 0 with a high finding, 1 with a medium one, 1 other", StringComparison.Ordinal), all.Out);
        var quiet = Run("--quiet", folder);
        Check.True(quiet.Out.Contains("weak.bin", StringComparison.Ordinal) && !quiet.Out.Contains("good.exe", StringComparison.Ordinal), quiet.Out);
    });

    public static void Names_from_the_file_cannot_drive_the_terminal() => InFolder(folder =>
    {
        string file = Path.Combine(folder, "a.exe");
        File.WriteAllBytes(file, new PeBuilder { TextName = "\u001b[2J", Pdb = "a\u001b]0;x\u0007\u202e.pdb", Imports = [("k\u001b[31m.dll", ["f"])], TextCharacteristics = 0xe000_0020 }.Build());
        foreach (string[] args in new[] { new[] { "-v", file }, ["--json", file] })
        {
            string text = Run(args).Out.Replace(Environment.NewLine, "\n", StringComparison.Ordinal);
            Check.True(text.All(c => c == '\n' || !char.IsControl(c)) && !text.Contains('\u202e', StringComparison.Ordinal), "no control characters");
        }
    });

    public static void Json_is_valid_and_lists_skipped_files() => InFolder(folder =>
    {
        string file = Path.Combine(folder, "a.exe"), bad = Path.Combine(folder, "b.exe");
        File.WriteAllBytes(file, new PeBuilder().Build());
        File.WriteAllText(bad, "MZ but nothing else");
        using var json = System.Text.Json.JsonDocument.Parse(Run("--json", folder).Out);
        Check.Equal("x64", json.RootElement.GetProperty("files")[0].GetProperty("machine").GetString());
        Check.Equal(1, json.RootElement.GetProperty("skipped").GetArrayLength());
    });
}
