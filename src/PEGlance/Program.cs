namespace PEGlance;

public static class Program
{
    private const int Clean = 0, Found = 1, Failed = 2;
    private const long MaxSize = 1L << 30;

    private const string Usage = """
        peglance: look at Windows programs without running them

        usage: peglance [options] <file or folder> ...

          -v, --verbose       also list sections and imported libraries
          --json              everything, as JSON
          --fail-on LEVEL     exit 1 on a finding at or above: info, medium, high
          --quiet             in folders, show only files with a medium or high finding
          -h, --help          this text
          --version           the version

        exit codes: 0 done, 1 --fail-on matched, 2 nothing could be read or bad usage
        """;

    public static int Main(string[] args) => Run(args, Console.Out, Console.Error, !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null);

    public static int Run(string[] args, TextWriter output, TextWriter error, bool color)
    {
        bool verbose = false, json = false, quiet = false;
        Level? failOn = null;
        var paths = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h" or "--help": output.WriteLine(Usage); return Clean;
                case "--version": output.WriteLine($"peglance {typeof(Program).Assembly.GetName().Version?.ToString(3)}"); return Clean;
                case "-v" or "--verbose": verbose = true; break;
                case "--json": json = true; break;
                case "--quiet": quiet = true; break;
                case "--fail-on":
                    if (++i >= args.Length || !Enum.TryParse(args[i], true, out Level level) || !Enum.IsDefined(level) || char.IsDigit(args[i][0]))
                        return Bad(error, "--fail-on needs info, medium or high");
                    failOn = level;
                    break;
                case ['-', ..]: return Bad(error, $"unknown option {args[i]}");
                default: paths.Add(args[i]); break;
            }
        }
        if (paths.Count == 0) return Bad(error, "no file given (try --help)");

        var analyses = new List<Analysis>();
        var skipped = new List<(string Path, string Reason)>();
        int notPrograms = 0;
        foreach (var (path, fromFolder) in Expand(paths))
        {
            try
            {
                if (fromFolder && !StartsWithMz(path)) { notPrograms++; continue; }
                if (new FileInfo(path).Length > MaxSize) { skipped.Add((path, "larger than 1 GB")); continue; }
                analyses.Add(Analyzer.Analyze(path, File.ReadAllBytes(path)));
            }
            catch (Exception e) when (e is PeFormatException or IOException or UnauthorizedAccessException)
            {
                skipped.Add((path, e.Message));
            }
        }

        if (json) output.Write(Report.ToJson(analyses, skipped));
        else
        {
            foreach (var a in analyses)
                if (!quiet || a.Findings.Any(f => f.Level >= Level.Medium)) output.WriteLine(Report.Text(a, color, verbose));
            if (analyses.Count > 1 || notPrograms > 0)
                output.WriteLine($"{analyses.Count} program(s), {analyses.Count(a => a.Findings.Any(f => f.Level == Level.High))} with a high finding, "
                    + $"{analyses.Count(a => a.Findings.Any(f => f.Level == Level.Medium))} with a medium one, {notPrograms} other file(s) passed over");
        }
        foreach (var (path, reason) in skipped) error.WriteLine($"peglance: {Report.Printable(path)}: {Report.Printable(reason)}");
        if (analyses.Count == 0) return Failed;
        return failOn is { } limit && analyses.Any(a => a.Findings.Any(f => f.Level >= limit)) ? Found : Clean;
    }

    private static int Bad(TextWriter error, string message)
    {
        error.WriteLine($"peglance: {Report.Printable(message)}");
        return Failed;
    }

    private static IEnumerable<(string Path, bool FromFolder)> Expand(IEnumerable<string> paths)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string path in paths)
        {
            if (!Directory.Exists(path)) yield return (path, false);
            else foreach (string file in Directory.EnumerateFiles(path, "*", options).Order(StringComparer.Ordinal)) yield return (file, true);
        }
    }

    private static bool StartsWithMz(string path)
    {
        using var stream = File.OpenRead(path);
        return stream.ReadByte() == 'M' && stream.ReadByte() == 'Z';
    }
}
