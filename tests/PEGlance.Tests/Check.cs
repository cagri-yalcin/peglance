using System.Reflection;

namespace PEGlance.Tests;

/// <summary>
/// A test runner in thirty lines, so that building and testing this project
/// downloads nothing: every public static method in a class named "...Tests" is a test.
/// </summary>
internal static class Check
{
    public static void Equal<T>(T expected, T actual, string? about = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new CheckFailed($"{about ?? "value"}: expected {expected}, got {actual}");
    }

    public static void True(bool condition, string about)
    {
        if (!condition) throw new CheckFailed(about);
    }

    public static T Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T e) { return e; }
        throw new CheckFailed($"expected {typeof(T).Name}");
    }

    public static int Main(string[] args)
    {
        int passed = 0, failed = 0;
        foreach (var type in typeof(Check).Assembly.GetTypes().Where(t => t.Name.EndsWith("Tests", StringComparison.Ordinal)))
            foreach (var test in type.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                string name = $"{type.Name}.{test.Name}";
                if (args.Length > 0 && !name.Contains(args[0], StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    test.Invoke(null, null);
                    passed++;
                    Console.WriteLine($"ok    {name}");
                }
                catch (TargetInvocationException e)
                {
                    failed++;
                    Console.WriteLine($"FAIL  {name}\n      {(e.InnerException is CheckFailed c ? c.Message : e.InnerException)}");
                }
            }
        Console.WriteLine($"\n{passed} passed, {failed} failed");
        return failed == 0 && passed > 0 ? 0 : 1;
    }
}

internal sealed class CheckFailed(string message) : Exception(message);
