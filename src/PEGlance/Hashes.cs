using System.Security.Cryptography;

namespace PEGlance;

internal static class Hashes
{
#pragma warning disable CA1308 // hashes are written in lower case everywhere they are compared
    public static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
#pragma warning restore CA1308

    public static byte[] Of(HashAlgorithmName algorithm, ReadOnlySpan<byte> data)
    {
        using var hash = IncrementalHash.CreateHash(algorithm);
        hash.AppendData(data);
        return hash.GetHashAndReset();
    }
}
