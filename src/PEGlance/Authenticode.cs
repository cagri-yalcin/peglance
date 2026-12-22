using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PEGlance;

public enum SignatureState
{
    /// <summary>No embedded signature. Windows files are often signed in a separate catalog instead.</summary>
    None,
    /// <summary>The file and the signature fit together. Says nothing about who the signer is.</summary>
    Intact,
    /// <summary>The file no longer matches the hash that was signed.</summary>
    FileChanged,
    /// <summary>The signature itself does not verify with the signer's key.</summary>
    Broken,
    /// <summary>There is a signature, but it is damaged or uses something unsupported.</summary>
    Unreadable,
}

public sealed record Signature(
    SignatureState State, string? Signer = null, string? Issuer = null, string? DigestAlgorithm = null,
    string? SignedDigest = null, string? ActualDigest = null, long HiddenBytes = 0, string? Problem = null)
{
    public static readonly Signature Missing = new(SignatureState.None);
}

/// <summary>
/// Checks the embedded Authenticode signature with the certificate it carries.
/// Three links must hold: the file's hash is the one in the signed content, the
/// content's hash is the one in the signed attributes, and the signer's public
/// key verifies those attributes. Whether to trust that certificate is a
/// question for Windows and its certificate store, and is not answered here.
/// </summary>
public static class Authenticode
{
    private const string SignedData = "1.2.840.113549.1.7.2";
    private const string SpcIndirectData = "1.3.6.1.4.1.311.2.1.4";
    private const string MessageDigest = "1.2.840.113549.1.9.4";
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0, true);
    private static readonly Asn1Tag Context1 = new(TagClass.ContextSpecific, 1, true);

    public static Signature Check(PeImage image)
    {
        var (offset, size) = image.CertificateTable;
        if (offset == 0 || size == 0) return Signature.Missing;
        if (size < 8 || (ulong)offset + size > (ulong)image.Data.Length) return Unreadable("the signature lies outside the file");
        var table = image.Data.Slice((int)offset, (int)size);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(table);
        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(table[6..]);
        if (type != 2 || length < 8 || length > size) return Unreadable("the signature entry is malformed");
        byte[] blob = table[8..(int)length].ToArray();
        try
        {
            AsnDecoder.ReadEncodedValue(blob, AsnEncodingRules.BER, out _, out _, out int used);
            var result = Verify(image, blob.AsMemory(0, used));
            // Windows ignores bytes after the signature, so data can be put there
            // without breaking it. Up to 7 bytes of padding are normal.
            return result with { HiddenBytes = Hidden(blob.AsSpan(used)) + HiddenInFurtherEntries(table, length) };
        }
        // Overflow and argument errors: what .NET on Windows throws for a certificate with an impossible key.
        catch (Exception e) when (e is AsnContentException or CryptographicException or InvalidOperationException
            or NotSupportedException or ArithmeticException or ArgumentException or FormatException)
        {
            return Unreadable(e.Message);
        }
    }

    private static Signature Unreadable(string problem) => new(SignatureState.Unreadable, Problem: problem);

    private static long Hidden(ReadOnlySpan<byte> rest) => rest.Length <= 7 || rest.IndexOfAnyExcept((byte)0) < 0 ? 0 : rest.Length;

    /// <summary>The table may hold more than one signature. What is not one, is hidden data.</summary>
    private static long HiddenInFurtherEntries(ReadOnlySpan<byte> table, uint firstLength)
    {
        long hidden = 0;
        ulong at = ((ulong)firstLength + 7) & ~7ul;
        while (at < (ulong)table.Length)
        {
            var rest = table[(int)at..];
            uint length = rest.Length >= 8 ? BinaryPrimitives.ReadUInt32LittleEndian(rest) : 0;
            if (length < 8 || length > rest.Length || BinaryPrimitives.ReadUInt16LittleEndian(rest[6..]) != 2
                || !AsnDecoder.TryReadEncodedValue(rest[8..(int)length], AsnEncodingRules.BER, out _, out _, out _, out int used))
                return hidden + Hidden(rest);
            hidden += Hidden(rest[(8 + used)..(int)length]);
            at += ((ulong)length + 7) & ~7ul;
        }
        return hidden;
    }

    private static Signature Verify(PeImage image, ReadOnlyMemory<byte> pkcs7)
    {
        var outer = new AsnReader(pkcs7, AsnEncodingRules.BER).ReadSequence();
        if (outer.ReadObjectIdentifier() != SignedData) throw new NotSupportedException("not PKCS #7 signed data");
        var signed = outer.ReadSequence(Context0).ReadSequence();
        signed.ReadInteger();
        signed.ReadSetOf();

        var contentInfo = signed.ReadSequence();
        if (contentInfo.ReadObjectIdentifier() != SpcIndirectData) throw new NotSupportedException("the signed content is not a program hash");
        var content = contentInfo.ReadSequence(Context0).ReadEncodedValue();
        var spc = new AsnReader(content, AsnEncodingRules.BER).ReadSequence();
        spc.ReadSequence();
        var digestInfo = spc.ReadSequence();
        var algorithm = HashFrom(digestInfo.ReadSequence().ReadObjectIdentifier());
        byte[] signedDigest = digestInfo.ReadOctetString();

        var certificates = new List<X509Certificate2>();
        if (signed.HasData && signed.PeekTag().HasSameClassAndValue(Context0))
        {
            var set = signed.ReadSetOf(Context0);
            while (set.HasData) certificates.Add(new X509Certificate2(set.ReadEncodedValue().ToArray()));
        }
        if (signed.HasData && signed.PeekTag().HasSameClassAndValue(Context1)) signed.ReadEncodedValue();

        var signerInfo = signed.ReadSetOf().ReadSequence();
        signerInfo.ReadInteger();
        var id = signerInfo.ReadSequence();
        byte[] issuer = id.ReadEncodedValue().ToArray();
        byte[] serial = id.ReadIntegerBytes().ToArray();
        var signer = certificates.Find(c =>
            c.IssuerName.RawData.AsSpan().SequenceEqual(issuer) && c.SerialNumberBytes.Span.SequenceEqual(serial))
            ?? throw new NotSupportedException("the signer's certificate is missing");
        var attributesHash = HashFrom(signerInfo.ReadSequence().ReadObjectIdentifier());
        byte[] attributes = signerInfo.ReadEncodedValue().ToArray();
        signerInfo.ReadSequence();
        byte[] value = signerInfo.ReadOctetString();

        byte[] actual = HashImage(image, algorithm);
        var result = new Signature(
            SignatureState.Intact,
            signer.GetNameInfo(X509NameType.SimpleName, false),
            signer.GetNameInfo(X509NameType.SimpleName, true),
            algorithm.Name, Hashes.Hex(signedDigest), Hashes.Hex(actual));

        bool genuine = ContentMatches(content, attributes, attributesHash) && KeyVerifies(signer, attributes, value, attributesHash);
        if (!genuine) return result with { State = SignatureState.Broken };
        return actual.AsSpan().SequenceEqual(signedDigest) ? result : result with { State = SignatureState.FileChanged };
    }

    private static HashAlgorithmName HashFrom(string oid) => oid switch
    {
        "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
        "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
        "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
        "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
        _ => throw new NotSupportedException($"hash algorithm {oid}"),
    };

    private static bool ContentMatches(ReadOnlyMemory<byte> content, byte[] attributes, HashAlgorithmName hash)
    {
        // The hash covers the content without its own tag and length.
        AsnDecoder.ReadEncodedValue(content.Span, AsnEncodingRules.BER, out int start, out int length, out _);
        byte[] expected = Hashes.Of(hash, content.Span.Slice(start, length));
        var set = new AsnReader(attributes, AsnEncodingRules.BER).ReadSetOf(Context0);
        while (set.HasData)
        {
            var attribute = set.ReadSequence();
            if (attribute.ReadObjectIdentifier() == MessageDigest) return attribute.ReadSetOf().ReadOctetString().AsSpan().SequenceEqual(expected);
        }
        return false;
    }

    private static bool KeyVerifies(X509Certificate2 signer, byte[] attributes, byte[] signature, HashAlgorithmName hash)
    {
        byte[] signedBytes = [0x31, .. attributes.AsSpan(1)]; // signed as a SET, stored as [0]
        if (signer.GetRSAPublicKey() is { } rsa) return rsa.VerifyData(signedBytes, signature, hash, RSASignaturePadding.Pkcs1);
        if (signer.GetECDsaPublicKey() is { } ec) return ec.VerifyData(signedBytes, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        throw new NotSupportedException("the signer's key type");
    }

    /// <summary>Hash of the file without the three places that signing itself changes.</summary>
    public static byte[] HashImage(PeImage image, HashAlgorithmName algorithm)
    {
        using var hash = IncrementalHash.CreateHash(algorithm);
        var data = image.Data;
        int afterChecksum = image.ChecksumOffset + 4;
        hash.AppendData(data[..image.ChecksumOffset]);
        if (image.SecurityDirectoryOffset is not { } directory)
        {
            hash.AppendData(data[afterChecksum..]);
            return hash.GetHashAndReset();
        }
        hash.AppendData(data[afterChecksum..directory]);
        var (offset, size) = image.CertificateTable;
        int start = directory + 8;
        if (size == 0 || offset < start || offset > data.Length)
        {
            hash.AppendData(data[start..]);
        }
        else
        {
            hash.AppendData(data[start..(int)offset]);
            hash.AppendData(data[(int)Math.Min((ulong)offset + size, (ulong)data.Length)..]);
        }
        return hash.GetHashAndReset();
    }
}
