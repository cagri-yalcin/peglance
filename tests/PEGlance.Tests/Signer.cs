using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PEGlance.Tests;

/// <summary>Signs a test program with a throwaway key, the way signtool lays it out.</summary>
internal static class Signer
{
    private const string Sha256 = "2.16.840.1.101.3.4.2.1";
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0, true);

    public static X509Certificate2 Certificate(string name, bool ec = false)
    {
        var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        if (ec)
        {
            using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return new CertificateRequest($"CN={name}", curve, HashAlgorithmName.SHA256).CreateSelfSigned(from, from.AddYears(5));
        }
        using var rsa = RSA.Create(2048);
        return new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(from, from.AddYears(5));
    }

    /// <param name="claimed">Certificate to put in the file instead of the signer's, to forge a name.</param>
    /// <param name="hidden">Bytes to add inside the signature entry, after the signature.</param>
    /// <param name="after">Bytes to add in the certificate table, after the entry.</param>
    public static byte[] Sign(byte[] program, X509Certificate2 key, X509Certificate2? claimed = null, byte[]? hidden = null, byte[]? after = null)
    {
        while (program.Length % 8 != 0) program = [.. program, 0];
        byte[] pkcs7 = Pkcs7(Authenticode.HashImage(new PeImage(program), HashAlgorithmName.SHA256), key, claimed ?? key);
        byte[] entry = [.. new byte[8], .. pkcs7, .. hidden ?? []];
        BinaryPrimitives.WriteUInt32LittleEndian(entry, (uint)entry.Length);
        entry[5] = 2;
        entry[6] = 2;
        while (entry.Length % 8 != 0) entry = [.. entry, 0];
        entry = [.. entry, .. after ?? []];
        byte[] signed = [.. program, .. entry];
        int directory = new PeImage(program).SecurityDirectoryOffset!.Value;
        BinaryPrimitives.WriteUInt32LittleEndian(signed.AsSpan(directory), (uint)program.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(signed.AsSpan(directory + 4), (uint)entry.Length);
        return signed;
    }

    private static byte[] Pkcs7(byte[] digest, X509Certificate2 key, X509Certificate2 claimed)
    {
        void Algorithm(AsnWriter w, string oid)
        {
            using (w.PushSequence()) { w.WriteObjectIdentifier(oid); w.WriteNull(); }
        }
        var spc = new AsnWriter(AsnEncodingRules.DER);
        using (spc.PushSequence())
        {
            using (spc.PushSequence()) spc.WriteObjectIdentifier("1.3.6.1.4.1.311.2.1.15");
            using (spc.PushSequence()) { Algorithm(spc, Sha256); spc.WriteOctetString(digest); }
        }
        byte[] content = spc.Encode();
        AsnDecoder.ReadEncodedValue(content, AsnEncodingRules.DER, out int start, out int length, out _);

        void Attributes(AsnWriter w, Asn1Tag? tag)
        {
            using (w.PushSetOf(tag))
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.3");
                    using (w.PushSetOf()) w.WriteObjectIdentifier("1.3.6.1.4.1.311.2.1.4");
                }
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.4");
                    using (w.PushSetOf()) w.WriteOctetString(SHA256.HashData(content.AsSpan(start, length)));
                }
            }
        }
        var toSign = new AsnWriter(AsnEncodingRules.DER);
        Attributes(toSign, null);
        bool ec = key.GetECDsaPrivateKey() is not null;
        byte[] value = ec
            ? key.GetECDsaPrivateKey()!.SignData(toSign.Encode(), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
            : key.GetRSAPrivateKey()!.SignData(toSign.Encode(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier("1.2.840.113549.1.7.2");
            using (w.PushSequence(Context0))
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                using (w.PushSetOf()) Algorithm(w, Sha256);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.3.6.1.4.1.311.2.1.4");
                    using (w.PushSequence(Context0)) w.WriteEncodedValue(content);
                }
                using (w.PushSetOf(Context0)) w.WriteEncodedValue(claimed.RawData);
                using (w.PushSetOf())
                using (w.PushSequence())
                {
                    w.WriteInteger(1);
                    using (w.PushSequence())
                    {
                        w.WriteEncodedValue(claimed.IssuerName.RawData);
                        w.WriteInteger(claimed.SerialNumberBytes.Span);
                    }
                    Algorithm(w, Sha256);
                    Attributes(w, Context0);
                    if (ec) using (w.PushSequence()) w.WriteObjectIdentifier("1.2.840.10045.4.3.2");
                    else Algorithm(w, "1.2.840.113549.1.1.1");
                    w.WriteOctetString(value);
                }
            }
        }
        return w.Encode();
    }
}
