using System.Security.Cryptography.X509Certificates;

namespace PEGlance.Tests;

internal static class SignatureTests
{
    private static readonly X509Certificate2 Key = Signer.Certificate("Example Software");
    private static readonly byte[] Program = new PeBuilder().Build();

    private static Analysis Look(byte[] data) => Analyzer.Analyze("test.exe", data);
    private static bool Has(Analysis a, string code) => a.Findings.Any(f => f.Code == code);

    public static void Unsigned_file_says_so()
    {
        var a = Look(Program);
        Check.Equal(SignatureState.None, a.Signature.State);
        Check.True(Has(a, "unsigned"), "info finding");
    }

    public static void Signed_file_is_intact_and_names_the_signer()
    {
        var a = Look(Signer.Sign(Program, Key));
        Check.Equal(SignatureState.Intact, a.Signature.State);
        Check.Equal("Example Software", a.Signature.Signer);
        Check.Equal(0, a.Findings.Count, "findings");
        Check.Equal(0L, a.Image.OverlaySize, "the signature is not extra data");
    }

    public static void Elliptic_curve_signatures_work()
    {
        using var ec = Signer.Certificate("Egri", ec: true);
        Check.Equal(SignatureState.Intact, Look(Signer.Sign(Program, ec)).Signature.State);
    }

    /// <summary>Every byte outside the three excluded places must count.</summary>
    public static void Any_changed_byte_is_noticed()
    {
        byte[] signed = Signer.Sign(Program, Key);
        var image = new PeImage(signed);
        int directory = image.SecurityDirectoryOffset!.Value, missed = 0, tried = 0;
        for (int i = 64; i < Program.Length; i += 7)
        {
            if (i >= image.ChecksumOffset && i < image.ChecksumOffset + 4 || i >= directory && i < directory + 8) continue;
            byte[] changed = [.. signed];
            changed[i] ^= 0x01;
            tried++;
            try { if (Authenticode.Check(new PeImage(changed)).State == SignatureState.Intact) missed++; }
            catch (PeFormatException) { }
        }
        Check.True(tried > 1000, "enough places tried");
        Check.Equal(0, missed, "changes that went unnoticed");
    }

    public static void Checksum_may_change_after_signing()
    {
        byte[] signed = Signer.Sign(Program, Key);
        signed[new PeImage(signed).ChecksumOffset] = 9;
        Check.Equal(SignatureState.Intact, Look(signed).Signature.State);
    }

    public static void Changed_file_is_a_high_finding()
    {
        byte[] signed = Signer.Sign(Program, Key);
        signed[0x410] ^= 0xff;
        var a = Look(signed);
        Check.Equal(SignatureState.FileChanged, a.Signature.State);
        Check.Equal(Level.High, a.Findings.Single(f => f.Code == "changed-after-signing").Level);
    }

    public static void Data_added_at_the_end_is_noticed()
    {
        byte[] signed = [.. Signer.Sign(Program, Key), .. "eklendi!"u8];
        Check.Equal(SignatureState.FileChanged, Look(signed).Signature.State);
    }

    public static void Signature_copied_from_another_program_does_not_fit()
    {
        byte[] donor = Signer.Sign(new PeBuilder { Pdb = "a.pdb" }.Build(), Key);
        byte[] copied = [.. Program, .. donor.AsSpan(Program.Length)];
        int directory = new PeImage(copied).SecurityDirectoryOffset!.Value;
        donor.AsSpan(directory, 8).CopyTo(copied.AsSpan(directory));
        Check.Equal(SignatureState.FileChanged, Look(copied).Signature.State);
    }

    public static void Forged_signer_name_is_broken()
    {
        using var known = Signer.Certificate("Taninmis Firma");
        var a = Look(Signer.Sign(Program, Key, claimed: known));
        Check.Equal(SignatureState.Broken, a.Signature.State);
        Check.True(Has(a, "broken-signature"), "high finding");
    }

    public static void Data_hidden_inside_the_entry_is_reported()
    {
        var a = Look(Signer.Sign(Program, Key, hidden: [.. Enumerable.Repeat((byte)'x', 500)]));
        Check.Equal(SignatureState.Intact, a.Signature.State);
        Check.Equal(500L, a.Signature.HiddenBytes);
        Check.True(Has(a, "data-in-signature"), "medium finding");
    }

    public static void Data_hidden_after_the_entry_is_reported()
    {
        var a = Look(Signer.Sign(Program, Key, after: [.. Enumerable.Repeat((byte)'x', 504)]));
        Check.Equal(SignatureState.Intact, a.Signature.State);
        Check.Equal(504L, a.Signature.HiddenBytes);
    }

    public static void Second_signature_is_not_hidden_data()
    {
        byte[] once = Signer.Sign(Program, Key);
        var twice = Look(Signer.Sign(Program, Key, after: once[Program.Length..]));
        Check.Equal(0L, twice.Signature.HiddenBytes);
    }

    public static void Zero_padding_is_not_hidden_data() =>
        Check.Equal(0L, Look(Signer.Sign(Program, Key, hidden: new byte[64])).Signature.HiddenBytes);

    public static void Table_outside_the_file_is_unreadable()
    {
        byte[] signed = Signer.Sign(Program, Key);
        Check.Equal(SignatureState.Unreadable, Look(signed[..^64]).Signature.State);
    }

    public static void Garbage_instead_of_a_signature_is_unreadable()
    {
        byte[] signed = Signer.Sign(Program, Key);
        signed.AsSpan(Program.Length + 8).Fill(0x30);
        Check.Equal(SignatureState.Unreadable, Look(signed).Signature.State);
    }
}
