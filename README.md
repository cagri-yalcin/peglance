# 🪟 PEGlance

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/peglance/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/peglance/actions/workflows/tests.yml)
![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4)
![packages](https://img.shields.io/badge/NuGet_packages-none-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**Look at a Windows program without running it.** Was it changed after it was signed?
Are its protections switched on? Is it packed? A single C# program with no packages
that works on Windows and Linux.

![PEGlance on two copies of the same Microsoft DLL. In the first, one bit was changed: a red HIGH finding says the file was changed after it was signed. The second is untouched and has nothing to report](docs/demo.png)

Both files above are the same Microsoft DLL. In the first, one bit was flipped.

## Use it

Download `peglance.exe` from [Releases](https://github.com/cagri-yalcin/peglance/releases)
(nothing else to install), or build it with the .NET 8 SDK:

```console
$ dotnet build src/PEGlance -c Release
$ dotnet src/PEGlance/bin/Release/net8.0/peglance.dll setup.exe
```

| | |
|---|---|
| `peglance FILE` | the facts and the findings, each with its reason |
| `peglance -v FILE` | also sections with their entropy, and imported libraries |
| `peglance --quiet FOLDER` | search a folder, show only files with a medium or high finding |
| `peglance --json FOLDER` | everything, for another program |
| `peglance --fail-on medium dist/` | exit code 1 on a finding, for a build pipeline |

## What it looks for

| Level | Finding |
|---|---|
| **high** | changed after signing · signature not made by the named signer · starts outside its own code |
| **medium** | no ASLR, or ASLR that cannot work because relocations are missing · no DEP (32-bit) · code that can be rewritten · packed or encrypted code · data hidden behind the signature · imports that together allow process injection or download-and-run · damaged import table |
| **info** | no Control Flow Guard · no SafeSEH · code that runs before the entry point · extra data at the end · wrong checksum · a build path that names a user · no signature |

A finding is a fact with its usual explanations, not a verdict. For example
`win32process.pyd` from pywin32 gets "can place code in other programs", which is true,
and it is not malware. That is why such findings stop at *medium*.

One function name alone never causes a finding; almost every program imports
something that sounds dangerous.

### How the signature is checked

Three links have to hold, and PEGlance computes all of them:

1. the file's own hash is the one written in the signature,
2. the hash of that content is the one in the signed attributes,
3. the signer's public key verifies those attributes.

If 1 fails, the file was changed. If 2 or 3 fails, someone put another name on it.
Bytes added *behind* a signature break none of the three, and Windows accepts them
by default, so they are reported separately.

## How it is checked

| Check | Result |
|---|---|
| Own tests | 35, with programs written by the test itself and signed with throwaway keys |
| Damaged files | 40,000 randomly broken files: every one gets an answer or a clear refusal, none crashes the tool |
| [LIEF](https://lief.re) and [pefile](https://github.com/erocarrera/pefile) | over 2,800 real files, 1,274 of them signed: same sections, entropy, imports, imphash, checksum, file hash and signature verdict |
| Windows itself | every push compares the signature verdict with `Get-AuthenticodeSignature` on a Windows machine, for installed programs and for copies with one byte changed; the first run had no difference in 589 and 55 files |

Two bugs these found before release: a function list that runs to the end of the file
without a terminator was called complete, and a certificate with an impossible key
crashed the tool, but only on Windows.

You can repeat the comparisons with `scripts/compare.py` and
`scripts/compare_with_windows.ps1`.

## What it does not do

- **It does not say whether to trust the signer.** "Intact" means the file and the
  signature fit together. Anyone can make a certificate that says "Microsoft".
  Whether it leads to a trusted root, has expired or was revoked is for Windows to
  answer: `Get-AuthenticodeSignature file.exe`.
- **Catalog signatures are not seen.** Many files that belong to Windows are signed in a
  separate file and show up here as unsigned.
- If a file has more than one signature, the first one is checked.
- It reads headers, not code. A program with no findings can still be harmful, and
  a packed one shows little of what it really does.
- `peglance.exe` in the releases is itself not signed. Its SHA-256 is next to it, and
  the [workflow](.github/workflows/release.yml) that builds it is in this repository.

## Türkçe özet

PEGlance bir Windows programını **çalıştırmadan** inceler: imzalandıktan sonra
değiştirilmiş mi, ASLR/DEP/CFG korumaları açık mı, paketlenmiş mi, başka bir
sürece kod yerleştirebilecek işlevleri var mı? Her bulgunun yanında nedeni ve masum
açıklaması da yazar. C# / .NET 8, hiçbir NuGet paketi kullanmaz.
Sonuçlar 2.800'den fazla gerçek dosyada LIEF ve pefile ile, her gönderimde de Windows'un kendi
imza denetimiyle karşılaştırılır. İmzalayana güvenilip güvenilmeyeceğini söylemez.

## License

MIT. The table of function numbers in `Ordinals.cs` comes from the `ordlookup` module
of pefile (MIT, © Ero Carrera).

Built with the help of Claude (AI); every claim above is backed by a test or a
command you can run.
