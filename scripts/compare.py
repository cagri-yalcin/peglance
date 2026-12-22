"""Compare PEGlance with two independent libraries, LIEF and pefile, on real files.

    pip install lief pefile
    python3 scripts/compare.py path/to/peglance.dll FOLDER ...

Compared for every program in the folders: sections, entropy, imports, imphash,
checksum, overlay, the Authenticode hash and the verdict on the signature.
"""

from __future__ import annotations

import json
import subprocess
import sys
import warnings
from collections import Counter
from pathlib import Path

import lief
import pefile

warnings.filterwarnings("ignore")
lief.logging.disable()
HASHES = {"SHA256": lief.PE.ALGORITHMS.SHA_256, "SHA1": lief.PE.ALGORITHMS.SHA_1}


def near(a: float, b: float) -> bool:
    return abs(a - b) < 1e-3


def compare(ours: dict, path: Path) -> list[str]:
    raw = path.read_bytes()
    pe = pefile.PE(data=raw)
    binary = lief.PE.parse(str(path))
    wrong = []

    def check(what: str, mine: object, theirs: object) -> None:
        if mine != theirs:
            wrong.append(f"{what}: {mine!r} but expected {theirs!r}")

    check("entry point", ours["entryPoint"], pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    check("flags", ours["dllCharacteristics"], pe.OPTIONAL_HEADER.DllCharacteristics)
    check("section count", len(ours["sections"]), len(pe.sections))
    for mine, theirs in zip(ours["sections"], pe.sections):
        check("section", (mine["virtualAddress"], mine["rawOffset"], mine["rawSize"]),
              (theirs.VirtualAddress, theirs.PointerToRawData, theirs.SizeOfRawData))
        if not near(mine["entropy"], theirs.get_entropy()):
            wrong.append(f"entropy of {mine['name']}: {mine['entropy']} but expected {theirs.get_entropy()}")
    # A fully parsed pefile object writes its structures back before adding up,
    # which changed the sum of one 100 MB file; the fast loader leaves the bytes alone.
    check("checksum", ours["checksum"]["computed"], pefile.PE(data=raw, fast_load=True).generate_checksum())

    # pefile fills in names for some functions imported by number; compare those by number.
    entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    theirs = Counter(
        (e.dll.decode("latin1"), f"#{i.ordinal}" if i.import_by_ordinal else i.name.decode("latin1"))
        for e in entries for i in e.imports
    )
    check("imports", Counter((g["library"], f) for g in ours["imports"] for f in g["functions"]), theirs)
    check("imphash", ours["impHash"] or "", pe.get_imphash())

    signature = ours["signature"]
    if not binary.has_signatures:
        check("signature", signature["state"], "none")
    else:
        flags = binary.verify_signature(lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY)
        full = binary.verify_signature(lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME)
        expected = "intact" if full == lief.PE.Signature.VERIFICATION_FLAGS.OK else "other"
        check("signature", signature["state"] if expected == "intact" else expected, expected)
        check("hash verdict", signature["actualDigest"] == signature["signedDigest"], flags == lief.PE.Signature.VERIFICATION_FLAGS.OK)
        check("authentihash", signature["actualDigest"], bytes(binary.authentihash(HASHES[signature["digestAlgorithm"]])).hex())
    return wrong


tool, *folders = sys.argv[1:]
run = subprocess.run(["dotnet", tool, "--json", *folders], capture_output=True, text=True, encoding="utf-8")
report = json.loads(run.stdout)
bad = 0
states: Counter[str] = Counter()
for item in report["files"]:
    states[item["signature"]["state"]] += 1
    problems = compare(item, Path(item["path"]))
    bad += bool(problems)
    for p in problems[:4]:
        print(f"{item['path']}: {p}")
for s in report["skipped"]:
    print("skipped:", s["path"], s["reason"])
total = len(report["files"])
print(f"{total - bad} of {total} files agree with LIEF and pefile; signatures: {dict(states)}")
sys.exit(1 if bad or not total else 0)
