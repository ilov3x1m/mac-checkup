"""Checks our virus scanner against the official YARA engine.

Our scanner is written from scratch, so it needs an independent referee. This script
builds small harmless files that contain the patterns from Apple's rules (some complete,
some with pieces missing or changed), scans them with both programs, and compares.

    python3 -m venv /tmp/yara && /tmp/yara/bin/pip install yara-x
    swift build -c release
    /tmp/yara/bin/python scripts/compare_with_yara.py

The files are not viruses: they hold fragments of patterns and random filler, not programs.
"""
import pathlib
import random
import re
import subprocess
import sys
import tempfile

import yara_x

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = pathlib.Path("/var/protected/xprotect/XProtect.bundle/Contents/Resources")
if not RULES.exists():
    RULES = pathlib.Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources")
MAGIC = {"Macho": b"\xcf\xfa\xed\xfe", "Shebang": b"#!/bin/sh\n", "OSACompiled": b"FasdUAS 1.101.10", "PE": b"MZ"}


def one_of_the_byte_strings(text, rng):
    """Turns '{ 6d ?? [2-4] ( 01 | 02 ) }' into bytes that fit it."""
    text = re.sub(r"//.*", "", text)
    while "(" in text:
        text = re.sub(r"\(([^()]*)\)", lambda m: rng.choice(m[1].split("|")), text)
    out = bytearray()
    for token in re.findall(r"\[[^\]]*\]|[0-9a-fA-F?]{2}", text):
        if token[0] == "[":
            low, dash, high = token[1:-1].replace(" ", "").partition("-")
            low = int(low or 0)
            high = int(high) if high else low + 5 if dash else low
            out += rng.randbytes(rng.randint(low, high))
        else:
            out.append(int("".join(rng.choice("0123456789abcdef") if c == "?" else c for c in token), 16))
    return bytes(out)


def strings_of(rule, rng):
    part = re.search(r"strings:(.*?)\n\s*condition:", rule, re.S)
    if not part:
        return []
    found = []
    for name, value in re.findall(r'\$(\w*)\s*=\s*(\{[^}]*\}|"(?:\\.|[^"\\])*"[^\n]*)', part[1]):
        if value[0] == "{":
            found.append(one_of_the_byte_strings(value, rng))
            continue
        literal, options = re.match(r'"((?:\\.|[^"\\])*)"(.*)', value).groups()
        data = re.sub(rb"\\(x[0-9a-fA-F]{2}|.)", lambda m: bytes([int(m[1][1:], 16)]) if m[1][:1] == b"x" else
                      {b"n": b"\n", b"t": b"\t", b"r": b"\r"}.get(m[1], m[1]), literal.encode())
        if "nocase" in options and rng.random() < 0.5:
            data = data.swapcase()
        if "wide" in options and ("ascii" not in options or rng.random() < 0.5):
            data = b"".join(bytes([b, 0]) for b in data)
        found.append(data)
    return found


def samples(rule, rng):
    condition = re.search(r"condition:(.*)", rule, re.S)[1]
    start = next((magic for word, magic in MAGIC.items() if re.search(rf"\b{word}\b", condition)), b"")
    parts = strings_of(rule, rng)
    glue = lambda: rng.choice([b"\0", b" ", b"\n", rng.randbytes(3), b"x"])
    whole = lambda items: start + b"".join(glue() + item for item in items)
    yield whole(parts)                                             # everything present
    yield b"".join(item + glue() for item in parts)                # no file type at the start
    yield whole(rng.sample(parts, len(parts)) * 2)                 # other order, everything twice
    if parts:
        missing = rng.randrange(len(parts))
        yield whole(parts[:missing] + parts[missing + 1:])         # one piece missing
        broken = bytearray(whole(parts))
        broken[rng.randrange(len(start), len(broken))] ^= 1        # one bit changed
        yield bytes(broken)


def main():
    rng = random.Random(7)
    referees, sources = [], []
    for name in ("XProtect.yara", "XPScripts.yr"):
        text = (RULES / name).read_text(errors="replace")
        compiler = yara_x.Compiler(relaxed_re_syntax=True)
        compiler.add_source(text)
        referees.append(compiler.build())
        sources += re.split(r"(?m)^(?=(?:private |global )*rule )", text)[1:]

    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder).resolve()
        number = 0
        for rule in sources:
            for data in samples(rule, rng):
                if data:
                    (folder / f"{number:05}").write_bytes(data)
                    number += 1
        extra = [pathlib.Path(p) for p in sys.argv[1:]]            # real files to compare as well
        for path in extra:
            (folder / f"real-{path.name}").write_bytes(path.read_bytes())

        output = subprocess.run([ROOT / ".build/release/MacCheckup", "--matches", folder], capture_output=True, text=True, check=True).stdout
        ours = {pathlib.Path(line.split("\t")[0]).name: set(line.split("\t")[1:]) for line in output.splitlines() if line.startswith("/")}
        wrong = matched = 0
        seen = set()
        for path in sorted(folder.iterdir()):
            data = path.read_bytes()
            expected = {match.identifier for referee in referees for match in yara_x.Scanner(referee).scan(data).matching_rules}
            matched += bool(expected)
            seen |= expected
            if ours.get(path.name) != expected:
                wrong += 1
                if wrong <= 10:
                    print(f"{path.name}: only YARA {sorted(expected - ours.get(path.name, set()))}, only ours {sorted(ours.get(path.name, set()) - expected)}")
    print(output.splitlines()[-1])
    print(f"{number + len(extra)} files, {matched} match at least one rule, {len(seen)} of {len(sources)} rules triggered, {wrong} disagreements")
    sys.exit(1 if wrong else 0)


main()
