"""Match the trivial getters and setters: a member's address, one field, one constant.

  python -I tools/getters.py [--modules M,M] [--dry-run] [--jobs N] [--limit N]

Reads config/<main>/functions.csv and, for every unmatched ARM entry of the named modules
(all of them by default) that scripts/scan.py calls a whole function of two instructions
ending in `bx lr`, recognises one shape:

    add r0, r0, #N                    the address of the member at +N
    ldr r0, [r0, #N]                  that word, read            (u32)
    ldrb r0, [r0, #N]                 that byte, read            (u8)
    ldrh r0, [r0, #N]                 that halfword, read        (u16)
    ldrsb r0, [r0, #N]                that byte, signed, read    (s8)
    ldrsh r0, [r0, #N]                that halfword, signed, read(s16)
    str r1, [r0, #N]                  that word, written         (u32)
    strb r1, [r0, #N]                 that byte, written         (u8)
    strh r1, [r0, #N]                 that halfword, written     (u16)
    mov r0, #N                        that constant              (u32)

writes src/<module>/unsorted/f_<module>_<addr>.cpp (src/main/unsorted/sub_<addr>.cpp for
code.bin, whose functions have no module name) and checks it with tools/match.py check and
tools/honest.py. A source is kept only when both say MATCH and no trick; otherwise the file is
removed again. Files are grouped by module, so a module's matches can be committed together.

The type of a field comes from the width and sign of its load or store, and its name from its
offset: both are guesses (AGENTS.md). A constant's return type is a guess too.

Nothing here reads the game's bytes for anything but the shape: the source is written from
what the function does, never from a listing.
"""
import argparse
import csv
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "scripts"))
import config  # noqa: E402
import match  # noqa: E402
import scan  # noqa: E402

GUESS = "// The class, its fields and their names are guesses: only the offsets are the game's.\n"
IMM = r"(?:-?0x[0-9a-f]+|-?\d+)"
GET = re.compile(rf"^(ldr|ldrb|ldrh|ldrsb|ldrsh) r0, \[r0(?:, #({IMM}))?\]$")
SET = re.compile(rf"^(str|strb|strh) r1, \[r0(?:, #({IMM}))?\]$")
ADD = re.compile(rf"^add r0, r0, #({IMM})$")
MOV = re.compile(rf"^mov r0, #({IMM})$")
TYPE = {"ldr": "u32", "ldrb": "u8", "ldrh": "u16", "ldrsb": "s8", "ldrsh": "s16",
        "str": "u32", "strb": "u8", "strh": "u16"}


def shape_of(insns):
    """(shape, offset, type) of a two-instruction getter, or None."""
    if len(insns) != 2 or insns[1].mnemonic != "bx" or insns[1].op_str != "lr":
        return None
    first = f"{insns[0].mnemonic} {insns[0].op_str}"
    for shape, pattern in (("addr", ADD), ("get", GET), ("set", SET), ("const", MOV)):
        m = pattern.match(first)
        if m:
            kind = m.group(1) if shape in ("get", "set") else None
            off = int(m.group(2), 0) if shape in ("get", "set") and m.group(2) else \
                int(m.group(1), 0) if shape in ("addr", "const") else 0
            if off < 0:
                return None
            return shape, off, TYPE.get(kind, "u32")
    return None


def symbol(module, addr):
    return f"f_{module}_{addr:08X}" if module != "code.bin" else f"sub_{addr:08X}"


def path_of(module, addr):
    folder = "main" if module == "code.bin" else module
    return f"src/{folder}/unsorted/{symbol(module, addr)}.cpp"


def source_text(e):
    """the source of one entry: its class, its field and what the function does with it."""
    module, addr, name, off, t = e["module"], e["addr"], e["sym"], e["off"], e["type"]
    cls = f"Unk_{addr:08X}"
    mark = f"//! {module}:0x{addr:08X} {name}"
    head = f'#include "types.h"\n\n'
    if e["shape"] == "const":
        return (f'{head}// the constant the function answers; its return type is a guess\n'
                f'{mark}\nu32 {name}() {{ return {off}; }}\n')
    pad = f"    u8 unk_0[0x{off:X}];\n" if off else ""
    if e["shape"] == "addr":
        part = f"{cls}_Part"
        return (f'{head}{GUESS}\nstruct {part} {{ u32 unk_0; }};\n\n'
                f'class {cls} {{\n{pad}    {part} m_part;\npublic:\n    {part}* {name}();\n}};\n\n'
                f'// the address of a member at +0x{off:x}\n{mark}\n'
                f'{part}* {cls}::{name}() {{ return &m_part; }}\n')
    field = f"m_{off:x}"
    if e["shape"] == "get":
        return (f'{head}{GUESS}\nclass {cls} {{\n{pad}    {t} {field};\npublic:\n'
                f'    {t} {name}();\n}};\n\n'
                f'// the {t} at +0x{off:x}, read\n{mark}\n'
                f'{t} {cls}::{name}() {{ return {field}; }}\n')
    return (f'{head}{GUESS}\nclass {cls} {{\n{pad}    {t} {field};\npublic:\n'
            f'    void {name}({t} v);\n}};\n\n'
            f'// the {t} at +0x{off:x}, written\n{mark}\n'
            f'void {cls}::{name}({t} v) {{ {field} = v; }}\n')


def candidates(modules, limit=0):
    """the unmatched entries of the given modules that have one of the shapes above."""
    with open(config.CONFIG / "functions.csv", newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r["module"] in modules and r["mode"] == "arm"]
    starts = {}
    for r in rows:
        starts.setdefault(r["module"], set()).add(int(r["start"], 16))
    done, skip = scan.matched(), scan.skipped()
    found = []
    for r in rows:
        module, addr, body = r["module"], int(r["start"], 16), int(r["body"])
        if (module, addr) in done or (module, addr) in skip:
            continue
        image, here, _ = match.locate(f"{module}:0x{addr:X}")
        kind, _, insns, _ = scan.analyse(image, here, body, starts[module])
        if kind != "func":
            continue
        shape = shape_of(insns)
        if shape is None:
            continue
        found.append(dict(module=module, addr=addr, sym=symbol(module, addr), shape=shape[0],
                          off=shape[1], type=shape[2], body=body))
        if limit and len(found) >= limit:
            break
    return found


def check(entry, jobs=8):
    """write the entry's source and check it; (status, why) and the file when it is a match."""
    rel = path_of(entry["module"], entry["addr"])
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source_text(entry), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, "-I", "tools/match.py", "check", rel,
                        f'{entry["module"]}:0x{entry["addr"]:08X}', "--sym", entry["sym"]],
                       capture_output=True, text=True, cwd=ROOT)
    out = r.stdout + r.stderr
    m = re.search(r"RESULT: (\S+)", out)
    status = m.group(1) if m else "ERROR"
    if status == "MATCH":
        h = subprocess.run([sys.executable, "-I", "tools/honest.py", rel],
                           capture_output=True, text=True, cwd=ROOT)
        if h.returncode != 0:
            status = "HACK"
    if status != "MATCH":
        path.unlink()
        return entry, status, out.strip().replace("\n", " | ")[:300]
    return entry, status, ""


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--modules", default="", help="modules to scan (default: all)")
    ap.add_argument("--dry-run", action="store_true", help="list the candidates, write nothing")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    with open(config.CONFIG / "functions.csv", newline="", encoding="utf-8") as fh:
        every = sorted({r["module"] for r in csv.DictReader(fh)})
    modules = set(args.modules.split(",")) if args.modules else set(every)
    todo = candidates(modules, args.limit)
    print(f"{len(todo)} candidates in {len(modules)} modules", file=sys.stderr)
    if args.dry_run:
        for e in todo:
            print(f'{e["module"]:9} {e["addr"]:08X} {e["shape"]:5} +0x{e["off"]:X} {e["type"]}')
        return
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(check, todo))
    by_module = {}
    for entry, status, why in results:
        by_module.setdefault(entry["module"], []).append((entry, status, why))
    kept = 0
    for module in sorted(by_module):
        rows = by_module[module]
        ok = [e for e, s, _ in rows if s == "MATCH"]
        kept += len(ok)
        print(f'{module:9} {len(ok):3} of {len(rows):3} match')
        for entry, status, why in rows:
            if status != "MATCH":
                print(f'    {entry["addr"]:08X} {entry["shape"]:5} {status:7} {why}')
    print(f"{kept} of {len(todo)} matched", file=sys.stderr)


if __name__ == "__main__":
    main()
