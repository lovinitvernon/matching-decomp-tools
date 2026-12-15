"""function starts that nothing calls: virtual functions and static initializers.

  python -I tools/starts.py --check   what it would add, and which entries it would split
  python -I tools/starts.py           also writes config/<version>/discovered_starts.txt

two kinds of start can have no `bl` and no absolute pointer to them, so analysis that follows
calls and pointers never finds them, and functions.csv holds them inside the entry before:

- a vtable slot's function (tools/rtti.py's vtables.csv): it is reached only through the
  vtable. the slot word gives the mode (its low bit: thumb).
- a static initializer of the executable: armcc's .init_array holds relative entries
  (target - entry address), not pointers. it is the one run of words that each lead into
  the code, with a zero word or the segment's end on each side, at least 8 long, half or
  more of whose targets are already starts. two such runs, or none, and no init array is
  taken: a run of relative offsets elsewhere can look the same.

a start found here is a start only: its body (where its instructions end) is not known
until the function table is rebuilt (tools/functable.py merges discovered_starts.txt as it
does extra_starts.txt, with body 0). the entry it splits keeps its start and ends at the new
one. --check writes build/<version>/starts.txt: each new start, its source, and the entry it
splits with that entry's size before and after.

addresses only.
"""
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import functable

PATH = config.CONFIG / "discovered_starts.txt"


def relative_runs(word, lo, hi, in_code):
    """[(start, end)] of the maximal runs of words in [lo, hi) that each lead into the code
    once added to their own address, bounded on each side by a zero word or by the end of
    the range (armcc puts .init_array last in its segment)."""
    runs, at = [], lo
    while at < hi:
        w = word(at)
        if not w or not in_code((at + w) & 0xFFFFFFFF):
            at += 4
            continue
        end = at
        while end < hi and word(end) and in_code((end + word(end)) & 0xFFFFFFFF):
            end += 4
        if (at == lo or word(at - 4) == 0) and (end == hi or word(end) == 0):
            runs.append((at, end))
        at = end
    return runs


def init_array(word, ranges, in_code, starts, minimum=8, share=0.5):
    """(start, end, [targets]) of the init array, or None: the one zero-bounded relative run at
    least minimum long with share of its targets already in starts (targets keep bit 0)."""
    found = []
    for lo, hi in ranges:
        for a, b in relative_runs(word, lo, hi, in_code):
            if (b - a) // 4 < minimum:
                continue
            targets = [(at + word(at)) & 0xFFFFFFFF for at in range(a, b, 4)]
            known = sum(1 for t in targets if t & ~1 in starts)
            if known >= share * len(targets):
                found.append((a, b, targets))
    return found[0] if len(found) == 1 else None


def slot_targets(rows, slot_word):
    """{(module, address): thumb} of the vtable slots of vtables.csv rows that are this
    program's code. slot_word(module, address of the slot) gives the slot's word as loaded
    (None: not a function of the module, an import)."""
    out = {}
    for r in rows:
        if not r["target"].startswith(r["module"] + ":"):
            continue
        w = slot_word(r["module"], int(r["vtable"], 16) + 4 * int(r["slot"]))
        if w is not None:
            out[(r["module"], w & ~1)] = bool(w & 1)
    return out


def new_starts(found, table, code_range):
    """{(module, address): (thumb, source)} of the starts in found ({key: (thumb, source)})
    that are in the module's code and not yet starts of table ({module: {start: entry}})."""
    out = {}
    for (module, at), info in found.items():
        lo, hi = code_range(module)
        if lo <= at < hi and at not in table.get(module, {}):
            out[(module, at)] = info
    return out


def splits(new, table):
    """[(module, host start, host end, new start)] of the entries a new start falls inside."""
    out = []
    for (module, at) in sorted(new):
        funcs = table.get(module, {})
        host = max((s for s in funcs if s < at), default=None)
        if host is not None and at < funcs[host][0]:
            out.append((module, host, funcs[host][0], at))
    return out


def main():
    config.options(__doc__, "--check")
    table = functable.table()
    if not table:
        raise SystemExit(f"no {functable.PATH}: run tools/functable.py first")
    images = {}

    def image(module):
        if module not in images:
            images[module] = config.Image(module)
        return images[module]

    def slot_word(module, at):
        im = image(module)
        if module == "code.bin":
            return im.word(at)
        loaded = im.reloc(at)
        return loaded[1] if loaded and loaded[0] == "here" else None

    found = {}
    path = config.CONFIG / "vtables.csv"
    if path.exists():
        with open(path, encoding="utf-8", newline="") as f:
            for key, thumb in slot_targets(csv.DictReader(f), slot_word).items():
                found.setdefault(key, (thumb, "vtable"))
    else:
        print(f"no {path}: run tools/rtti.py for the vtable slots")

    exe = image("code.bin")
    starts = set(table.get("code.bin", {}))
    ranges = [(exe.ro, exe.ro + exe.ro_size), (exe.rw, exe.rw + exe.rw_size)]
    arr = init_array(exe.word, ranges, exe.in_text, starts)
    if arr:
        a, b, targets = arr
        print(f"init array {a:08X}..{b:08X}: {len(targets)} entries")
        for t in targets:
            found.setdefault(("code.bin", t & ~1), (bool(t & 1), "init_array"))
    else:
        print("no init array taken (none, or more than one candidate)")

    new = new_starts(found, table, functable.code_range)
    split = splits(new, table)
    print(f"{len(new)} new starts ({sum(1 for v in new.values() if v[1] == 'vtable')} vtable slots, "
          f"{sum(1 for v in new.values() if v[1] == 'init_array')} init array), splitting {len({(m, h) for m, h, _, _ in split})} entries")
    lines = [f"{m} {at:08X}{' thumb' if thumb else ''}  # {source}" for (m, at), (thumb, source) in sorted(new.items())]
    if "--check" in sys.argv:
        config.BUILD.mkdir(parents=True, exist_ok=True)
        out = config.BUILD / "starts.txt"
        report = lines + [""] + [f"{m} {h:08X}..{e:08X} ({e - h} B) -> {h:08X}..{at:08X} ({at - h} B), new {at:08X}"
                                 for m, h, e, at in split]
        out.write_text("\n".join(report) + "\n", encoding="utf-8")
        print(f"wrote {out}")
        return
    text = "\n".join(["# written by tools/starts.py: starts nothing calls (merged by tools/functable.py)"] + lines) + "\n"
    if not PATH.exists() or PATH.read_text(encoding="utf-8") != text:
        PATH.write_text(text, encoding="utf-8")
        print(f"wrote {PATH}")


if __name__ == "__main__":
    main()
