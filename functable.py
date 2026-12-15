"""the function table, from the Ghidra project.

  python -I tools/functable.py            writes config/<version>/functions.csv
  python -I tools/functable.py --update   the file there with the starts below added and
                                          left out, each changed function as Ghidra analysed it
  python -I tools/functable.py --census   only prints the numbers of the file there

needs the Ghidra server (tools/local/ghidra_server.py serve, run with the
Python of a venv that has pyghidra). a line per function: module, start, end, body, mode, kind, name.

- start: address in code.bin, file offset in a module (as Ghidra has them).
- end: the next function's start, or the end of the code: the function with
  its literal pool. this is the size match.py asks of a source.
- body: bytes of instructions, as Ghidra sees the function, without the pool.
- mode: arm or thumb. kind: thunk or -.
- name: Ghidra's (the game's exports demangled, ours), empty when it has none.

- class, slot, method, library: filled by tools/classify.py (see there).

addresses and names only: nothing of the game's code is in the file. starts
that Ghidra misses go in config/<version>/extra_starts.txt (module address
[thumb]), and are merged here, with those tools/starts.py writes to
discovered_starts.txt (same form): a start merged so has body 0 until Ghidra
analyses it.

a start of Ghidra's that is not one goes in config/<version>/excluded_starts.txt, with
the evidence on its line, one of:

  <module> <address>  # inside <start>: <evidence>   code of the function at <start>
  <module> <address>  # data: <evidence>             not code (a literal pool, a string)

the entry is then left out, and the function before it ends at the next start (with
that code or data). an exclusion without its evidence, one of a start that is also
listed above, named (an export or a name of ours) or matched (matched.csv), and an
`inside` whose function is not the start before it once excluded, stop the build.
an exclusion of an address that is not a start is reported, and changes nothing.

--update is for a table that did not come from Ghidra (or that Ghidra's own analysis would
change in more than these starts): every row is kept as it is, with its class, slot, method
and library, except that the listed starts are added and the excluded ones left out. a
function that is added, or whose end moves, takes its body (and an added one its mode and
kind) from Ghidra, which must have analysed it first (local/ghidra_server.py's `starts`
and `unstarts` with these files): a start Ghidra has no function at, in another mode, with
no body, or with a body past the next start, stops it. the added rows' class, slot, method
and library are empty: run tools/rtti.py and tools/classify.py (or refresh.py --derive).
"""
import csv
import json
import re
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

PORT = 18970
PATH = config.CONFIG / "functions.csv"
UNNAMED = re.compile(r"^(?:[ft]_|FUN_|thunk_FUN_|SUB_|LAB_)[0-9A-Fa-f_]*$|^[ft]_\w+_[0-9A-Fa-f]{8}$")


def query(args):
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout=600) as conn:
            conn.sendall((json.dumps(args) + "\n").encode())
            data = b""
            while chunk := conn.recv(65536):
                data += chunk
    except ConnectionRefusedError:
        raise SystemExit("no Ghidra server: start tools/local/ghidra_server.py serve (see CLAUDE.md)")
    return data.decode("utf-8", "replace")


def code_range(module):
    """(start, end) of a module's code, in the addresses Ghidra uses."""
    if module == "code.bin":
        image = config.Image()
        return image.text, image.text + image.text_size
    head = (config.ORIG / "romfs" / f"{module}.cro").read_bytes()[:0xC0]
    start, size = struct.unpack_from("<II", head, 0xB0)
    return start, start + size


def extra_starts():
    out = {}
    for name in ("extra_starts.txt", "discovered_starts.txt"):
        path = config.CONFIG / name
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                parts = line.split("#")[0].split()
                if len(parts) >= 2:
                    out.setdefault(parts[0], []).append((int(parts[1], 16), "thumb" if "thumb" in parts[2:] else "arm"))
    return out


EXCLUSION = re.compile(r"^\s*(inside\s+([0-9A-Fa-f]+)|data)\s*:\s*\S")


def excluded_starts(path=None):
    """{module: {start: (kind, inside or None, line)}} of excluded_starts.txt; stops on a line
    without its evidence."""
    path = path or config.CONFIG / "excluded_starts.txt"
    out = {}
    if not path.exists():
        return out
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        code, _, note = line.partition("#")
        parts = code.split()
        if not parts:
            continue
        m = EXCLUSION.match(note)
        if len(parts) != 2 or not m:
            raise SystemExit(f"{path.name}:{n}: '<module> <address>  # inside <start>: ...' or '# data: ...' "
                             f"(the evidence is required): {line.strip()}")
        kind = "inside" if m.group(2) else "data"
        out.setdefault(parts[0], {})[int(parts[1], 16)] = (kind, int(m.group(2), 16) if m.group(2) else None, n)
    return out


def matched_starts(path=None):
    """{(module, start)} of the ledger (config/<version>/matched.csv), or an empty set."""
    path = path or config.CONFIG / "matched.csv"
    out = set()
    if path.exists():
        with open(path, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                module, _, at = (r.get("where") or "").rpartition(":")
                try:
                    out.add((module or "code.bin", int(at, 16)))
                except ValueError:
                    pass
    return out


def merge(module, funcs, extra, excluded, matched=frozenset()):
    """funcs ({start: [body_end, body, mode, kind, name]}, Ghidra's) with the extra starts
    ([(start, mode)]) added and the excluded ones ({start: (kind, inside, line)}) left out.
    returns (funcs, notes): notes are the exclusions of addresses that are not starts."""
    funcs = dict(funcs)
    listed = {s for s, _ in extra}
    for start, mode in extra:
        funcs.setdefault(start, [start, 0, mode, "-", ""])
    notes = []
    for start, (kind, inside, line) in sorted(excluded.items()):
        where = f"excluded_starts.txt:{line}: {module} {start:08X}"
        if start in listed:
            raise SystemExit(f"{where} is also an extra or discovered start")
        if (module, start) in matched:
            raise SystemExit(f"{where} is a matched function's start (matched.csv)")
        if start not in funcs:
            notes.append(f"{where}: not a start, nothing excluded")
            continue
        if funcs[start][4] and not UNNAMED.match(funcs[start][4]):
            raise SystemExit(f"{where} is named ({funcs[start][4]}): a named entry is not excluded")
    present = {s: v for s, v in excluded.items() if s in funcs}
    for start in present:
        del funcs[start]
    for start, (kind, inside, line) in sorted(present.items()):
        if kind == "inside":
            before = max((s for s in funcs if s < start), default=None)
            if before != inside:
                raise SystemExit(f"excluded_starts.txt:{line}: {module} {start:08X} is inside {inside:08X}, "
                                 f"but the start before it is {'none' if before is None else f'{before:08X}'}")
    return funcs, notes


def build():
    programs = [p.strip().rsplit("/", 1)[-1] for p in query(["programs"]).splitlines() if p.strip().startswith("/")]
    extra, excluded, matched, rows = extra_starts(), excluded_starts(), matched_starts(), []
    for program in programs:
        module = program[:-4] if program.endswith(".cro") else program
        try:
            lo, hi = code_range(module)
        except FileNotFoundError:
            print(f"{program}: not in orig/, skipped")
            continue
        funcs = {}
        for line in query(["table", program]).splitlines():
            parts = line.split(" ", 5)
            if len(parts) < 6 or not re.fullmatch(r"[0-9A-F]+", parts[0]):
                continue
            start = int(parts[0], 16)
            if lo <= start < hi:
                funcs[start] = [int(parts[1], 16), int(parts[2]), parts[3], parts[4], parts[5].strip()]
        funcs, notes = merge(module, funcs, extra.get(module, []), excluded.get(module, {}), matched)
        for note in notes:
            print(note)
        starts = sorted(funcs)
        for i, start in enumerate(starts):
            body_end, body, mode, kind, name = funcs[start]
            end = starts[i + 1] if i + 1 < len(starts) else hi
            if UNNAMED.match(name):
                name = ""
            rows.append((module, f"{start:08X}", f"{end:08X}", body, mode, kind, name))
        print(f"{module}: {len(starts)}", flush=True)
    PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(PATH, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(("module", "start", "end", "body", "mode", "kind", "name", "class", "slot", "method", "library"))
        w.writerows(r + ("", "", "", "") for r in rows)
    print("class, slot, method and library are empty: run tools/rtti.py, then tools/classify.py")


def update():
    """functions.csv with the starts of the three files applied, Ghidra's bodies for what changes."""
    extra, excluded, matched = extra_starts(), excluded_starts(), matched_starts()
    with open(PATH, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fields, rows = reader.fieldnames, list(reader)
    by_module = {}
    for r in rows:
        by_module.setdefault(r["module"], {})[int(r["start"], 16)] = r
    unknown = sorted((set(extra) | set(excluded)) - set(by_module))
    if unknown:
        raise SystemExit(f"not a module of {PATH.name}: {', '.join(unknown)}")
    out, report = [], []
    for module, old in by_module.items():
        if module not in extra and module not in excluded:
            out.extend(old[s] for s in sorted(old))
            continue
        funcs = {s: [s + int(r["body"] or 0), int(r["body"] or 0), r["mode"], r["kind"], r["name"]] for s, r in old.items()}
        listed = dict(extra.get(module, []))
        new, notes = merge(module, funcs, extra.get(module, []), excluded.get(module, {}), matched)
        report.extend(notes)
        program = module if module == "code.bin" else module + ".cro"
        ghidra = {}
        for line in query(["table", program]).splitlines():
            parts = line.split(" ", 5)
            if len(parts) >= 5 and re.fullmatch(r"[0-9A-F]+", parts[0]):
                ghidra[int(parts[0], 16)] = (int(parts[1], 16), int(parts[2]), parts[3], parts[4],
                                             parts[5].strip() if len(parts) > 5 else "")
        starts = sorted(new)
        table_end = max(int(r["end"], 16) for r in old.values())   # the last function's end, whichever it is now
        added = rebodied = 0
        for i, start in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else max(table_end, start + 1)
            if start in old and int(old[start]["end"], 16) == end:
                out.append(old[start])
                continue
            where = f"{module} {start:08X}"
            if start not in ghidra:
                raise SystemExit(f"{where}: Ghidra has no function there: run local/ghidra_server.py "
                                 f"starts/unstarts with these files first")
            body_end, body, mode, kind, name = ghidra[start]
            if start in listed and start not in old and mode != listed[start]:
                raise SystemExit(f"{where}: listed {listed[start]}, Ghidra has it {mode}")
            if body <= 0:
                raise SystemExit(f"{where}: Ghidra's function has no body")
            if body_end > end:
                raise SystemExit(f"{where}: Ghidra's body runs to {body_end:08X}, past the next start {end:08X}")
            if start in old:
                row = dict(old[start], end=f"{end:08X}", body=str(body))
                if mode != row["mode"]:
                    report.append(f"{where}: Ghidra has it {mode}, the table {row['mode']} (kept)")
                rebodied += 1
            else:
                row = {k: "" for k in fields}
                row.update(module=module, start=f"{start:08X}", end=f"{end:08X}", body=str(body), mode=mode,
                           kind=kind, name="" if UNNAMED.match(name) else name)
                added += 1
            out.append(row)
        report.append(f"{module}: {added} added, {len(old) + added - len(new)} left out, {rebodied} with a new end")
    with open(PATH, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(out)
    for line in report:
        print(line)


_table = None
_library = None


def counted():
    """(functions, bytes) that are code to account for: everything but the import stubs."""
    n = size = 0
    for funcs in table().values():
        for start, (end, body, mode, kind, name) in funcs.items():
            if kind != "stub":
                n += 1
                size += end - start
    return n, size


def library(module, start):
    """the library column of a function ('' when unknown or without the table)."""
    global _library
    if _library is None:
        _library = {}
        if PATH.exists():
            with open(PATH, encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    _library[(r["module"], int(r["start"], 16))] = r.get("library") or ""
    return _library.get((module, start), "")


def table():
    """{module: {start: (end, body, mode, kind, name)}} of functions.csv, or {} when there is none."""
    global _table
    if _table is None:
        _table = {}
        if PATH.exists():
            with open(PATH, encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    _table.setdefault(r["module"], {})[int(r["start"], 16)] = (int(r["end"], 16), int(r["body"]), r["mode"], r["kind"], r["name"])
    return _table


def census():
    t = table()
    if not t:
        raise SystemExit(f"no {PATH}")
    total = named = thumb = thunks = 0
    bins = [(0, 16), (16, 64), (64, 256), (256, 1024), (1024, 4096), (4096, 1 << 30)]
    count, size = [0] * len(bins), [0] * len(bins)
    for module, funcs in t.items():
        for start, (end, body, mode, kind, name) in funcs.items():
            total += 1
            named += bool(name)
            thumb += mode == "thumb"
            thunks += kind == "thunk"
            for i, (lo, hi) in enumerate(bins):
                if lo < end - start <= hi:
                    count[i] += 1
                    size[i] += end - start
    code = len(t.get("code.bin", {}))
    print(f"{total} functions: {code} in code.bin, {total - code} in {len(t) - 1} modules")
    print(f"named {named}, thumb {thumb}, thunks {thunks}")
    print(f"{'bytes':>14} {'functions':>10} {'share':>6} {'KiB':>8} {'share':>6}")
    for (lo, hi), n, s in zip(bins, count, size):
        label = f"{lo + 1}-{hi}" if hi < 1 << 30 else f"over {lo}"
        print(f"{label:>14} {n:10} {100 * n / total:5.1f}% {s / 1024:8.0f} {100 * s / sum(size):5.1f}%")


if __name__ == "__main__":
    config.options(__doc__, "--census", "--update")
    if "--update" in sys.argv:
        update()
    elif "--census" not in sys.argv:
        build()
    census()
