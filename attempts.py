"""attempts: every candidate source the judge compiled for a function, and what it said.

    python -I tools/attempts.py show <where> [--limit 20]   the attempts at a function, newest first
    python -I tools/attempts.py best <where>                the closest attempt, with its source
    python -I tools/attempts.py stats [--since DAYS]        per tool and strategy: tried, functions, matched
    python -I tools/attempts.py open [--limit 50]           functions tried and never matched, closest first

tools/match.py records each check it compiles (not the results it reads from its cache), from
any tool: match.py check, permute.py, gen3.py, structors.py, a person's own script. a row is the
function (<where>, the symbol), the version, the compiler and flags, the result (match, hack,
match?, differ, error), the words that differ, the open relocations, the size, the tool (the
script that ran, or MATCH_TOOL) and a strategy (MATCH_STRATEGY: free text, e.g. "family
ICommand slot 9"). the source's text is kept once, by its hash, in <knowledge>/sources/, so
an attempt can be read again and the same text is known to have been tried.

where it is kept: [paths] knowledge in project.toml or project.local.toml, else knowledge/
beside project.toml; a git worktree without that setting uses the main checkout's, so that all
worktrees learn from each other (folder()). keep that folder out of git and do not delete it: unlike
build/<version>/check_cache.sqlite it is not a cache, it is what was learnt. it holds the
project's own sources and the judge's counts, nothing of the game.

MATCH_NO_ATTEMPTS=1 turns the recording off (tests do).
"""
import hashlib
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS attempt (
    id INTEGER PRIMARY KEY,
    at REAL NOT NULL,            -- unix time
    version TEXT NOT NULL,
    where_ TEXT NOT NULL,        -- as written after //! (canonical: see key())
    func TEXT NOT NULL,          -- key(): module:ADDRESS
    symbol TEXT,
    text TEXT NOT NULL,          -- the source's hash (sources/<text>.<ext>)
    path TEXT,                   -- where the source was, relative to the project
    cc TEXT, flags TEXT,
    status TEXT NOT NULL,        -- match, hack, match?, differ, error
    diffs INTEGER, opens INTEGER, size INTEGER,
    tool TEXT, strategy TEXT,
    note TEXT                    -- a compile error's first line, local paths removed (note())
);
CREATE INDEX IF NOT EXISTS attempt_func ON attempt (func, version);
CREATE INDEX IF NOT EXISTS attempt_text ON attempt (text, func);
CREATE TABLE IF NOT EXISTS claim (   -- who works on a function: a lease, so two never do
    func TEXT NOT NULL,
    version TEXT NOT NULL,
    agent TEXT NOT NULL,
    at REAL NOT NULL,
    until REAL NOT NULL,
    note TEXT,
    PRIMARY KEY (func, version)
);
"""

_db = None


_told = set()


def main_checkout(root):
    """the main checkout of the git worktree at root, or None when root is not a linked worktree
    (a main checkout, a clone, a submodule, no git)."""
    try:
        link = (root / ".git").read_text(encoding="utf-8")
        gitdir = root / link.partition("gitdir:")[2].strip()
        common = (gitdir / (gitdir / "commondir").read_text(encoding="utf-8").strip()).resolve()
    except (OSError, UnicodeDecodeError):       # .git is a folder, or there is no commondir
        return None
    return common.parent if common.name == ".git" else None


def folder():
    if "knowledge" in config.PATHS:
        return config.PATHS["knowledge"]
    own, main = config.ROOT / "knowledge", main_checkout(config.ROOT)
    if main is None or not (main / "project.toml").exists():
        return own
    if own not in _told and (own / "attempts.sqlite").exists():
        _told.add(own)
        print(f"attempts: WARNING: {own} holds attempts of its own; new ones go to {main / 'knowledge'}", file=sys.stderr)
    return main / "knowledge"


def db():
    global _db
    if _db is None:
        base = folder()
        (base / "sources").mkdir(parents=True, exist_ok=True)
        _db = sqlite3.connect(str(base / "attempts.sqlite"), timeout=60)
        _db.execute("PRAGMA journal_mode=WAL")
        _db.executescript(SCHEMA)
        if "note" not in {r[1] for r in _db.execute("PRAGMA table_info(attempt)")}:
            _db.execute("ALTER TABLE attempt ADD COLUMN note TEXT")     # a store from before notes
    return _db


ABSOLUTE = re.compile(r'(?:\b[A-Za-z]:[\\/]|(?<![\w.\\/])/)[^"\s]+')


def note(log):
    """the line of a compiler's log worth keeping: its first error (else its first line), with
    paths in the project made relative to it and any other absolute path cut to its file name,
    so it can be shown to an agent without the game or posted."""
    if not log:
        return None
    lines = [l for l in str(log).splitlines() if l.strip()]
    if not lines:
        return None
    line = next((l for l in lines if "Error" in l), lines[0]).strip()

    def shorter(m):
        path = m.group(0)
        try:
            return Path(path).resolve().relative_to(config.ROOT.resolve()).as_posix()
        except (ValueError, OSError):
            return path.replace("\\", "/").rsplit("/", 1)[-1]
    return ABSOLUTE.sub(shorter, line)[:300]


def enabled():
    return os.environ.get("MATCH_NO_ATTEMPTS", "") in ("", "0")


def key(where):
    """one spelling of a function: code.bin:0x00123456, 0x00123456 and 123456 are the same."""
    module, _, addr = where.strip().rpartition(":")
    return f"{module or 'code.bin'}:{int(addr, 16):08X}"       # as match.py's parse_where


def tool_name():
    if os.environ.get("MATCH_TOOL"):
        return os.environ["MATCH_TOOL"]
    script = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else ""
    return script or "python"


def keep_text(text, suffix):
    h = hashlib.sha256(text.encode("utf-8")).hexdigest()[:20]
    db()                                        # makes the folders
    path = folder() / "sources" / f"{h}{suffix}"
    if not path.exists():
        path.write_text(text, encoding="utf-8", newline="\n")
    return h


def record(source, items, results, cc, flags, text=None, notes=None):
    """keep what the judge said of source at each (where, symbol): results as match.py's
    check_many gives them, [(status, diffs, opens, size)]; notes: a compiler log (or its line),
    kept for the items that did not compile. never raises: learning must not stop a check."""
    if not enabled():
        return
    try:
        source = Path(source)
        if text is None:
            text = source.read_text(encoding="utf-8", errors="replace")
        h = keep_text(text, source.suffix or ".cpp")
        try:
            rel = source.resolve().relative_to(config.ROOT).as_posix()
        except ValueError:
            rel = str(source)
        now, tool, strategy = time.time(), tool_name(), os.environ.get("MATCH_STRATEGY") or None
        rows, why = [], note(notes)
        for (where, sym), res in zip(items, results):
            status, diffs, opens, size = (list(res) + [0, 0, 0])[:4]
            rows.append((now, config.VERSION, where, key(where), sym, h, rel, cc, flags,
                         status, diffs, opens, size, tool, strategy, why if status == "error" else None))
        d = db()
        d.executemany("INSERT INTO attempt (at, version, where_, func, symbol, text, path, cc, flags, "
                      "status, diffs, opens, size, tool, strategy, note) "
                      "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        d.commit()
    except Exception as e:                      # noqa: BLE001 (a full disk, a locked file)
        print(f"attempts: not recorded ({e})", file=sys.stderr)


def history(where, version=None, limit=None):
    """the attempts at a function, newest first, as dicts."""
    q = "SELECT * FROM attempt WHERE func = ? AND version = ? ORDER BY at DESC, id DESC"
    cur = db().execute(q + (f" LIMIT {int(limit)}" if limit else ""), (key(where), version or config.VERSION))
    names = [c[0] for c in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


RANK = {"match": 0, "hack": 3, "match?": 1, "differ": 2, "error": 4}


def game_size(func):
    """the game's function's size in bytes (functions.csv), or None."""
    import functable
    module, _, addr = func.rpartition(":")
    entry = functable.table().get(module or "code.bin", {}).get(int(addr, 16))
    return entry[0] - int(addr, 16) if entry else None


def distance(diffs, size, game):
    """how far an attempt is from the game's function, in words. match.py counts a wrong size
    as one differing word, however many words are missing or extra: a one-word source against
    a twenty-word function is "2 words" there. each word of the gap past the first counts here."""
    if diffs is None:
        return None
    if size is None or game is None or size == game:
        return diffs
    return diffs + max(0, abs(game - size) // 4 - 1)


def best(where, version=None):
    """the closest attempt: a match, then match?, then the fewest words differing (distance)."""
    rows = [r for r in history(where, version) if r["status"] != "error"]
    if not rows:
        return None
    game = game_size(key(where))
    return min(rows, key=lambda r: (RANK.get(r["status"], 5), distance(r["diffs"] or 0, r["size"], game) or 0, -r["at"]))


def source_of(row):
    base = folder() / "sources"
    found = sorted(base.glob(row["text"] + ".*"))
    return found[0].read_text(encoding="utf-8") if found else None


def tried(text, where, cc, flags, version=None):
    """the earlier result of this exact text at this function, or None."""
    h = hashlib.sha256(text.encode("utf-8")).hexdigest()[:20]
    r = db().execute("SELECT status, diffs, opens, size FROM attempt WHERE text = ? AND func = ? AND version = ? "
                     "AND cc = ? AND flags = ? ORDER BY at DESC LIMIT 1",
                     (h, key(where), version or config.VERSION, cc, flags)).fetchone()
    return tuple(r) if r else None


def open_functions(limit=50, version=None):
    """functions tried and never matched: (func, attempts, fewest differing words (distance), last
    time), the closest first."""
    v = version or config.VERSION
    q = """SELECT func, status, diffs, size, at FROM attempt WHERE version = ?
           AND func NOT IN (SELECT func FROM attempt WHERE version = ? AND status = 'match')"""
    found = {}
    for func, status, diffs, size, at in db().execute(q, (v, v)):
        n, fewest, last = found.get(func, (0, None, 0))
        d = None if status == "error" else distance(diffs, size, game_size(func))
        if d is not None and (fewest is None or d < fewest):
            fewest = d
        found[func] = (n + 1, fewest, max(last, at))
    rows = sorted(((f, n, fewest, last) for f, (n, fewest, last) in found.items()),
                  key=lambda r: (r[2] is None, r[2] if r[2] is not None else 0, -r[1]))
    return rows[:int(limit)]


def claim(where, agent, hours=24.0, note=None, version=None):
    """lease a function to agent for hours; None when done, else who holds it. the same agent
    renews its own lease; an expired one is taken over."""
    v, func, now = version or config.VERSION, key(where), time.time()
    d = db()
    with d:
        row = d.execute("SELECT agent, until FROM claim WHERE func = ? AND version = ?", (func, v)).fetchone()
        if row and row[0] != agent and row[1] > now:
            return row[0]
        d.execute("INSERT OR REPLACE INTO claim (func, version, agent, at, until, note) VALUES (?,?,?,?,?,?)",
                  (func, v, agent, now, now + hours * 3600, note))
    return None


def release(where, agent, version=None):
    """end agent's lease; True when it held one."""
    d = db()
    with d:
        n = d.execute("DELETE FROM claim WHERE func = ? AND version = ? AND agent = ?",
                      (key(where), version or config.VERSION, agent)).rowcount
    return n > 0


def claims(version=None):
    """the leases not expired: {func: (agent, until, note)}."""
    rows = db().execute("SELECT func, agent, until, note FROM claim WHERE version = ? AND until > ?",
                        (version or config.VERSION, time.time())).fetchall()
    return {f: (a, u, n) for f, a, u, n in rows}


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("show")
    s.add_argument("where")
    s.add_argument("--limit", type=int, default=20)
    s = sub.add_parser("best")
    s.add_argument("where")
    s = sub.add_parser("stats")
    s.add_argument("--since", type=float, help="only the last DAYS days")
    s = sub.add_parser("open")
    s.add_argument("--limit", type=int, default=50)
    a = p.parse_args()
    if a.cmd == "show":
        for r in history(a.where, limit=a.limit):
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["at"]))
            print(f"{when}  {r['status']:7} {r['diffs'] or 0:3} differ  {r['tool'] or '-':16} "
                  f"{r['strategy'] or '-':24} {r['text']}  {r['path']}")
    elif a.cmd == "best":
        r = best(a.where)
        if r is None:
            sys.exit(f"no attempt at {a.where} ({config.VERSION})")
        print(f"// best attempt at {r['where_']}: {r['status']}, {r['diffs']} words differ, "
              f"by {r['tool']} ({r['strategy'] or 'no strategy'}), {r['path']}")
        print(source_of(r) or "// (the source's text is not kept)")
    elif a.cmd == "stats":
        since = time.time() - a.since * 86400 if a.since else 0
        q = """SELECT tool, COALESCE(strategy, '-'), COUNT(*), COUNT(DISTINCT func),
                      COUNT(DISTINCT CASE WHEN status = 'match' THEN func END)
               FROM attempt WHERE at >= ? AND version = ? GROUP BY 1, 2 ORDER BY 3 DESC"""
        print(f"{'tool':20} {'strategy':30} {'checks':>7} {'functions':>9} {'matched':>7}")
        for tool, strategy, n, funcs, matched in db().execute(q, (since, config.VERSION)):
            print(f"{tool:20} {strategy[:30]:30} {n:7} {funcs:9} {matched:7}")
    else:
        for func, n, fewest, last in open_functions(a.limit):
            print(f"{func}  {n:4} attempts  fewest differing words: {'-' if fewest is None else fewest}")


if __name__ == "__main__":
    main()
