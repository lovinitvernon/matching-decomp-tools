"""a Ghidra project of the game, as local/ghidra_server.py opens it: made once, then analysed.

    # with the Python of a venv that has pyghidra (and the JDK Ghidra asks for)
    <venv>/Scripts/python -I tools/local/ghidra_import.py                 code.bin
    <venv>/Scripts/python -I tools/local/ghidra_import.py --modules A,B   and these modules
    <venv>/Scripts/python -I tools/local/ghidra_import.py --all-modules   and every module
    ... --analyze                                                         then Ghidra's analysis

the project is <ghidra_project>/build/ghidra/<[ghidra] name> (project.local.toml's [paths]),
the place ghidra_server.py opens. a program already in it is not imported again, so a run
never replaces anyone's analysis; to start again, move the project away first.

- code.bin is mapped as it is loaded: the exheader's .text (executable), .rodata and .data at
  their addresses, and .bss after them, uninitialized.
- a module (.cro) is loaded whole at 0, so that an address of it is its file offset, as
  config.Image and functions.csv have it; only its code segment is executable. its
  relocations are not applied (a pointer reads as the file has it).
- language ARM:LE:32:v6 (the ARM11), compiler default. the analysis starts from the entry of
  .text (crt0, ARM); the function table's starts are added with ghidra_server.py's `starts`.

nothing of the game is written outside the project.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
ARGS = sys.argv[1:]
sys.argv = sys.argv[:1]
import config  # noqa: E402

GHIDRA = os.environ.get("GHIDRA_INSTALL_DIR", str(config.PATHS.get("ghidra_install", "")))
ROOT = Path(os.environ.get("MATCH_GHIDRA_PROJECT", str(config.PATHS.get("ghidra_project", config.ROOT))))
PROJECT_DIR = ROOT / "build" / "ghidra"
NAME = config.PROJECT.get("ghidra", {}).get("name", "project")
LANGUAGE = "ARM:LE:32:v6"


def option(name):
    return ARGS[ARGS.index(name) + 1] if name in ARGS and ARGS.index(name) + 1 < len(ARGS) else None


def main():
    known = {"--modules", "--all-modules", "--analyze", "--only-modules"}
    for i, a in enumerate(ARGS):
        if a.startswith("--") and a not in known:
            raise SystemExit(f"unknown argument: {a}\n{__doc__}")
    import pyghidra
    pyghidra.start(install_dir=GHIDRA or None)
    from java.io import File
    from java.util import ArrayList
    from generic.stl import Pair
    from ghidra.app.util.importer import ProgramLoader
    from ghidra.app.util.opinion import BinaryLoader
    from ghidra.program.model.symbol import SourceType
    from ghidra.program.util import GhidraProgramUtilities
    from ghidra.util.task import TaskMonitor
    monitor = TaskMonitor.DUMMY

    PROJECT_DIR.mkdir(parents=True, exist_ok=True)
    project = pyghidra.open_project(str(PROJECT_DIR), NAME, create=True)
    root = project.getProjectData().getRootFolder()

    def load(path, name):
        args = ArrayList()
        args.add(Pair("-baseAddr", "0x0"))
        results = (ProgramLoader.builder().source(File(str(path))).project(project).projectFolderPath("/")
                   .name(name).language(LANGUAGE).compiler("default").loaders(BinaryLoader.class_)
                   .loaderArgs(args).monitor(monitor).load())
        try:
            results.save(monitor)
        finally:
            results.close()

    def edit(name, why, change):
        program, consumer = pyghidra.consume_program(project, "/" + name)
        try:
            tx = program.startTransaction(why)
            ok = False
            try:
                change(program)
                ok = True
            finally:
                program.endTransaction(tx, ok)
            program.save(why, monitor)
        finally:
            program.release(consumer)

    def layout_code_bin(program):
        im = config.Image("code.bin")
        mem = program.getMemory()
        at = program.getAddressFactory().getDefaultAddressSpace().getAddress
        first = mem.getBlocks()[0]
        if first.getStart().getOffset() != im.text:
            mem.moveBlock(first, at(im.text), monitor)      # the raw file, moved to .text
        for cut in (im.ro, im.rw):
            block = mem.getBlock(at(cut))
            if block.getStart().getOffset() != cut:
                mem.split(block, at(cut))
        for start, label, write, execute in ((im.text, "text", False, True), (im.ro, "rodata", False, False),
                                             (im.rw, "data", True, False)):
            block = mem.getBlock(at(start))
            block.setName(label)
            block.setRead(True)
            block.setWrite(write)
            block.setExecute(execute)
        loaded_end = mem.getBlock(at(im.rw)).getEnd().getOffset() + 1
        bss = max(im.rw + im.rw_size, loaded_end)
        if im.bss_size and mem.getBlock(at(bss)) is None:
            mem.createUninitializedBlock("bss", at(bss), im.bss_size, False).setWrite(True)
        entry = at(im.text)
        program.getSymbolTable().addExternalEntryPoint(entry)
        program.getSymbolTable().createLabel(entry, "entry", SourceType.IMPORTED)

    def layout_module(name):
        def change(program):
            im = config.Image(name)
            mem = program.getMemory()
            at = program.getAddressFactory().getDefaultAddressSpace().getAddress
            end = mem.getBlocks()[0].getEnd().getOffset() + 1
            for cut in (im.text, im.text + im.text_size):
                if 0 < cut < end and mem.getBlock(at(cut)).getStart().getOffset() != cut:
                    mem.split(mem.getBlock(at(cut)), at(cut))
            for block in mem.getBlocks():
                start = block.getStart().getOffset()
                code = im.text <= start < im.text + im.text_size
                block.setExecute(code)
                block.setWrite(False)
                block.setName("text" if code else ("header" if start < im.text else "rest"))
        return change

    names = []
    if "--only-modules" not in ARGS:
        if root.getFile("code.bin") is None:
            load(config.Image("code.bin").orig / "exefs" / "code.bin", "code.bin")
            edit("code.bin", "segments", layout_code_bin)
            print("code.bin imported", flush=True)
        names.append("code.bin")
    romfs = config.ROOT / "orig" / config.MAIN / "romfs"
    modules = sorted(p.stem for p in romfs.glob("*.cro")) if "--all-modules" in ARGS else \
        [m for m in (option("--modules") or "").split(",") if m]
    for module in modules:
        name = module + ".cro"
        if root.getFile(name) is None:
            load(romfs / name, name)
            edit(name, "segments", layout_module(module))
            print(name, "imported", flush=True)
        names.append(name)
    if "--analyze" in ARGS:
        for name in names:
            program, consumer = pyghidra.consume_program(project, "/" + name)
            try:
                if not GhidraProgramUtilities.isAnalyzed(program):
                    pyghidra.analyze(program, monitor)
                    GhidraProgramUtilities.markProgramAnalyzed(program)
                    program.save("analysis", monitor)
                print(name, program.getFunctionManager().getFunctionCount(), "functions", flush=True)
            finally:
                program.release(consumer)
    project.close()


if __name__ == "__main__":
    main()
