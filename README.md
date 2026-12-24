# matching-decomp-tools

**Tools that check whether C++ code turns back into the exact bytes of a 3DS game.**

[![License: MIT](https://img.shields.io/badge/license-MIT-34d399?labelColor=1b2740)](LICENSE)
![Python 3.10 or newer](https://img.shields.io/badge/python-3.10%2B-5b9bff?labelColor=1b2740)

> [!NOTE]
> **This is the copy that [oras-decomp](https://github.com/lovinitvernon/oras-decomp) uses,** the project that recreates the code of Pokémon Alpha Sapphire and Omega Ruby. The tools were first made by [ShiromiyaG](https://github.com/ShiromiyaG/matching-decomp-tools) for Ultra Sun and Ultra Moon. This copy was forked from [Graine25's](https://github.com/Graine25/matching-decomp-tools).
>
> **Want to help with the game's code?** Go to [oras-decomp](https://github.com/lovinitvernon/oras-decomp). It brings these tools with it, so you do not need to download them here.

## What is this?

A **matching decompilation** writes a game's code again in C++, so that the original compiler turns it into the same bytes. These tools do the checking and take over the boring parts:

- **The judge** compiles your code and compares it with the game, byte by byte.
- **The honesty check** finds code that only gets the right bytes with a trick.
- **The map makers** find where functions start and end, and which class they belong to.
- **The writers** make simple functions by themselves and keep only the ones that match.

They work for games built with **armcc**, ARM's C and C++ compiler. They hold no game data: you bring your own copy of the game.

## Try it

Use the tools inside a decomp project, as its `tools/` folder, and run them from the project's main folder:

```sh
python -I tools/match.py check src/main/Foo.cpp 0x003D6790 --sym sub_003D6790
python -I tools/refresh.py            # check everything again, after new sources
```

`MATCH` is the only answer that counts.

**You need:**

- Windows (the tools run `armcc.exe` directly)
- Python 3.10 or newer, with `capstone` 5 (`pip install capstone`)
- the armcc builds of [decompme/compilers](https://github.com/decompme/compilers), in the project's `toolchain/` folder
- your own copy of the game, extracted
- only for some tools: Ghidra 12 with pyghidra (`functable.py`), or IDA 9 with idalib (`local/ida.py`)

Starting a new project? [CLAUDE.md](CLAUDE.md) explains the setup step by step. It is written for AI agents, but people can follow it too.

## The tools

The ones you will use most:

| Tool | What it does |
| --- | --- |
| `match.py` | Shows a function, and checks your code against it |
| `honest.py` | Finds tricks |
| `progress.py` | Counts what matches |
| `refresh.py` | Runs all the steps in order |

Open a part to see every tool in it, with the details:

<details>
<summary><b>Checking and progress</b></summary>

| Tool | What |
| --- | --- |
| `match.py` | compiles a source and compares a function with the game's: relocations checked by symbol, the linker's own changes modelled (a call to an empty function is a NOP, to a one-instruction one that instruction, a tail call to the next function a NOP), C1/D1 as C2/D2, `_ZTV` vtables and virtual destructors (D0, D1/D2) from the RTTI's vtables, Thumb |
| `honest.py` | finds the tricks a source can reach the bytes with (weak, volatile, asm, goto, a vtable stored by hand...) |
| `progress.py`, `status.py`, `refresh.py` | every `//!` function checked (cached), the progress picture, the chain in order |
| `versions.py` | maps another version of the game onto the main one, function by function |
| `objexport.py` | objects for [objdiff](https://github.com/encounter/objdiff): each source compiled (base), and the game's functions it names as an object of their own (target: the bytes, the base's symbol and section names, the relocations the linker resolved put back); `objdiff.json`, and `--report` runs `objdiff-cli report` |

</details>

<details>
<summary><b>Finding functions</b></summary>

| Tool | What |
| --- | --- |
| `functable.py` | the function table from a Ghidra project (needs `local/ghidra_server.py`) |
| `starts.py` | starts nothing calls (vtable slots, the relative init array), for `functable.py` to merge; `--check` reports them only |
| `tailstarts.py` | starts hidden by a tail call the linker made a NOP |
| `unreached.py` | starts hidden after code the function before never reaches |
| `bounds.py` | the scope of unnamed functions from the order of the names (armlink sorts sections) |

</details>

<details>
<summary><b>Finding classes and types</b></summary>

| Tool | What |
| --- | --- |
| `rtti.py`, `ctors.py`, `classify.py` | classes and vtables from the RTTI, who writes each vtable, each function's class, slot, method and library (a slot pair is the destructor when the second one's last word is the tail call that frees the object) |
| `fields.py` | data members from how functions use `this`; pointers typed by what they are passed to; objects inside |
| `enums.py`, `callers.py`, `slotargs.py` | enums and their sizes from the callers; return types from what callers do; a function's parameters from what it reads |
| `typecontext.py` | a C context of the classes for a decompiler (m2c, IDA, Ghidra): a struct per class with its members, its vtable as a struct of the slots' names, prototypes with `this` typed and as many parameters as the code reads |
| `headers.py` | a header per class: bases, virtual functions by slot, members (offsets checked by the compiler), `X();` when the class has a constructor that reads nothing but `this`; the overrides of a secondary base's virtual functions (the new primary slot whose body is the thunk's), with that base's name and signature; members a person gives in `config/<version>/members.csv` (with the evidence) over the guessed ones; a hand-written header's slots and size followed by the classes built on it |

</details>

<details>
<summary><b>Writing functions automatically</b></summary>

| Tool | What |
| --- | --- |
| `tiny.py` | writes small functions from their instructions (paths of conditional branches, calls, calls through import stubs and vtables) and keeps what matches |
| `structors.py` | the virtual destructors and the default constructors from the class's header: `X::~X() {}` / `X::X() {}`, or the body it reads besides what builds or destroys the bases and members (calls on `this`, a member or a global; `delete` of a pointer member; constants stored to members; `if (this->m)` around them); never code that may be an inlined base's; a match also proves the class's bases and members |
| `imports.py` | a call through a module's import stub written as a call to the real function |
| `getters.py` | the trivial getters and setters: a member's address (`add r0, r0, #N`), one field (`ldr`/`ldrb`/`ldrh`/`ldrsb`/`ldrsh` read, `str`/`strb`/`strh` write) or a constant (`mov r0, #N`), each written as a class with one field at its offset; keeps what matches |
| `twins.py`, `copies.py` | a matched source tried at functions with the same code (other constants, other modules) |
| `attempts.py` | every candidate the judge compiled, kept per function (tool, strategy, result, words that differ, the source by its hash) in `[paths] knowledge`: `show`, `best`, `stats`, `open`; `local/packets.py` adds a function's earlier attempts |
| `units.py` | a file per translation unit, from the static initializers |

</details>

<details>
<summary><b>3DS files, C++ names, helpers and the check cache</b></summary>

3DS: `cro.py` (CRO modules: segments, relocations, imports, exports).

C++ names: `itanium.py` (a class's mangled type name for a plain or a template class; the
names of its constructors, destructors and vtable; a demangler for class names, checked
against armcc's own symbols in `test_itanium.py`).

`local/`: helpers that need more than the project (`ghidra_import.py` makes the Ghidra project `ghidra_server.py` serves; `ida.py`, `idastarts.py`; both
decompilers take `typecontext.py`'s context: `ida.py c --types DIR`, the server's `typed` command,
applied and never saved; `packets.py --decompiler` uses IDA's Hex-Rays when its databases are
there, else Ghidra's server; off by default, as is `--m2c`: a packet gives the declaration, the
`--sym` the definition mangles to, and the members at the offsets the function uses), or
that serve agents and people (`packets.py`, `permute.py`, a permuter for C++ sources;
`m2cref.py`, [m2c](https://github.com/matt-kempster/m2c)'s C for a function, a reference only: m2c is
GPL-3.0 and is run as an outside program, nothing of it is in this repository. It gives m2c a C
context made from the project's tables (a struct per class with its members and vtable, prototypes
with `this` typed) and puts the C++ names back in what comes out; its `ctr` target (VFP, floats in
`s` registers) is in a local fork of m2c, `project.toml [paths] m2c`; `ccsweep.py`).

`match.py` keeps every result of a check in `build/<version>/check_cache.sqlite`, by what it
depends on (the source and the headers it includes, the compiler and flags, the functions'
entries, and what the judge reads): a check made again costs no compile. `check_parallel` checks
many sources side by side; the generators (`tiny.py`, `structors.py`, `twins.py`, `units.py`)
use both, and write a candidate's file only when its result is not kept. The file can be
deleted at any time: it changes no result, only saves remaking it.

objdiff shows fewer functions as the same than `match.py` does: it has no model of what the linker
changed (a call the linker made a NOP is a `bl` in the object and a `mov r0, r0` in the game), so
it is a viewer and a report; `match.py` is the judge.

</details>

## The project they work on

A project is a folder with a `project.toml`. The tools look for it in the current folder or one above it, or in the folder that `MATCH_PROJECT` names. Paths that exist only on your PC (Ghidra, IDA's databases, m2c) go in a `project.local.toml` beside it, kept out of git; its keys take the place of `project.toml`'s.

```
project.toml          versions, compiler, flags, libraries (see project.example.toml)
project.local.toml    your machine's paths, out of git (optional)
orig/<version>/       the game's files, your own copy: exefs/code.bin, exheader.bin, romfs/*.cro
toolchain/armcc/      the compilers (decomp.me's armcc builds)
config/<version>/     the tables the tools write and read (functions.csv, classes.csv, ...)
src/, include/        the decomp
build/                what the tools write that is not kept
```

## Help out

- **Found a wrong result?** Open an [issue](https://github.com/lovinitvernon/matching-decomp-tools/issues) with the command and what it printed. Never attach game files or the game's code.
- **Want to change a tool?** Read the rules in [CLAUDE.md](CLAUDE.md) first.
- **Ask or say hi** on the [Discord](https://discord.gg/ZtCZ435WhP) of oras-decomp and eonRS.

## Rules the tools keep

No game bytes, assembly or tables in a tool or in what a tool writes to a project's kept folders
(`config/`, `src/`, `include/`): addresses, sizes and names only. Their input is your own copy of
the game and public tools, nothing else.

## Credits

- [ShiromiyaG/matching-decomp-tools](https://github.com/ShiromiyaG/matching-decomp-tools): the original of these tools.
- [Graine25/matching-decomp-tools](https://github.com/Graine25/matching-decomp-tools): the fork this copy comes from.
- [decomp.me](https://decomp.me) and [decompme/compilers](https://github.com/decompme/compilers):
  the armcc builds the tools compile with. armcc (ARM Compiler) is Arm's.
- [Capstone](https://www.capstone-engine.org/) (BSD): the disassembler every tool reads code with.
- [objdiff](https://github.com/encounter/objdiff) by encounter: what `objexport.py` writes for.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (Apache-2.0) and
  [pyghidra](https://pypi.org/project/pyghidra/): `functable.py`, `local/ghidra_server.py`.
- IDA and idalib by [Hex-Rays](https://hex-rays.com/) (commercial, optional): `local/ida.py`.
- [m2c](https://github.com/matt-kempster/m2c) by Matt Kempster and contributors (GPL-3.0), run
  by `local/m2cref.py`.
- [decomp-permuter](https://github.com/simonlindholm/decomp-permuter) by Simon Lindholm: the idea
  of `local/permute.py` (written here for C++ and armcc; none of its code).
- [3dbrew](https://www.3dbrew.org/): the CRO format (`cro.py`).
- The [Itanium C++ ABI](https://itanium-cxx-abi.github.io/cxx-abi/abi.html): mangled names,
  vtables, thunks, the constructor and destructor variants.
- `local/ghidra_server.py` and `local/ida.py` began in the author's own decomp-tools.

## License

MIT (`LICENSE`). m2c, which `local/m2cref.py` runs, is GPL-3.0 and is not part of this
repository.
