"""Itanium C++ ABI names as armcc writes them: class type names, and the names of a class's
constructors, destructors and tables. Not a tool to run; match.py and others import it.

A class is known to the tools by its type's mangled name (what the game's RTTI keeps for a
template, N2nn3nex13MethodCallJobINS0_12CallRegisterEiNS0_3JobEEE) or by a plain C++ name
(nn::nex::Job). class_key() gives the mangled type for either; structor() splits the name of a
constructor or destructor into its class's key and its kind; structor_symbol() builds one.

The ABI's substitutions (S_, S0_, ...) count the prefixes of a name from its start, so a nested
type name N<prefix>E and the name of a member of it, _ZN<prefix><member>E..., number them the
same: the key is the prefix's text, unchanged. demangle() resolves them for people.
"""
import re

BUILTIN = {"v": "void", "w": "wchar_t", "b": "bool", "c": "char", "a": "signed char",
           "h": "unsigned char", "s": "short", "t": "unsigned short", "i": "int",
           "j": "unsigned int", "l": "long", "m": "unsigned long", "x": "long long",
           "y": "unsigned long long", "n": "__int128", "o": "unsigned __int128", "f": "float",
           "d": "double", "e": "long double", "g": "__float128", "z": "..."}
BUILTIN_D = {"Dn": "decltype(nullptr)", "Dd": "decimal64", "De": "decimal128", "Df": "decimal32",
             "Dh": "half", "Di": "char32_t", "Ds": "char16_t", "Da": "auto"}
# the abbreviations: St is a prefix (std::), the others are types and not counted again
ABBREVIATION = {"Sa": "std::allocator", "Sb": "std::basic_string",
                "Ss": "std::string", "Si": "std::istream", "So": "std::ostream",
                "Sd": "std::iostream"}
STRUCTORS = {"C1": "complete", "C2": "base", "C3": "allocating",
             "D0": "deleting", "D1": "complete", "D2": "base"}
PLAIN = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")


class Bad(ValueError):
    """not a name this module reads."""


class Name:
    """a nested or unscoped name as it was read: its text, its components (the source names,
    template arguments joined to the one before), where it starts and ends in the string."""

    def __init__(self, text, parts, nested, start, end, last):
        self.text, self.parts, self.nested = text, parts, nested
        self.start, self.end = start, end
        self.last = last            # the last component: ("name", text), ("structor", "D1"), ...


class Reader:
    def __init__(self, s):
        self.s, self.i, self.subs = s, 0, []

    # characters
    def peek(self, n=1):
        return self.s[self.i:self.i + n]

    def take(self, text):
        if not self.s.startswith(text, self.i):
            raise Bad(f"{text!r} expected at {self.i} in {self.s!r}")
        self.i += len(text)

    def number(self):
        m = re.match(r"n?\d+", self.s[self.i:])
        if not m:
            raise Bad(f"a number expected at {self.i} in {self.s!r}")
        self.i += m.end()
        return int(m.group().replace("n", "-"))

    def source_name(self):
        n = self.number()
        if n <= 0 or self.i + n > len(self.s):
            raise Bad(f"a source name runs past the end of {self.s!r}")
        text = self.s[self.i:self.i + n]
        self.i += n
        return "(anonymous namespace)" if text.startswith("_GLOBAL__N") else text

    def seq_id(self, end="_"):
        """the index of S<seq-id>_ or T<seq-id>_ (none: 0, then base 36 plus one)."""
        m = re.match(r"([0-9A-Z]*)" + end, self.s[self.i:])
        if not m:
            raise Bad(f"a substitution index expected at {self.i} in {self.s!r}")
        self.i += m.end()
        return int(m.group(1), 36) + 1 if m.group(1) else 0

    # substitutions
    def substitution(self):
        """S...: (text, is a prefix that may still be extended by a name)."""
        two = self.peek(2)
        if two == "St":
            self.i += 2
            return "std", True
        if two in ABBREVIATION:
            self.i += 2
            return ABBREVIATION[two], False
        self.take("S")
        n = self.seq_id()
        if n >= len(self.subs):
            raise Bad(f"substitution {n} of {len(self.subs)} in {self.s!r}")
        return self.subs[n], False

    # template arguments
    def template_args(self):
        self.take("I")
        args = []
        while self.peek() != "E":
            if self.i >= len(self.s):
                raise Bad(f"template arguments not closed in {self.s!r}")
            args.append(self.template_arg())
        self.i += 1
        text = ", ".join(args)
        return "<" + text + (" >" if text.endswith(">") else ">")

    def template_arg(self):
        c = self.peek()
        if c == "L":
            return self.literal()
        if c == "J":                               # a pack
            self.i += 1
            args = []
            while self.peek() != "E":
                args.append(self.template_arg())
            self.i += 1
            return ", ".join(args)
        if c == "X":
            raise Bad(f"an expression as a template argument in {self.s!r}")
        return self.type()

    def literal(self):
        self.take("L")
        if self.peek(2) == "_Z":
            raise Bad(f"a symbol as a template argument in {self.s!r}")
        kind = self.type()
        # an integer is decimal; a float is its bytes in lowercase hex (never an E)
        digits = r"[0-9a-f]*" if kind in ("float", "double", "long double") else r"n?\d*"
        m = re.match("(" + digits + ")E", self.s[self.i:])
        if not m:
            raise Bad(f"a literal not closed in {self.s!r}")
        self.i += m.end()
        value = m.group(1).replace("n", "-")
        if kind == "bool":
            return "true" if value == "1" else "false"
        suffix = {"int": "", "unsigned int": "u", "long": "l", "unsigned long": "ul",
                  "long long": "ll", "unsigned long long": "ull"}
        return value + suffix[kind] if kind in suffix else f"({kind}){value}"

    # types
    def type(self):
        start = self.i
        c, two = self.peek(), self.peek(2)
        if two in BUILTIN_D:
            self.i += 2
            return BUILTIN_D[two]
        if c in BUILTIN:
            self.i += 1
            return BUILTIN[c]
        if c == "u":                                # a vendor type
            self.i += 1
            return self.source_name()
        if c in "rVK":
            quals = []
            while self.peek() in ("r", "V", "K") and self.peek():
                quals.append({"r": "restrict", "V": "volatile", "K": "const"}[self.peek()])
                self.i += 1
            inner = self.type()
            text = self.qualify(inner, " ".join(reversed(quals)))
            self.subs.append(text)
            return text
        if c in "PRO":
            self.i += 1
            inner = self.type()
            text = self.qualify(inner, {"P": "*", "R": "&", "O": "&&"}[c])
            self.subs.append(text)
            return text
        if c == "F":
            text = self.function_type()
            self.subs.append(text)
            return text
        if c == "A":
            self.i += 1
            size = self.number() if self.peek().isdigit() else ""
            self.take("_")
            text = f"{self.type()}[{size}]"
            self.subs.append(text)
            return text
        if c == "M":
            self.i += 1
            owner = self.type()
            member = self.type()
            text = self.qualify(member, owner + "::*")
            self.subs.append(text)
            return text
        if c == "T":
            self.i += 1
            n = self.seq_id()
            text = f"T{n}"
            self.subs.append(text)
            if self.peek() == "I":
                text += self.template_args()
                self.subs.append(text)
            return text
        if two == "Dp":
            self.i += 2
            text = self.type() + "..."
            self.subs.append(text)
            return text
        if c == "S" and two not in ("St",) and two not in ABBREVIATION:
            text, _ = self.substitution()           # an earlier type, not counted again
            if self.peek() == "I":
                text += self.template_args()
                self.subs.append(text)
            return text
        if c == "N" or c.isdigit() or c == "S" or c == "Z":
            name = self.name()
            return name.text
        raise Bad(f"a type expected at {start} in {self.s!r}")

    @staticmethod
    def qualify(inner, what):
        if inner.endswith(")") and "(" in inner and what[-1] in "*&":
            # a function: void (*)(int)
            at = inner.index("(")
            return f"{inner[:at]}({what}){inner[at:]}"
        return f"{inner} {what}" if what[0].isalpha() else inner + what

    def function_type(self):
        self.take("F")
        if self.peek() == "Y":
            self.i += 1
        result = self.type()
        params = []
        # a ref-qualifier (R, O) comes only right before the E; elsewhere R is a reference
        while self.peek() != "E" and self.peek(2) not in ("RE", "OE"):
            if self.i >= len(self.s):
                raise Bad(f"a function type not closed in {self.s!r}")
            params.append(self.type())
        if self.peek() in ("R", "O"):
            self.i += 1
        self.take("E")
        return f"{result} ({', '.join(p for p in params if p != 'void')})"

    # names
    def name(self, function=False):
        """a <name>: nested (N...E), unscoped, an unscoped template, or a substitution with
        template arguments. function: the name of a function, whose last component is not a
        substitution candidate."""
        start = self.i
        c = self.peek()
        if c == "Z":
            raise Bad(f"a local name in {self.s!r}")
        if c == "N":
            return self.nested(function)
        if c == "S" and self.peek(2) != "St":
            text, _ = self.substitution()
            if self.peek() != "I":
                if function:
                    raise Bad(f"a function named by a substitution in {self.s!r}")
                return Name(text, [text], False, start, self.i, ("subst", text))
            text += self.template_args()
            if not function:
                self.subs.append(text)
            return Name(text, [text], False, start, self.i, ("args", text))
        prefix = ""
        if self.peek(2) == "St":
            self.i += 2
            prefix = "std::"
        part = self.unqualified(prefix.rstrip(":"))
        text = prefix + part[1]
        last = part
        if self.peek() == "I":
            self.subs.append(text)                  # the template's name
            text += self.template_args()
            last = ("args", text)
            if not function:
                self.subs.append(text)
        elif not function:
            self.subs.append(text)
        return Name(text, [text], False, start, self.i, last)

    def unqualified(self, owner):
        c, two = self.peek(), self.peek(2)
        if c.isdigit():
            return ("name", self.source_name())
        if two in STRUCTORS:
            self.i += 2
            short = re.sub(r"<.*>$", "", owner).rsplit("::", 1)[-1]
            return ("structor", two, ("~" if two[0] == "D" else "") + short)
        if c == "L":                                # internal linkage (gcc), then a name
            self.i += 1
            return self.unqualified(owner)
        raise Bad(f"an unqualified name expected at {self.i} in {self.s!r}")

    def nested(self, function):
        start = self.i
        self.take("N")
        while self.peek() in ("r", "V", "K") and self.peek():
            self.i += 1
        if self.peek() in ("R", "O"):
            self.i += 1
        text, parts, last, candidate = "", [], None, False
        while self.peek() != "E":
            if self.i >= len(self.s):
                raise Bad(f"a nested name not closed in {self.s!r}")
            if candidate:
                self.subs.append(text)              # the prefix so far
                candidate = False
            c = self.peek()
            if c == "S" and not parts:
                sub, _ = self.substitution()
                text = sub
                parts.append(sub)
                last = ("subst", sub)
                continue
            if c == "T" and not parts:
                self.i += 1
                text = f"T{self.seq_id()}"
                parts.append(text)
                last = ("param", text)
                candidate = True
                continue
            if c == "I":
                if not parts:
                    raise Bad(f"template arguments with no name in {self.s!r}")
                args = self.template_args()
                text += args
                parts[-1] += args
                last = ("args", text)
                candidate = True
                continue
            part = self.unqualified(text)
            if part[0] == "structor":
                text = f"{text}::{part[2]}" if text else part[2]
                parts.append(part[2])
                last = part
                candidate = False
                if self.peek() != "E":
                    raise Bad(f"a constructor or destructor not last in {self.s!r}")
                continue
            text = f"{text}::{part[1]}" if text else part[1]
            parts.append(part[1])
            last = part
            candidate = True
            if self.peek() == "I":                  # a template's name is a candidate before its arguments
                self.subs.append(text)
                candidate = False
        if candidate and not function:
            self.subs.append(text)                  # the whole type
        self.take("E")
        if not parts:
            raise Bad(f"an empty nested name in {self.s!r}")
        return Name(text, parts, True, start, self.i, last)


def read_type(mangled):
    """a class type's mangled name read whole: its Name, or Bad."""
    r = Reader(mangled)
    c = r.peek()
    if not (c == "N" or c.isdigit() or r.peek(2) == "St"):
        raise Bad(f"not a class type: {mangled!r}")
    name = r.name()
    if r.i != len(mangled):
        raise Bad(f"{mangled[r.i:]!r} left after the type in {mangled!r}")
    if name.last[0] == "structor":
        raise Bad(f"a structor is not a type: {mangled!r}")
    return name


def is_class_type(mangled):
    try:
        read_type(mangled)
        return True
    except Bad:
        return False


def demangle(mangled):
    """a class type's mangled name, or a symbol (_Z...), as C++; None if this module cannot
    read it. symbols: the function's qualified name only, without its parameters."""
    try:
        if mangled.startswith("_Z"):
            return read_symbol(mangled)[0]
        return read_type(mangled).text
    except Bad:
        return None


def is_mangled_class(name):
    """a class's name that is its mangled type: a nested one (N...E) or one at the top
    (3Foo, 3FooIiE, St6vectorIiE), read whole. a mangled name is also a C++ identifier
    (N2nn3FooE), so this is asked first; a plain name never reads whole as one."""
    return bool(re.match(r"N[rVK]*(?:\d|S|T)|\d|St\d", name)) and is_class_type(name)


def class_key(name):
    """the mangled type name of a class known by a plain C++ name (A::B::C -> N1A1B1CE, a
    single one A -> 1A) or by its mangled name already (kept, once it reads as a class type);
    None for any other (a template written as C++: its arguments' kinds are not known)."""
    if is_mangled_class(name):
        return name
    if PLAIN.fullmatch(name):
        parts = name.split("::")
        body = "".join(f"{len(p)}{p}" for p in parts)
        return body if len(parts) == 1 else f"N{body}E"
    return None


def readable(name):
    """a class's name for people: a mangled key demangled, a plain one as it is."""
    return (demangle(name) or name) if is_mangled_class(name) else name


def read_symbol(symbol):
    """(qualified name, Name) of a function symbol _Z<name>..., special names (_ZTV...) and
    thunks (_ZThn<n>_...) read as the function or type they name."""
    if not symbol.startswith("_Z"):
        raise Bad(f"not a mangled symbol: {symbol!r}")
    rest = symbol[2:]
    m = re.match(r"T[hv]n?\d+_(?:n?\d+_)?", rest)
    if m:
        return read_symbol("_Z" + rest[m.end():])
    if rest[:2] in ("TV", "TI", "TS", "TT"):
        name = read_type(rest[2:])
        what = {"TV": "vtable for ", "TI": "typeinfo for ", "TS": "typeinfo name for ",
                "TT": "VTT for "}[rest[:2]]
        return what + name.text, name
    r = Reader(rest)
    name = r.name(function=True)
    return name.text, name


def structor(symbol):
    """(class key, 'C' or 'D', '0'..'3', parameters) of a constructor's or destructor's symbol,
    or None. _ZN2nn3nex3JobD1Ev -> ('N2nn3nex3JobE', 'D', '1', 'v'); a class at the top
    (_ZN3FooC2Ev) has the key 3Foo, as its type is written."""
    if not symbol.startswith("_ZN"):
        return None
    try:
        r = Reader(symbol[2:])
        name = r.nested(function=True)
    except Bad:
        return None
    if name.last[0] != "structor":
        return None
    body = symbol[2:][:name.end]                    # N<prefix><C1|D1>E
    m = re.fullmatch(r"N([rVK]*)(.*)([CD][0-3])E", body)
    if not m or m.group(1):
        return None
    prefix = m.group(2)
    # a class at the top (Foo, Foo<int>, std::vector<int>) is written unscoped as a type
    unscoped = len(name.parts) == (3 if prefix.startswith("St") else 2)
    key = prefix if unscoped else f"N{prefix}E"
    if not is_class_type(key):
        return None
    return key, m.group(3)[0], m.group(3)[1], symbol[2 + name.end:]


def structor_symbol(key, kind, variant, params="v"):
    """the symbol of a class's constructor (kind 'C') or destructor ('D'): structor_symbol(
    'N2nn3nex3JobE', 'D', '1') -> _ZN2nn3nex3JobD1Ev; None when key is not a class type."""
    if not is_class_type(key):
        return None
    prefix = key[1:-1] if key.startswith("N") else key
    return f"_ZN{prefix}{kind}{variant}E{params}"


def vtable_symbol(key):
    return f"_ZTV{key}" if is_class_type(key) else None
