"""Regression checks for class names as the Itanium C++ ABI writes them (itanium.py), and for
match.py's use of them: a template class's vtable and destructors.

  python -I -m unittest discover -s tools -p test_itanium.py

a template class has no plain name: the tables keep it as its mangled type, as RTTI writes it
(N2ns4CallINS_4LeafEiNS_3JobEEE). match.py must find that class's _ZTV and its destructors'
addresses as it does for a plain one. the symbols below were written by armcc 4.1 (b1049,
--cpp --rtti) for classes made up for this test (abi.cpp in the docstring of CompilerNames):
nothing of any game. FIX tests fail on the code before the change; PINNED tests pass with and
without it; NEW tests check the module the change adds.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import config
import itanium
import match

# (an armcc symbol, the class key it names: its type's name as armcc's _ZTS string has it)
ARMCC = [
    ("_ZN3TopIN5outer5inner4LeafEED1Ev", "3TopIN5outer5inner4LeafEE"),
    ("_ZN5outer5inner3BoxINS0_4LeafEE5InnerD1Ev", "N5outer5inner3BoxINS0_4LeafEE5InnerE"),
    ("_ZN5outer5inner3BoxINS0_4LeafEED1Ev", "N5outer5inner3BoxINS0_4LeafEEE"),
    ("_ZN5outer5inner3BoxINS1_IPKNS0_4LeafEEEE5InnerD1Ev",
     "N5outer5inner3BoxINS1_IPKNS0_4LeafEEEE5InnerE"),
    ("_ZN5outer5inner3BoxINS1_IPKNS0_4LeafEEEED1Ev", "N5outer5inner3BoxINS1_IPKNS0_4LeafEEEEE"),
    ("_ZN5outer5inner3BoxIPFviRNS0_4LeafEEE5InnerD1Ev", "N5outer5inner3BoxIPFviRNS0_4LeafEEE5InnerE"),
    ("_ZN5outer5inner3BoxIPFviRNS0_4LeafEEED1Ev", "N5outer5inner3BoxIPFviRNS0_4LeafEEEE"),
    ("_ZN5outer5inner3BoxIPNS0_4LeafEE5InnerD1Ev", "N5outer5inner3BoxIPNS0_4LeafEE5InnerE"),
    ("_ZN5outer5inner4CallINS0_4LeafENS0_5OtherES2_ED1Ev", "N5outer5inner4CallINS0_4LeafENS0_5OtherES2_EE"),
    ("_ZN5outer5inner4CallINS0_4LeafEiNS0_5OtherEED1Ev", "N5outer5inner4CallINS0_4LeafEiNS0_5OtherEEE"),
    ("_ZN5outer5inner5ChainIPNS0_4LeafENS0_6PolicyIS3_EEED1Ev",
     "N5outer5inner5ChainIPNS0_4LeafENS0_6PolicyIS3_EEEE"),
    ("_ZN5outer5inner5FlagsILNS0_4ModeE7ELin3ELb1EED1Ev", "N5outer5inner5FlagsILNS0_4ModeE7ELin3ELb1EEE"),
    ("_ZN5outer5inner5PlainC1Ev", "N5outer5inner5PlainE"),
    ("_ZN5outer5inner5PlainD1Ev", "N5outer5inner5PlainE"),
    ("_ZN6SingleD1Ev", "6Single"),
]
# the keys as llvm-cxxfilt prints them (but for "> >", which C++03 needs and armcc's sources use)
READABLE = {
    "3TopIN5outer5inner4LeafEE": "Top<outer::inner::Leaf>",
    "6Single": "Single",
    "N5outer5inner3BoxINS0_4LeafEE5InnerE": "outer::inner::Box<outer::inner::Leaf>::Inner",
    "N5outer5inner3BoxINS1_IPKNS0_4LeafEEEEE":
        "outer::inner::Box<outer::inner::Box<outer::inner::Leaf const*> >",
    "N5outer5inner3BoxIPFviRNS0_4LeafEEEE": "outer::inner::Box<void (*)(int, outer::inner::Leaf&)>",
    "N5outer5inner4CallINS0_4LeafENS0_5OtherES2_EE":
        "outer::inner::Call<outer::inner::Leaf, outer::inner::Other, outer::inner::Leaf>",
    "N5outer5inner5ChainIPNS0_4LeafENS0_6PolicyIS3_EEEE":
        "outer::inner::Chain<outer::inner::Leaf*, outer::inner::Policy<outer::inner::Leaf*> >",
    "N5outer5inner5FlagsILNS0_4ModeE7ELin3ELb1EEE": "outer::inner::Flags<(outer::inner::Mode)7, -3, true>",
}


class CompilerNames(unittest.TestCase):
    """abi.cpp, compiled with armcc 4.1 --cpp --rtti -O3:

    namespace outer { namespace inner {
    struct Leaf { virtual ~Leaf(); };  struct Other { virtual ~Other(); };
    enum Mode { MODE_A, MODE_B = 7 };
    template <class A, class B, class Base> struct Call : public Base { virtual ~Call(); };
    template <class T> struct Box { virtual ~Box(); struct Inner { virtual ~Inner(); }; };
    template <Mode M, int N, bool B> struct Flags { virtual ~Flags(); };
    template <class T, class P> struct Chain { virtual ~Chain(); };
    template <class T> struct Policy {};
    struct Plain { virtual ~Plain(); Plain(); };
    (out-of-line definitions, then explicit instantiations of Call<Leaf, Other, Leaf>,
    Call<Leaf, int, Other>, Box<Leaf>, Box<Leaf *>::Inner, Box<Box<const Leaf *> >,
    Flags<MODE_B, -3, true>, Chain<Leaf *, Policy<Leaf *> >, Box<void (*)(int, Leaf &)>) } }
    template <class T> struct Top { virtual ~Top(); };  (Top<outer::inner::Leaf>)
    struct Single { virtual ~Single(); };
    """

    def test_NEW_structor_gives_the_type_name(self):
        for symbol, key in ARMCC:
            with self.subTest(symbol=symbol):
                found = itanium.structor(symbol)
                self.assertIsNotNone(found)
                self.assertEqual(found[0], key)
                self.assertEqual(found[3], "v")

    def test_NEW_structor_symbol_is_armcc_s(self):
        for symbol, key in ARMCC:
            _, kind, variant, params = itanium.structor(symbol)
            self.assertEqual(itanium.structor_symbol(key, kind, variant, params), symbol)
            self.assertEqual(itanium.vtable_symbol(key), "_ZTV" + key)

    def test_NEW_every_variant(self):
        key = "N5outer5inner4CallINS0_4LeafEiNS0_5OtherEEE"
        for kind, variant in (("C", "1"), ("C", "2"), ("C", "3"), ("D", "0"), ("D", "1"), ("D", "2")):
            symbol = itanium.structor_symbol(key, kind, variant)
            self.assertEqual(itanium.structor(symbol), (key, kind, variant, "v"))

    def test_NEW_demangle_as_llvm_cxxfilt(self):
        for key, text in READABLE.items():
            with self.subTest(key=key):
                self.assertEqual(itanium.demangle(key), text)
                self.assertEqual(itanium.readable(key), text)

    def test_NEW_substitutions_number_prefixes(self):
        # S_ = outer, S0_ = outer::inner, S1_ = outer::inner::Box (the template), then the
        # arguments' types: S1_ in Box<Box<...> > is the template's name again
        self.assertEqual(itanium.demangle("N5outer5inner3BoxINS1_IiEEEE"),
                         "outer::inner::Box<outer::inner::Box<int> >")
        self.assertEqual(itanium.demangle("N5outer5inner4CallINS0_4LeafENS0_5OtherES2_EE"),
                         "outer::inner::Call<outer::inner::Leaf, outer::inner::Other, outer::inner::Leaf>")


class Keys(unittest.TestCase):
    def test_PINNED_plain_names(self):
        for name, key in (("A", "1A"), ("ns::A", "N2ns1AE"), ("a::b::Cde", "N1a1b3CdeE"),
                          ("_GLOBAL__N__14_x_cpp_0802cbf8::Exit", "N29_GLOBAL__N__14_x_cpp_0802cbf84ExitE")):
            self.assertEqual(match.mangle_class(name), key)
            self.assertEqual(itanium.class_key(name), key)

    def test_PINNED_not_a_class(self):
        for name in ("ns::Call<int>", "", "a::", "1x2"):
            self.assertIsNone(match.mangle_class(name), name)

    def test_FIX_a_mangled_template_is_its_own_key(self):
        # it is also a C++ identifier: before, it was mangled as one (65N2...)
        for _, key in ARMCC:
            self.assertEqual(match.mangle_class(key), key)

    def test_NEW_plain_name_is_not_taken_for_a_mangled_one(self):
        for name in ("Node", "N3D", "NetE", "N2nnE3", "Sound", "St", "Task"):
            self.assertFalse(itanium.is_mangled_class(name), name)
            self.assertEqual(itanium.readable(name), name)

    def test_NEW_structor_rejects(self):
        for symbol in ("_ZN2ns4Call3RunEv", "_ZdlPv", "_ZN2ns1AD1Ei", "_ZNK2ns1A3GetEv", "sub_00100000"):
            found = itanium.structor(symbol)
            self.assertTrue(found is None or found[3] != "v", symbol)

    def test_NEW_std(self):
        self.assertEqual(itanium.structor("_ZNSt6vectorIiSaIiEED1Ev"), ("St6vectorIiSaIiEE", "D", "1", "v"))
        self.assertEqual(itanium.demangle("St6vectorIiSaIiEE"), "std::vector<int, std::allocator<int> >")
        self.assertEqual(itanium.structor("_ZNSt3foo3BarD2Ev"), ("NSt3foo3BarE", "D", "2", "v"))


TEMPLATE = "N2ns4CallINS_4LeafEiNS_3JobEEE"
FUNCTIONS = f"""module,start,end,body,mode,kind,name,class,slot,method,library
code.bin,00100000,00100010,16,arm,-,,{TEMPLATE},0,~{TEMPLATE},
code.bin,00100010,00100020,16,arm,-,,{TEMPLATE},1,~{TEMPLATE},
code.bin,00100020,00100030,16,arm,-,,ns::Job,0,~Job,
code.bin,00100030,00100040,16,arm,-,,ns::Job,1,~Job,
code.bin,00100040,00100050,16,arm,-,,Top,0,~Top,
"""
VTABLES = f"""module,vtable,top,class,slot,target,name
code.bin,00200108,0,{TEMPLATE},0,code.bin:00100000,
code.bin,00200108,0,{TEMPLATE},1,code.bin:00100010,
code.bin,00200208,0,ns::Job,0,code.bin:00100020,
code.bin,00200208,0,ns::Job,1,code.bin:00100030,
code.bin,00200308,0,Top,0,code.bin:00100040,
"""


class Tables:
    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        (self.root / "functions.csv").write_text(FUNCTIONS, encoding="utf-8")
        (self.root / "vtables.csv").write_text(VTABLES, encoding="utf-8")

    def __enter__(self):
        self.patches = [patch.object(config, "CONFIG", self.root), patch.object(match, "_vtables", None),
                        patch.object(match, "_dtor_slots", None)]
        for p in self.patches:
            p.start()
        return self.root

    def __exit__(self, *exc):
        for p in reversed(self.patches):
            p.stop()
        self.dir.cleanup()


class Addresses(unittest.TestCase):
    def test_PINNED_plain_vtable_and_destructors(self):
        with Tables():
            self.assertEqual(match.vtable_address("N2ns3JobE", "code.bin"), 0x00200208)
            self.assertEqual(match.destructor_address("_ZN2ns3JobD1Ev", "code.bin"), 0x00100020)
            self.assertEqual(match.destructor_address("_ZN2ns3JobD2Ev", "code.bin"), 0x00100020)
            self.assertEqual(match.destructor_address("_ZN2ns3JobD0Ev", "code.bin"), 0x00100030)
            self.assertEqual(match.destructor_address("_ZN3TopD1Ev", "code.bin"), 0x00100040)
            self.assertIsNone(match.destructor_address("_ZN2ns3JobD1Ev", "DllX"))
            self.assertIsNone(match.destructor_address("_ZN2ns3JobC1Ev", "code.bin"))

    def test_FIX_template_vtable(self):
        with Tables():
            self.assertEqual(match.vtable_address(TEMPLATE, "code.bin"), 0x00200108)

    def test_FIX_template_destructors(self):
        with Tables():
            self.assertEqual(match.destructor_address(f"_ZN2ns4CallINS_4LeafEiNS_3JobEED1Ev", "code.bin"), 0x00100000)
            self.assertEqual(match.destructor_address(f"_ZN2ns4CallINS_4LeafEiNS_3JobEED2Ev", "code.bin"), 0x00100000)
            self.assertEqual(match.destructor_address(f"_ZN2ns4CallINS_4LeafEiNS_3JobEED0Ev", "code.bin"), 0x00100010)


if __name__ == "__main__":
    unittest.main()
