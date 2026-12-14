from __future__ import annotations

import random

import pytest

from qt_meta.core.connect import (MAX_CANDIDATES, AddressUse, ConnectEdge, MethodIndex, MethodRef, StringUse,
                                  pair_address_uses, pair_string_uses)
from qt_meta.core.errors import AnalysisCancelled
from qt_meta.core.memory import MemoryImage, Region
from qt_meta.core.recover import analyze_image
from qt_meta.core.signatures import (SignalSlotString, find_signal_slot_strings, parse_signal_slot, signature_key,
                                     split_signature, type_key)

from mocgen import FClass, FMethod, ImageBuilder, sample_class


@pytest.mark.parametrize("a, b", [
    ("const QString &", "QString"), ("QString const&", "QString"), ("unsigned int", "uint"), ("unsigned", "uint"),
    ("qint64", "qlonglong"), ("long long", "qlonglong"), ("quint64", "qulonglong"), ("QVariantMap", "QMap<QString, QVariant>"),
    ("QStringList", "QList<QString>"), ("QVector<int>", "QList<int>"), ("QList<QList<int> >", "QList<QList<int>>"),
    ("const char *", "char*"), ("struct Foo*", "Foo*"), ("enum Mode", "Mode"), ("qreal", "double"),
])
def test_type_keys_unify_spellings(a, b):
    assert type_key(a) == type_key(b)


def test_type_keys_keep_differences():
    assert type_key("int") != type_key("uint") and type_key("char*") != type_key("char**")
    assert type_key("QList<int>") != type_key("QList<uint>")


def test_signatures():
    assert split_signature("valueChanged(int, QString)") == ("valueChanged", ("int", "QString"))
    assert split_signature("f()") == ("f", ()) and split_signature(" f( void ) ") == ("f", ())
    assert split_signature("f(QMap<int, int>, bool)") == ("f", ("QMap<int, int>", "bool"))
    assert split_signature("not a signature") is None
    assert signature_key("labelChanged(const QString &)") == signature_key("labelChanged(QString)")
    assert signature_key("garbage here") == "garbagehere"


def test_parse_signal_slot():
    found = parse_signal_slot(b"2valueChanged(int)", 0x10, b"main.cpp:12\0next")
    assert (found.code, found.kind, found.name, found.signature, found.location) == \
        ("2", "signal", "valueChanged", "valueChanged(int)", "main.cpp:12")
    assert found.text == "SIGNAL(valueChanged(int))" and found.key == "valueChanged(int)"
    assert parse_signal_slot(b"1show( int )").signature == "show(int)"
    assert parse_signal_slot(b"0method()").kind == "method"
    assert parse_signal_slot(b"1slot()", 0, b"not a location").location == ""
    for raw in (b"3x()", b"2()", b"2f(", b"2f(()", b"2f\xff()", b"valueChanged(int)"):
        assert parse_signal_slot(raw) is None


def test_find_signal_slot_strings():
    blob = b"\0junk\0" + b"2valueChanged(int)\0main.cpp:7\0" + b"1show(int)\0" + b"x2notastring(int)\0"
    image = MemoryImage([Region(0x1000, blob), Region(0x9000, b"\x002hidden()\0", executable=True)])
    found = find_signal_slot_strings(image)
    assert [(s.address, s.signature, s.location) for s in found] == [
        (0x1006, "valueChanged(int)", "main.cpp:7"), (0x1024, "show(int)", "")]
    flat = MemoryImage([Region(0x1000, b"\x001slot()\0")])
    assert [s.signature for s in find_signal_slot_strings(flat, window=4)] == ["slot()"]
    with pytest.raises(AnalysisCancelled):
        find_signal_slot_strings(image, should_cancel=lambda: True)


def test_long_strings_across_a_window_boundary():
    name = "v" * 300
    params = ",".join(["int"] * 98)  # 391 characters: close to the 400 the pattern allows
    long = f"2{name}({params})".encode()
    assert len(long) > 512
    blob = b"\0" * (1024 - 10) + long + b"\0" + b"\x001show(int)\0" + b"\0" * 64
    image = MemoryImage([Region(0x1000, blob)])
    found = find_signal_slot_strings(image, window=1024)
    assert [(s.address, s.name) for s in found] == [(0x1000 + 1014, name), (0x1000 + 1014 + len(long) + 2, "show")]


def test_windowed_search_equals_one_search():
    parts = [b"\0junk\0", b"2valueChanged(int)\0main.cpp:7\0", b"1show( int )\0", b"x2notastring(int)\0",
             b"2" + b"w" * 1000 + b"(" + b"QString," * 49 + b"int)\0", b"0m()\0", b"\x011slot( )\0",
             b"2" + b"n" * 1100 + b"()\0", b"2spaced" + b" " * 70 + b"()\0", b"1tab\t\t()\t\0"]
    blob = b"".join(parts * 3)
    image = MemoryImage([Region(0x1000, blob), Region(0x20000, b"\0" * 333 + blob)])
    whole = find_signal_slot_strings(image, window=1 << 20)
    # per copy: valueChanged, show, the 1001-character name, m, slot and tab (identifiers over 1 KiB and
    # whitespace runs over 64 bytes are not SIGNAL()/SLOT() output)
    assert len(whole) == 2 * 3 * 6
    for window in (7, 64, 513, 1000, 1557, 4096):
        assert find_signal_slot_strings(image, window=window) == whole, window


def classes():
    builder = ImageBuilder()
    builder.add_class(sample_class(), 12)
    builder.add_class(FClass("Display", slots=[FMethod("show", params=[("int", "v")])],
                             signals=[FMethod("shown", params=[("int", "v")])]), 12)
    for name in ("A", "B", "C", "D", "E"):
        builder.add_class(FClass(name, signals=[FMethod("ping")]), 12)
    return analyze_image(builder.image()).classes


def test_method_index():
    index = MethodIndex(classes())
    assert [r.label for r in index.lookup("valueChanged(const int &)", "2")] == ["Counter::valueChanged(int)"]
    assert [r.label for r in index.lookup("show(int)", "1")] == ["Display::show(int)"]
    assert [r.kind for r in index.lookup("shown(int)", "1")] == ["signal"]  # a SLOT() may name a signal
    assert [r.label for r in index.lookup("add(int)", "0")] == ["Counter::add(int)"]
    assert index.lookup("missing()", "2") == ()
    assert len(index.lookup("ping()", "2")) == 5


def test_lookup_counted():
    index = MethodIndex(classes())
    refs, count = index.lookup_counted("ping()", "2")
    assert len(refs) == 5 and count == 5 and index.lookup("ping()", "2") == refs
    builder = ImageBuilder()
    for name in "ABCDEFG":
        builder.add_class(FClass(name, signals=[FMethod("ping")]), 12)
    seven = MethodIndex(analyze_image(builder.image()).classes)
    refs, count = seven.lookup_counted("ping()", "2")
    assert [r.class_name for r in refs] == list("ABCDE") and count == 7  # MAX_CANDIDATES + 1 kept, all counted
    assert seven.lookup("ping()", "2") == refs and len(seven.by_key["ping()"]) == 7
    shown, count = index.lookup_counted("shown(int)", "1")  # a SLOT() may name a signal
    assert [(r.label, r.kind) for r in shown] == [("Display::shown(int)", "signal")] and count == 1
    assert index.lookup_counted("missing()", "0") == ((), 0)
    edge = ConnectEdge("string", 1, 2, "SIGNAL(ping())", "SLOT(x())", refs, (), "", (), count + 6)
    assert edge.describe() == "connect: SIGNAL(ping()) (ambiguous: 7 classes) -> SLOT(x()) (not in a recovered class)"
    assert edge.signal_total == 7 and edge.slot_total == 0 and edge.signal is None


def _lookup_oracle(index: MethodIndex, signature: str, code: str):
    """Every method ``signature`` names for ``code`` (the unbounded rule, from ``by_key``)."""
    refs = index.by_key.get(signature_key(signature), [])
    for kind in {"2": ("signal",), "1": ("slot", "method", "signal"), "0": ("method", "slot", "signal")}[code]:
        found = [ref for ref in refs if ref.kind == kind]
        if found:
            return found
    return []


def test_random_string_uses_keep_edges_small():
    rng = random.Random(6363)
    pool = [f"m{n}" for n in range(6)]
    builder = ImageBuilder()
    for number in range(300):  # each name is declared by up to a few hundred classes, as signal, slot or method
        names = rng.sample(pool, 3)
        builder.add_class(FClass(f"K{number}", signals=[FMethod(names[0])], slots=[FMethod(names[1])],
                                 methods=[FMethod(names[2])]), 12)
    md = analyze_image(builder.image())
    assert len(md.classes) == 300
    index = MethodIndex(md.classes)
    strings = [parse_signal_slot(f"{code}{name}()".encode(), 0x9000 + 0x10 * k)
               for k, (code, name) in enumerate((c, n) for c in "012" for n in pool + ["missing"])]
    for string in strings:
        refs, count = index.lookup_counted(string.signature, string.code)
        oracle = _lookup_oracle(index, string.signature, string.code)
        assert list(refs) == oracle[:MAX_CANDIDATES + 1] and count == len(oracle)
    largest = 0
    for _ in range(2000):
        uses = [StringUse(rng.choice([0x100, 0x200]), rng.randrange(0, 600, 2), rng.choice(strings),
                          rng.choice([None, None, 0x5000]), rng.choice([None, 1, 3]))
                for _ in range(rng.randint(0, 12))]
        edges, unpaired = pair_string_uses(uses, index, sender_first=rng.random() < 0.5)
        assert 2 * len(edges) + len(unpaired) == len(uses)
        for edge in edges:
            for refs, count in ((edge.signals, edge.signal_count), (edge.slots, edge.slot_count)):
                assert len(refs) <= MAX_CANDIDATES + 1 and count >= len(refs)
                largest = max(largest, count)
            assert isinstance(edge.describe(), str)
    assert largest > 50  # the signatures really are ambiguous


def use(function, site, raw, address):
    return StringUse(function, site, parse_signal_slot(raw, address))


def test_pair_string_uses():
    index = MethodIndex(classes())
    uses = [use(0x100, 0x110, b"2valueChanged(int)", 0x9000), use(0x100, 0x118, b"1show(int)", 0x9100),
            use(0x100, 0x400, b"2ping()", 0x9200), use(0x100, 0x900, b"1show(int)", 0x9100),
            use(0x200, 0x210, b"1show(int)", 0x9100), use(0x300, 0x310, b"2ping()", 0x9200),
            use(0x300, 0x318, b"2shown(int)", 0x9300)]
    edges, unpaired = pair_string_uses(uses, index)
    assert [(e.function, e.site, e.signal.label, e.slot.label) for e in edges if e.signal and e.slot] == \
        [(0x100, 0x110, "Counter::valueChanged(int)", "Display::show(int)")]
    assert [e.sites for e in edges] == [(0x110, 0x118), (0x310, 0x318)]
    ping = edges[1]
    assert ping.signal is None and len(ping.signals) == 5 and ping.slot.label == "Display::shown(int)"
    assert "ambiguous: 5 classes" in ping.describe()
    assert [(u.function, u.site) for u in unpaired] == [(0x100, 0x400), (0x100, 0x900), (0x200, 0x210)]


def test_edge_descriptions():
    one = MethodRef("A", 0, "signal", "ping()")
    two = MethodRef("B", 0, "signal", "ping()")
    edge = ConnectEdge("string", 1, 2, "SIGNAL(ping())", "SLOT(x())", (one, two), (), "f.cpp:3")
    assert edge.describe() == "connect: SIGNAL(ping()) (one of A, B) -> SLOT(x()) (not in a recovered class) [f.cpp:3]"
    pmf = ConnectEdge("pointer-to-member", 1, 2, one.label, two.label, (one,), (two,))
    assert pmf.describe() == "connect (pointer to member): A::ping() -> B::ping()"


def test_pair_address_uses():
    sig = MethodRef("Counter", 0, "signal", "valueChanged(int)")
    other_sig = MethodRef("Counter", 1, "signal", "changed()")
    slot = MethodRef("Display", 0, "slot", "show(int)")
    methods = {0xA0: sig, 0xA1: other_sig, 0xB0: slot}
    uses = [AddressUse(0x100, 0x120, 0xB0), AddressUse(0x100, 0x110, 0xA0), AddressUse(0x100, 0x500, 0xA1),
            AddressUse(0x100, 0x508, 0xA0), AddressUse(0x200, 0x210, 0xA0), AddressUse(0x200, 0x2000, 0xB0),
            AddressUse(0x100, 0x130, 0xCC)]
    edges = pair_address_uses(uses, methods)
    assert [(e.site, e.signal.label, e.slot.label) for e in edges] == [
        (0x110, "Counter::valueChanged(int)", "Display::show(int)"), (0x500, "Counter::changed()",
                                                                      "Counter::valueChanged(int)")]
    assert edges[0].sites == (0x110, 0x120) and edges[0].kind == "pointer-to-member"
    assert pair_address_uses([], methods) == []


def test_signal_slot_string_dataclass():
    s = SignalSlotString(1, "1", "show", "show(int)")
    assert s.kind == "slot" and s.text == "SLOT(show(int))"


def test_strings_in_executable_sections_given_as_ranges():
    image = MemoryImage([Region(0x9000, b"\x002hidden()\0", executable=True), Region(0xA000, b"\0" * 8)])
    assert find_signal_slot_strings(image) == []
    assert [s.signature for s in find_signal_slot_strings(image, [(0x9000, 0x900B)])] == ["hidden()"]
