"""The full analysis of the fixture program as the moc of Qt 5.15 to 6.12 describes it, for ELF and PE targets.

Each fixture is the fixture program (tests/fixtures) as one moc output
revision describes it, laid out for one target by tests/synthfixtures.py; the
names of what the generator placed are the ground truth.  The analysis gets
only the imported symbols a stripped binary keeps.  With ``QT_META_FIXTURES``
set, fixtures built locally from real moc output run through the same tests.
"""

from __future__ import annotations

import pytest

from qt_meta.core import constants as C
from qt_meta.core.metaobject import Layout
from qt_meta.core.model import EXTERNAL, INTERNAL, NONE, RUNTIME
from qt_meta.core.recover import AnalysisOptions, analyze_image
from qt_meta.core.symbols import SymbolTable

from qtfixtures import CLASSES, FIXTURES, load

pytestmark = pytest.mark.parametrize("name", FIXTURES)


def _analyze(fx, *, hint=True, symbols=True, runtime_links=None):
    options = AnalysisOptions(layouts=fx.layouts if hint else None,
                              runtime_links=fx.windows if runtime_links is None else runtime_links)
    return analyze_image(fx.image(), symbols=fx.symbols() if symbols else SymbolTable(), options=options, arch=fx.arch)


def test_every_meta_object_is_found_at_its_address(name):
    fx = load(name)
    md = _analyze(fx)
    assert {c.name: c.address for c in md.classes} == fx.meta_objects()
    assert set(fx.meta_objects()) == set(CLASSES)
    assert md.revisions == (fx.revision,)
    assert md.layouts == (fx.layout,)
    assert md.ptrsize == fx.ptrsize and md.big_endian == fx.big_endian
    assert md.stat("classes") == len(CLASSES)


def test_found_without_a_format_hint_and_without_symbols(name):
    fx = load(name)
    for md in (_analyze(fx, hint=False), _analyze(fx, symbols=False), _analyze(fx, hint=False, symbols=False)):
        assert {c.name: c.address for c in md.classes} == fx.meta_objects()


def test_static_metacall_and_tables_match_the_symbols(name):
    fx = load(name)
    md = _analyze(fx)
    for cls in md.classes:
        short = cls.short_name
        expected = fx.function(f"{len(short)}{short}18qt_static_metacall")
        if cls.kind == "namespace":
            assert cls.static_metacall == 0
        else:
            assert cls.static_metacall == expected, cls.name
        if fx.revision >= 13:
            content = fx.function("qt_staticMetaObjectStaticContent", f"{len(short)}{short}") if cls.kind != \
                "namespace" else fx.function("qt_staticMetaObjectStaticContent_ZN2fxE")
            assert cls.record.data == content, cls.name
            assert cls.record.stringdata == cls.record.data + 4 * cls.moc.length, cls.name
        else:
            ident = cls.identifier if fx.revision < 11 else None
            stringdata = [a for n, a in fx.truth.items() if "qt_meta_stringdata_" in n and
                          (ident is None or n.endswith(ident)) and short in n]
            data = [a for n, a in fx.truth.items() if "qt_meta_data_" in n and short in n and
                    (ident is None or n.endswith(ident))]
            assert cls.record.stringdata in stringdata, cls.name
            assert cls.record.data in data, cls.name


def test_superclasses_resolve(name):
    fx = load(name)
    md = _analyze(fx)
    by_name = md.by_name
    worker = by_name["fx::Worker"].superclass
    assert (worker.kind, worker.name, worker.address) == (INTERNAL, "Counter", by_name["Counter"].address)
    for cls in ("Counter", "Display"):
        ref = by_name[cls].superclass
        if fx.revision <= 8 and fx.windows:
            assert ref.kind == RUNTIME  # written by a dynamic initializer at start-up
        else:
            assert (ref.kind, ref.name) == (EXTERNAL, "QObject")
            assert ("getter" in ref.via) == (fx.layout is Layout.QT6_INDIRECT)
    assert by_name["Point"].superclass.kind == NONE
    assert by_name["fx"].superclass.kind == NONE
    point3 = by_name["Point3"].superclass
    if fx.revision <= 8:
        assert point3.kind == NONE  # Qt 5 links gadget bases at run time
    else:
        assert (point3.kind, point3.name) == (INTERNAL, "Point")
    assert md.externals == (() if fx.revision <= 8 and fx.windows else ("QObject",))


def test_related_meta_objects(name):
    fx = load(name)
    md = _analyze(fx)
    by_name = md.by_name
    assert [(r.kind, r.name) for r in by_name["Display"].related] == [(INTERNAL, "Counter")]
    assert [(r.kind, r.name) for r in by_name["fx::Worker"].related] == [(INTERNAL, "fx")]
    assert by_name["Counter"].related == ()


def test_kinds(name):
    md = _analyze(load(name))
    assert {c.name: c.kind for c in md.classes} == {"Counter": "object", "Display": "object", "fx::Worker": "object",
                                                    "Point": "gadget", "Point3": "gadget", "fx": "namespace"}


def test_counter_members(name):
    fx = load(name)
    counter = _analyze(fx).by_name["Counter"].moc
    assert counter.class_name == "Counter" and counter.revision == fx.revision
    assert [(i.name, i.value) for i in counter.class_infos] == [("Author", "qt-meta fixture"), ("Version", "1.0")]
    assert [m.signature for m in counter.signals] == ["valueChanged(int)", "labelChanged(QString)", "overflow(int,int)",
                                                      "levelChanged()", "secret(int)"]
    assert [m.signature for m in counter.slots] == ["setValue(int)", "setLabel(QString)", "setMode(Counter::Mode)",
                                                    "setOptions(Counter::Options)", "resetValue()", "increment()"]
    assert [m.signature for m in counter.invokables] == ["add(int,int)", "add(int)", "describe()",
                                                         "attach(fx::Channel,Point,Counter*)", "revisioned(qlonglong)"]
    assert [m.cloned for m in counter.invokables] == [False, True, False, False, False]
    assert [a.name for a in counter.signals[0].arguments] == ["newValue"]
    assert counter.invokables[0].return_name == "int"
    assert counter.invokables[2].return_name == "QString"
    assert [m.signature for m in counter.constructors] == ["Counter(QObject*)", "Counter()"] or \
        [m.signature.split("(")[1] for m in counter.constructors] == ["QObject*)", ")"]
    assert [m.cloned for m in counter.constructors] == [False, True]
    revisioned = counter.invokables[4]
    assert revisioned.revisioned
    assert revisioned.revision == (2 if fx.revision <= 8 else 0xFF02)
    assert all(m.access == "public" for m in counter.methods)
    assert counter.invokables[0].is_const == (fx.revision >= 10)


def test_counter_properties(name):
    fx = load(name)
    cls = _analyze(fx).by_name["Counter"]
    props = {p.name: p for p in cls.moc.properties}
    assert list(props) == ["value", "label", "mode", "options", "step", "ratio", "level"]
    assert props["value"].type.name == "int" and props["value"].notify == 0
    assert props["value"].has(C.PROP_RESETTABLE) and props["value"].has(C.PROP_STD_CPP_SET)
    assert props["label"].type.name == "QString" and props["label"].notify == 1
    assert props["mode"].type.name == "Mode" and props["mode"].has(C.PROP_ENUM_OR_FLAG)
    assert props["ratio"].has(C.PROP_CONSTANT) and not props["ratio"].has(C.PROP_WRITABLE)
    assert props["level"].notify == 3
    assert props["level"].revision == (3 if fx.revision <= 8 else 0xFF03)
    assert props["step"].notify is None and props["step"].revision == 0


def test_counter_enums(name):
    fx = load(name)
    enums = {e.name: e for e in _analyze(fx).by_name["Counter"].moc.enumerators}
    expected = ["Mode", "Options"] + (["Wides"] if fx.revision >= 13 else [])
    assert list(enums) == expected
    assert [(k.name, k.value) for k in enums["Mode"].keys] == [("Off", 0), ("On", 1), ("Auto", 7)]
    options = enums["Options"]
    assert options.is_flag and options.enum_name == "Option" and not options.is_scoped
    assert [(k.name, k.value) for k in options.keys] == [("NoOption", 0), ("Wrap", 1), ("Clamp", 2), ("Loud", 0x80)]
    if fx.revision >= 13:
        wide = enums["Wides"]
        assert wide.is_64bit and wide.is_flag and wide.is_scoped and wide.enum_name == "Wide"
        assert [(k.name, k.value) for k in wide.keys] == [("Low", 1), ("High", 1 << 40)]


def test_other_classes(name):
    md = _analyze(load(name))
    by_name = md.by_name
    display = by_name["Display"].moc
    assert [m.signature for m in display.slots] == ["show(int)", "showText(QString)", "onFinished(QString)"]
    assert [(p.name, p.type.name) for p in display.properties] == [("mode", "Counter::Mode")]
    worker = by_name["fx::Worker"].moc
    assert [m.signature for m in worker.signals] == ["finished(QString)"]
    assert [(m.signature, m.access) for m in worker.slots] == [("process(QVariant,bool)", "public"),
                                                               ("tick()", "protected")]
    assert [(p.name, p.type.name) for p in worker.properties] == [("channel", "fx::Channel")]
    point = by_name["Point"].moc
    assert [p.name for p in point.properties] == ["x", "y"]
    assert [m.signature for m in point.invokables] == ["manhattan()"]
    assert point.flags & C.PROPERTY_ACCESS_IN_STATIC_METACALL
    namespace = by_name["fx"].moc
    channel = namespace.enumerators[0]
    assert channel.name == "Channel" and channel.is_scoped
    assert [(k.name, k.value) for k in channel.keys] == [("Red", 1), ("Green", 2), ("Blue", 4)]
    assert [p.name for p in by_name["Point3"].moc.properties] == ["z"]


def test_runtime_links_only_on_request(name):
    fx = load(name)
    md = _analyze(fx, runtime_links=False)
    assert all(c.superclass.kind != RUNTIME for c in md.classes)
