# Qt Metadata Recovery

Qt Metadata Recovery recovers the Qt classes of a binary from the metadata `moc` generates:
class names and hierarchy, signals, slots, invokable methods and constructors with their
signatures, properties, enums, flags and class infos. It labels and types the tables, names
the functions `qt_static_metacall` dispatches to, and connects signals to the slots they reach.

No RTTI and no symbols are needed. ELF, PE and Mach-O binaries built with Qt 5.0 to 6.9
and later (moc output revisions 7 to 13) are supported, for 32- and 64-bit and for both
byte orders.

```cpp
// moc revision 13 (Qt 6.9 or later), staticMetaObject at 0x140007620, qt_static_metacall at 0x140001ed0
class Counter : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("Author", "qt-meta fixture")
    Q_PROPERTY(int value READ value WRITE setValue RESET resetValue NOTIFY valueChanged)
    Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged REVISION(3))
public:
    enum Mode { Off = 0, On = 1, Auto = 7 };
    Q_ENUM(Mode)
    enum class Wide : quint64 { Low = 0x1, High = 0x10000000000 };
    Q_DECLARE_FLAGS(Wides, Wide)
    Q_FLAG(Wides)
    Q_INVOKABLE Counter(QObject* parent = {});
    Q_INVOKABLE int add(int a, int b = {}) const;
Q_SIGNALS:
    void valueChanged(int newValue);
public Q_SLOTS:
    void setValue(int value);
};
```

*(An excerpt of Show Class Declarations on a stripped 64-bit Windows build of the test
program, whose source is in `tests/fixtures/`.)*

## The Qt meta-object system

Qt programs dispatch most of their behavior through the meta-object system: signals reach
slots through `QMetaObject::activate`, and `qt_static_metacall` calls the slots by index.
Without the class metadata a reverse engineer sees anonymous functions behind a switch and
no link between a signal and its slots. Daniel Pistelli, and later the authors of
QtREAnalyzer, QtRE and QtMetaParser, showed how much this metadata helps and how to read it
(see [Prior art](#prior-art)). This extension reads the same metadata inside Binary Ninja,
following the public description of the moc output format.

## Installation

Clone this repository into your Binary Ninja user plugins folder (**Plugins > Open Plugin
Folder...**) and restart Binary Ninja:

```
git clone https://github.com/y637F9QQ2x/qt-meta
```

The folder name does not matter. There are no dependencies beyond the Python standard
library and Binary Ninja's Python 3 (3.10 or newer); Binary Ninja build 10601 or newer is
required.

## Usage

All commands are under **Plugins > Qt Metadata Recovery** and in the command palette. The
commands that read the whole view run in the background with Cancel, and each stage of a
command is one undo step: Label Meta Objects and Add Connection References are one step each,
Name Methods is two (qt_static_metacall, then the methods), and Recover All is up to three
(tables, methods, connections); cancelling keeps the stages already finished.

| Command | What it does |
| --- | --- |
| Recover All | Everything below: labels and types the meta objects and tables, names and types the methods, adds the connection comments and references, and shows the report. |
| Label Meta Objects | Names and types each `Class::staticMetaObject`, `qt_meta_stringdata_Class`, `qt_meta_data_Class` and `Class::qt_static_metacall`, and comments the meta objects. |
| Name Methods | Names (and, where unambiguous, types) the signal, slot, invokable, constructor and property accessor functions. |
| Add Connection References | Comments `connect()` calls and emits and adds signal-to-slot cross-references. |
| Show Report (No Changes) | Reports the classes, the hierarchy and every table address without changing the view. |
| Show Class Declarations | Shows the classes as C++ declarations (base classes first). |
| Export Metadata... | Saves the classes, the named functions and the connections as JSON. |
| Parse Meta Object Here | Decodes the `QMetaObject` at the current address (for a meta object the search missed); the checks are lenient and newer revisions are read with the revision 13 rules. |
| Remove [qt-meta] Comments | Removes the comment lines this extension added (other comment text is kept). |

Names are only given where nothing but an analysis default (`sub_...`, `data_...`) is
there, so names that come from symbols or debug information, or that you gave, are kept;
data you typed yourself is not retyped.

### Export format

Export Metadata... writes one JSON object with `classes`, `string_tables`, `functions` (the
named functions), `connections`, `warnings` and `search` (the counts of the search:
candidate data arrays, pointer slots, records rejected and classes, and the most common
reasons a candidate record was rejected). Each class lists its methods,
constructors, properties, enums and class infos and the addresses of its tables. Names are
clipped at 1024 characters (with `...`), as in the reports, but no string of the binary is
lost:

* `string_tables` holds each decoded string table once, every string in full. A class names
  its table by `tables.string_table` (the position in `string_tables`) and
  `tables.stringdata` (its address). Exports of version 1.0.3 and earlier wrote these
  strings into every class, as `strings`; read them from `string_tables` instead.
* Class infos are written in full, such as the `D-Bus Introspection` XML of a D-Bus adaptor
  (several KiB), with `name_index` and `value_index`, the positions of their two strings in
  the class's string table. Texts over 1024 characters are written in full while their
  total in one export stays within 16 MiB; one that would go past that is clipped like a
  name and marked `"clipped": true`, and its full text is still in `string_tables`.

## How the meta objects are found

The search starts from the data arrays. Every 4-byte aligned position whose 14 ints look
like the `QMetaObjectPrivate` header that starts every `qt_meta_data_Class` array (a known
revision, small indices and counts, table offsets that are zero exactly for empty tables,
at most as many signals as methods) is a candidate. The data sections are searched with a
byte pattern in 1 MiB windows.

Every pointer-aligned slot of the data segments that holds a candidate's address is then
tried as the `data` field of a `QMetaObject` record in each layout the revision allows. A
record is kept when its string table and its data array decode completely: every string
index and table offset in range, only known flag bits, built-in types below the user-type
range, the end-of-data marker in place, a null `extradata`, a `static_metacall` pointing to
code and a C++ class name.

Symbols and links find the classes outside the searched sections. Slots that hold the
address of an imported `Base::staticMetaObject` are tried as superclass fields, local
`staticMetaObject` symbols are tried directly, and superclass, getter and
related-meta-object links are followed both ways.

Both string table formats are decoded: the Qt 5 `QByteArrayData` array (24-byte headers on
64-bit targets, 16 on 32-bit ones) and the Qt 6 offset/size pairs. The data array is read
through its table offsets, so the different table order of revision 13 needs no special
case; per-revision differences (method entry size, the Qt 5 property notify and revision
arrays, the enum alias field of revision 8, the method revision that moved in front of the
parameter block in revision 13, 64-bit enum values) are handled.

### Superclasses

| Link | Resolved through |
| --- | --- |
| A pointer to another meta object of the binary | the recovered class at that address |
| A pointer to an imported meta object (ELF, Mach-O) | the extern symbol `Base::staticMetaObject` |
| A pointer to an import slot (GOT/IAT) | the import symbol of the slot |
| Qt 6 on Windows: `{nullptr, getter}` | the getter's code (`lea`/`mov` on x86-64 and x86, `adrp` + `add`/`ldr` on AArch64, through jump thunks; `return nullptr` getters mean no base) |
| Qt 5 on Windows: null, written at start-up | the dynamic initializer that stores it (from the code references to the meta object) |

On Windows Qt 6 compiles `QMetaObject::SuperData` as two pointers (a direct one, null when a
getter is used, and the getter), so meta objects there have eight fields instead of seven.
The binary format decides the layout. In a binary of unknown format both layouts are tried;
a record found in both is decided by its superclass field (a pointer into code is a Windows
getter), then by a local `staticMetaObject` symbol at its address, then by the layout most
other classes of the binary use.

## Naming and typing the methods

Each signal body calls `QMetaObject::activate(this, &Class::staticMetaObject, index, args)`.
A small function whose activate calls all name one signal is that signal; any other activate
call is commented as an emit.

The High Level IL of `qt_static_metacall` is walked for the `switch (_id)` (or `if (_id ==
k)` chain) under each `_c == QMetaObject::Call` branch: `InvokeMetaMethod` case *i* calls
method *i*, `ReadProperty`/`WriteProperty`/`ResetProperty` case *i* calls property *i*'s
accessors, `CreateInstance` and `ConstructInPlace` (Qt 6.5 and later) case *i* call
constructor *i*. The first call to a function of the binary (not an import) in a case is
taken, leaving out calls whose arguments are all constants (`operator new(size)`, which
MSVC and static builds link into the binary): a method call always passes `this`. Calls
through the vtable (virtual slots) and inlined slots are not named.

`qt_static_metacall` gets the prototype `void (QObject* _o, QMetaObjectCall _c, int32_t _id,
void** _a)`. A method gets a prototype with `this` first when its parameter passing is
unambiguous: integers, floating point, enums, pointers, and the Qt classes that are never
trivially copyable and so are passed through a pointer (`QString`, `QVariant`, `QList<...>`,
...). Because moc normalizes `const T &` to `T`, other class types, which may be passed by
value in registers or on the stack, leave the method named but untyped. So do class
parameters of 32-bit MSVC builds, which copy a class passed by value into the argument
area, and flag types declared with `Q_DECLARE_FLAGS`: `QFlags<Enum>` is a class, which MSVC
returns through a hidden pointer. Revision 7 of moc does not record which flags are such
types, so a method using any flag type of a revision 7 class stays untyped.

Class return values use the hidden result pointer of the C++ ABI. It comes after `this` for
MSVC and before it for the Itanium ABI of GCC and Clang, MinGW builds of Windows programs
included (the symbol mangling tells the two apart). Methods whose result pointer travels in
a register of its own (AArch64) are left untyped. 32-bit Windows methods are `__thiscall`.

## Connections

A `SIGNAL()` string and a `SLOT()` string passed to one call, such as `"2valueChanged(int)"`
and `"1show(int)"`, are one `connect`. The strings are paired by the call that takes them
and their position in its argument list (the signal comes first), read from the High Level
IL, so the order the compiler loads them in does not matter. Where the IL does not show the
call, a `SIGNAL()` string is paired with the next string of the same function in argument
order (32-bit x86 pushes the arguments right to left, so the slot string comes first in the
code there). The signatures are matched against every recovered class, ignoring what Qt's
normalization ignores, such as `const &` and integer typedefs. The connect site gets a
comment (with the source location that debug builds embed) and references to the signal and
slot functions.

Pointer-to-member connects (`connect(a, &A::sig, b, &B::slot)`) are a best effort: an
instruction that takes the address of a known signal function is paired with a nearby one
that takes the address of another known method. The signal addresses that
`qt_static_metacall` compares against (its `IndexOfMethod` branch) are left out.

When both functions are known, the signal's `QMetaObject::activate` call gets a
cross-reference to the slot, so the slot's callers show the signals that reach it.

## Settings

Under **Settings > Qt Metadata Recovery**:

| Setting | Key | Default | Effect |
| --- | --- | --- | --- |
| Name meta objects and tables | `qt_meta.labelTables` | on | Names the meta objects, string tables and data arrays. |
| Type meta objects and tables | `qt_meta.typeTables` | on | Defines `QMetaObject` (or `QtMetaObject` when a `QMetaObject` type from elsewhere exists) and the `QtMoc*` table structs, and applies them; the data array is cut into typed tables. Other types of the same names that this extension did not define are kept. |
| Comment meta objects | `qt_meta.commentClasses` | on | Comments each meta object with its class, base class and member counts. |
| Name methods | `qt_meta.nameMethods` | on | Names `qt_static_metacall` and the functions it dispatches to, and the signal functions. |
| Type methods | `qt_meta.typeMethods` | on | Gives those functions prototypes where the parameter passing is unambiguous. |
| Connection references | `qt_meta.connectRefs` | on | Comments connect calls and emits and adds the signal-to-slot references. |
| Show report | `qt_meta.showReport` | on | Shows the Markdown report after recovery. |
| Maximum classes | `qt_meta.maxClasses` | 50000 | Keeps at most this many meta objects (the lowest addresses); the report says how many were left out. |
| Run automatically | `qt_meta.autoRun` | off | Runs Recover All when the initial analysis of a new binary finishes (binaries without Qt metadata and binaries recovered before are left alone). |

## Limitations

* Dynamic meta objects (built at run time with `QMetaObjectBuilder`, as QML does) are not in
  the file and are not recovered.
* One analysis decodes at most 16 MiB of data arrays and about four million strings; past
  that it keeps what it found.
* Property accessor names are not stored in the metadata. Show Class Declarations uses the
  names it found in `qt_static_metacall`, `setX` when the `StdCppSet` flag guarantees it,
  and the Qt naming convention otherwise; default argument values are shown as `= {}`.
* Pointer-to-member connects and the method switch analysis depend on Binary Ninja's IL and
  on the compiler not inlining the calls.
* The walk of one `qt_static_metacall` reads at most 300,000 High Level IL instructions; a
  larger one is read only in part and its later cases stay unnamed. The search for the
  `SIGNAL()`/`SLOT()` arguments of one function's calls reads at most 200,000 instructions;
  the strings past that point are paired by their position. Both cuts are logged.
* Signal functions are found from their call to `QMetaObject::activate`, which must be
  named by an import or a symbol. A statically linked binary without a PDB or symbols leaves
  it unnamed, so the signals stay unnamed and emits are not commented.
* The view is read up to 2 GiB; a segment past that is not searched.
* In a statically linked binary, a property case that only copies a member (a `MEMBER`
  property of a class type) calls a Qt library function, such as `QString`'s assignment;
  that function can be taken for the accessor. A function claimed for several members keeps
  one name, and the conflict is logged.

The report's warnings record these limits when they are reached: the decode caps, a partly
read `qt_static_metacall` or call search, an unnamed `QMetaObject::activate`, a segment past
2 GiB (by name) and the number of naming conflicts.

## Development

The parsers live in `qt_meta/core/` and use only the Python standard library: the memory
model (`memory`), the string tables (`strings`), the data arrays (`moc`), the meta-object
records (`metaobject`), symbol names (`symbols`), getter decoding (`getters`), the search
(`scan`, `recover`) and the work budget it shares across every candidate (`budget`), link
resolution (`resolve`), connections (`connect`), method binding and prototypes (`metacall`),
C declarations (`cgen`) and reports (`report`).
`qt_meta/bn_adapter.py` turns a view into core inputs, collects the IL evidence and applies
the results; `qt_meta/plugin.py` registers the commands and settings.

```
python -m pytest tests/
python -m coverage run -m pytest tests/ && python -m coverage report
```

The tests run against a fake `binaryninja` module in `tests/fake_binaryninja/`, which models
views, symbols, types (with a small C parser that computes struct sizes), functions, call
parameters, referenced constants and High Level IL trees. `tests/test_api_conformance.py`
compares the fake's signatures, attributes, enum values and HLIL operand names, and every
API name and method the plugin uses, with the Python sources of an installed Binary Ninja
(set `BN_PYTHON_API` to a specific installation); it is skipped where none is found.

All test data is synthetic and generated by the tests themselves; the repository holds no
compiled binaries and no third-party data (see `tests/fixtures/PROVENANCE.md`).
`tests/synthfixtures.py` lays the classes of the test program in `tests/fixtures/` out the
way moc output revisions 8 (Qt 5.15), 10 (6.2), 11 (6.5), 12 (6.8) and 13 (6.9 and 6.12)
and a linker would, for x86-64, x86, AArch64 and s390x Linux and for 64- and 32-bit
Windows. The string tables and data arrays for every revision come from an independent moc
emulator (`tests/mocgen.py`), which also feeds the seeded fuzz tests and the Mach-O layout
tests (tables and C strings in sections of the executable `__TEXT` segment). The coverage
report fails when the line and branch coverage of the core drops below 90%.

Opt-in environment variables of the tests:

| Variable | Effect |
| --- | --- |
| `QT_META_FIXTURES` | A directory of fixtures built locally from real moc output with `tests/fixtures/build.sh` (outside the repository, never committed): runs every fixture test on them too. Skipped when unset. |
| `QT_META_REAL_BINARIES` | A directory of Qt binaries (or `os.pathsep`-separated files): checks that every exported `staticMetaObject` is found. Skipped when unset. |
| `QT_META_PERF` | `1` also checks the wall-clock bounds of the scale tests (and of the real-binary test). Skipped by default: the default suite checks the work bounds functionally. |
| `BN_PYTHON_API` | The directory that contains `binaryninja/` of a Binary Ninja installation, for `tests/test_api_conformance.py`; without it the usual installation folders are tried. |

## Prior art

Reading Qt's meta-object data is not a new idea. This extension owes a great deal to the
people who explored it first and shared their work openly, and it is grateful to them:

* Daniel Pistelli, whose article [Qt Internals & Reversing](https://ntcore.com/files/qtrev.htm)
  (written for Qt 4.4, around 2008; no license stated) explained the meta-object data and
  shared an IDAPython script that displays it.
* diommsantos, the author of [QtREAnalyzer](https://github.com/diommsantos/QtREAnalyzer)
  (no license stated), a Ghidra extension to reverse-engineer Qt binaries.
* Haohuang Wen and Zhiqiang Lin of OSUSecLab, the authors of
  [QtRE](https://github.com/OSUSecLab/QtRE) (Apache-2.0), a Ghidra headless analyzer for Qt
  binaries that accompanies their USENIX Security 2023 paper "Egg Hunt in Tesla Infotainment:
  A First Look at Reverse Engineering of Qt Binaries".
* fjqisba, the author of [QtMetaParser](https://github.com/fjqisba/QtMetaParser) (MIT), an IDA
  plugin that parses Qt metadata.

These authors did the groundwork; this extension is only a modest, partial helper that
brings part of the same idea to Binary Ninja users, and it covers just the moc metadata
described above. It is an independent implementation. No code from these projects is used;
this implementation follows the public Qt moc output format documentation (the qtbase
headers `qtmocconstants.h`, `qmetaobject_p.h`, `qobjectdefs.h` and `qmetatype.h`). This
extension is not affiliated with or endorsed by The Qt Company or by the authors of these
tools.

## License

The struct layouts and constants follow the public qtbase headers (`qtmocconstants.h`,
`qmetaobject_p.h`, `qobjectdefs.h`, `qmetatype.h`); no Qt code is included. The tests use
only synthetic data that the test suite generates itself (see
`tests/fixtures/PROVENANCE.md`); no Qt binaries or other third-party data are included. Qt
is a registered trademark of The Qt Company Ltd. and its subsidiaries.

MIT, see [LICENSE](LICENSE).
