# Test fixtures

Every `*.json.gz` file here is the program in `tests/fixtures/` (`fixture.h`, `fixture.cpp`,
`main.cpp`, written for this test suite) after `moc` of one Qt version, compiled for one
target and reduced by `tests/fixtures/reduce.py`. `tests/fixtures/build.sh` rebuilds all of
them.

| File | Qt (qtbase archive) | moc revision | Target | Compiler |
| --- | --- | --- | --- | --- |
| `qt5152-elf-x86_64` | 5.15.2 | 8 | Linux x86-64 PIE executable | g++ 15.2 |
| `qt5152-elf-i686` | 5.15.2 | 8 | Linux x86 shared object | i686-linux-gnu-g++ 15.2 |
| `qt5152-elf-s390x` | 5.15.2 | 8 | Linux s390x (big-endian) shared object | s390x-linux-gnu-g++ 15.2 |
| `qt5152-pe-x86_64` | 5.15.2 | 8 | Windows x86-64 executable | x86_64-w64-mingw32-g++ 13.2 |
| `qt624-elf-x86_64` | 6.2.4 | 10 | Linux x86-64 PIE executable | g++ 15.2 |
| `qt624-pe-i686` | 6.2.4 | 10 | Windows x86 executable | i686-w64-mingw32-g++ 13.2 |
| `qt653-elf-x86_64` | 6.5.3 | 11 | Linux x86-64 PIE executable | g++ 15.2 |
| `qt653-elf-s390x` | 6.5.3 | 11 | Linux s390x shared object | s390x-linux-gnu-g++ 15.2 |
| `qt683-elf-x86_64` | 6.8.3 | 12 | Linux x86-64 PIE executable | g++ 15.2 |
| `qt683-elf-aarch64` | 6.8.3 | 12 | Linux AArch64 shared object | aarch64-linux-gnu-g++ 15.2 |
| `qt693-elf-x86_64` | 6.9.3 | 13 | Linux x86-64 PIE executable | g++ 15.2 |
| `qt693-elf-i686` | 6.9.3 | 13 | Linux x86 shared object | i686-linux-gnu-g++ 15.2 |
| `qt693-pe-x86_64` | 6.9.3 | 13 | Windows x86-64 executable | x86_64-w64-mingw32-g++ 13.2 |
| `qt6121-elf-x86_64` | 6.12.1 | 13 | Linux x86-64 PIE executable | g++ 15.2 |

The moc output is always that of the Qt version's own `moc` (from the official qtbase
archive). Linux x86-64 builds are linked against that version's QtCore; the other targets
need no Qt build: shared objects leave the Qt symbols undefined, and the Windows executables
link against an import library made from the undefined symbols (so the superclass links go
through real import slots, and Qt 6 uses its Windows superclass getters). The 6.9 and 6.12
builds define `FX_WIDE_FLAGS`, which adds a 64-bit flag type; Linux builds keep Qt's debug
`SIGNAL()`/`SLOT()` strings with their source locations, Windows builds use `QT_NO_DEBUG`.

`reduce.py` keeps every allocated section at its address and applies the dynamic
relocations the way a loader would: internal pointers get the image base, references to
undefined symbols point into an `extern` region with one slot per symbol, and import slots
(GOT and IAT entries) keep their symbol names. Executable code is zero-filled except the
superclass getter functions of the Windows Qt 6 builds (`lea`/`mov` and `ret`, a few bytes
each), so the fixtures hold metadata, not compiled code. Only the undefined symbols are
analysis input (as in a stripped binary); the defined symbols of the unstripped binary are
stored as `truth` and used only to check the results.
