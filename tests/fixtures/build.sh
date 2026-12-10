#!/bin/bash
# Rebuild the byte fixtures in tests/data/ from fixture.h, fixture.cpp and main.cpp.
#
# Needs: the qtbase archive of each Qt version below (for example installed with
# aqtinstall: `aqt install-qt linux desktop 6.9.3 linux_gcc_64 --archives qtbase`),
# a native g++, the cross compilers named in TARGETS (Debian/Ubuntu packages
# g++-i686-linux-gnu, g++-aarch64-linux-gnu, g++-s390x-linux-gnu, g++-mingw-w64-x86-64
# and g++-mingw-w64-i686) and python3.  Nothing here is needed to run the tests.
#
#   QT_ROOT=~/qt ./build.sh            # QT_ROOT holds <version>/gcc_64 for every version
#
# Each fixture is the moc output of the host Qt version compiled for the target:
# Linux x86-64 builds are PIE executables linked against that version's QtCore; the
# other targets are shared objects (Linux) or executables linked against an import
# library made from the undefined symbols (Windows), because no Qt build for those
# targets is needed to produce the metadata.  reduce.py then keeps the mapped data,
# applies the relocations the way a loader would and records the ground truth.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
QT_ROOT="${QT_ROOT:?set QT_ROOT to the directory that holds <version>/gcc_64}"
OUT="${OUT:-$HOME/qtmeta-fixture-build}"
DATA="${DATA:-$HERE/../data}"

# version  target  [extra defines]
TARGETS=(
    "5.15.2 elf-x86_64"
    "5.15.2 elf-i686"
    "5.15.2 elf-s390x"
    "5.15.2 pe-x86_64"
    "6.2.4 elf-x86_64"
    "6.2.4 pe-i686"
    "6.5.3 elf-x86_64"
    "6.5.3 elf-s390x"
    "6.8.3 elf-x86_64"
    "6.8.3 elf-aarch64"
    "6.9.3 elf-x86_64 -DFX_WIDE_FLAGS"
    "6.9.3 elf-i686 -DFX_WIDE_FLAGS"
    "6.9.3 pe-x86_64 -DFX_WIDE_FLAGS"
    "6.12.1 elf-x86_64 -DFX_WIDE_FLAGS"
)

cxx_for() {
    case "$1" in
        elf-x86_64) echo g++ ;;
        elf-i686) echo i686-linux-gnu-g++ ;;
        elf-aarch64) echo aarch64-linux-gnu-g++ ;;
        elf-s390x) echo s390x-linux-gnu-g++ ;;
        pe-x86_64) echo x86_64-w64-mingw32-g++ ;;
        pe-i686) echo i686-w64-mingw32-g++ ;;
    esac
}

tool_for() {  # binutils tool of the target
    local cxx; cxx="$(cxx_for "$1")"
    if [ "$cxx" = g++ ]; then echo "$2"; else echo "${cxx%g++}$2"; fi
}

mkdir -p "$OUT" "$DATA"
for spec in "${TARGETS[@]}"; do
    set -- $spec
    version="$1"; target="$2"; shift 2; defines="$*"
    qt="$QT_ROOT/$version/gcc_64"
    major="${version%%.*}"
    moc="$qt/libexec/moc"; [ -x "$moc" ] || moc="$qt/bin/moc"
    work="$OUT/$version-$target"
    rm -rf "$work"; mkdir -p "$work"
    cp "$HERE/fixture.h" "$HERE/fixture.cpp" "$HERE/main.cpp" "$work/"
    cd "$work"
    echo "=== Qt $version $target"
    # shellcheck disable=SC2086
    "$moc" $defines -I"$qt/include" -I"$qt/include/QtCore" fixture.h -o moc_fixture.cpp
    cxx="$(cxx_for "$target")"
    flags="-std=c++17 -O2 -g0 -I$qt/include -I$qt/include/QtCore $defines"
    if [ "$major" = 5 ]; then flags="$flags -include limits -Wno-deprecated-copy -Wno-class-memaccess"; fi
    case "$target" in
        elf-*) flags="$flags -fPIC" ;;
        pe-*) flags="$flags -DQT_NO_DEBUG" ;;
    esac
    for src in fixture.cpp moc_fixture.cpp main.cpp; do
        # shellcheck disable=SC2086
        "$cxx" $flags -c "$src" -o "${src%.cpp}.o"
    done
    case "$target" in
        elf-x86_64)
            "$cxx" -o fixture fixture.o moc_fixture.o main.o -L"$qt/lib" -lQt${major}Core \
                -Wl,--allow-shlib-undefined -Wl,-rpath-link,"$qt/lib"
            binary=fixture ;;
        elf-*)
            "$cxx" -shared -o libfixture.so fixture.o moc_fixture.o main.o
            binary=libfixture.so ;;
        pe-*)
            nm="$(tool_for "$target" nm)"
            dlltool="$(tool_for "$target" dlltool)"
            # 32-bit Windows decorates every symbol with a leading underscore
            undecorate='s/^__imp_//'; dllflags=""
            if [ "$target" = pe-i686 ]; then undecorate='s/^__imp_//; s/^_\(_Z\)/\1/'; dllflags="-U"; fi
            # an import library for the Qt symbols the objects use (functions and DATA)
            {
                echo "LIBRARY Qt${major}Core.dll"
                echo "EXPORTS"
                "$nm" -u fixture.o moc_fixture.o main.o | awk '{print $NF}' | sed -e "$undecorate" \
                    | grep -E '^(_Z.*(Q[A-Z]|qt_|Qt)|qt_)' | sort -u | while read -r name; do
                    case "$name" in
                        *staticMetaObject*|_ZTI*|_ZTV*|_ZTS*|*shared_null*|*_empty*|qt_version_tag*)
                            echo "    $name DATA" ;;
                        *) echo "    $name" ;;
                    esac
                done
            } > qtcore.def
            # shellcheck disable=SC2086
            "$dlltool" $dllflags -d qtcore.def -D "Qt${major}Core.dll" -l libqtcore.a
            "$cxx" -o fixture.exe fixture.o moc_fixture.o main.o libqtcore.a
            binary=fixture.exe ;;
    esac
    "$(tool_for "$target" nm)" "$binary" > symbols.txt
    python3 "$HERE/reduce.py" --binary "$binary" --symbols symbols.txt --moc moc_fixture.cpp \
        --qt-version "$version" --target "$target" --out "$DATA/qt${version//./}-$target.json.gz"
    cd "$HERE"
done
