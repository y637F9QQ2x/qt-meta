"""Constants of the moc output format (from the public qtbase headers).

Struct layouts and numeric values follow ``qtmocconstants.h``,
``qmetaobject_p.h``, ``qobjectdefs.h`` and ``qmetatype.h`` of the qtbase
sources of each Qt version.  The moc output revision decides the layout:

==========  ==============  =================================================
revision    Qt              change
==========  ==============  =================================================
7           5.0 - 5.11      parameter types in the data array
8           5.12 - 5.15     enums get an alias (enum name) field
9           6.0 - 6.1       method/property metatypes; properties inline
10          6.2 - 6.4       class metatype stored; const methods flagged
11          6.5             void metatype stored
12          6.6 - 6.8       enum metatypes stored
13          6.9 and later   64-bit enums/flags; method revision moved
==========  ==============  =================================================
"""

from __future__ import annotations

from typing import Dict, Sequence, Tuple

__all__ = [
    "CALLS_QT5", "CALLS_QT6", "ENUM_FLAG_NAMES", "ENUM_IS_64BIT", "ENUM_IS_FLAG", "ENUM_IS_SCOPED",
    "HEADER_FIELDS", "HEADER_SIZE", "IS_UNRESOLVED_SIGNAL", "IS_UNRESOLVED_TYPE", "MAX_KNOWN_REVISION",
    "METAOBJECT_FLAG_NAMES", "METATYPES_QT5", "METATYPES_QT6", "METHOD_ACCESS", "METHOD_FLAG_NAMES",
    "METHOD_KINDS", "MIN_REVISION", "PROPERTY_FLAGS_QT5", "PROPERTY_FLAGS_QT6", "PROPERTY_FLAG_NAMES_QT5",
    "PROPERTY_FLAG_NAMES_QT6", "QT_LABELS", "TYPE_NAME_INDEX_MASK", "call_name", "call_names", "call_value",
    "flag_names", "is_builtin_id", "qt_major", "revision_label", "type_name",
]

MIN_REVISION = 7
MAX_KNOWN_REVISION = 13

QT_LABELS: Dict[int, str] = {
    7: "Qt 5.0 to 5.11",
    8: "Qt 5.12 to 5.15",
    9: "Qt 6.0 to 6.1",
    10: "Qt 6.2 to 6.4",
    11: "Qt 6.5",
    12: "Qt 6.6 to 6.8",
    13: "Qt 6.9 or later",
}

#: The 14 ints of ``QMetaObjectPrivate`` at the start of every data array.
HEADER_FIELDS: Tuple[str, ...] = (
    "revision", "className", "classInfoCount", "classInfoData", "methodCount", "methodData", "propertyCount",
    "propertyData", "enumeratorCount", "enumeratorData", "constructorCount", "constructorData", "flags",
    "signalCount",
)
HEADER_SIZE = len(HEADER_FIELDS)

# MetaDataFlags
IS_UNRESOLVED_TYPE = 0x80000000
TYPE_NAME_INDEX_MASK = 0x7FFFFFFF
IS_UNRESOLVED_SIGNAL = 0x70000000

# MethodFlags
ACCESS_MASK = 0x03
METHOD_TYPE_MASK = 0x0C
METHOD_METHOD = 0x00
METHOD_SIGNAL = 0x04
METHOD_SLOT = 0x08
METHOD_CONSTRUCTOR = 0x0C
METHOD_COMPATIBILITY = 0x10
METHOD_CLONED = 0x20
METHOD_SCRIPTABLE = 0x40
METHOD_REVISIONED = 0x80
METHOD_IS_CONST = 0x100

METHOD_ACCESS: Tuple[str, ...] = ("private", "protected", "public", "access3")
METHOD_KINDS: Dict[int, str] = {METHOD_METHOD: "method", METHOD_SIGNAL: "signal", METHOD_SLOT: "slot",
                                METHOD_CONSTRUCTOR: "constructor"}
METHOD_FLAG_NAMES: Tuple[Tuple[int, str], ...] = (
    (METHOD_COMPATIBILITY, "Compatibility"), (METHOD_CLONED, "Cloned"), (METHOD_SCRIPTABLE, "Scriptable"),
    (METHOD_REVISIONED, "Revisioned"), (METHOD_IS_CONST, "Const"),
)

# PropertyFlags shared by every revision
PROP_READABLE = 0x00000001
PROP_WRITABLE = 0x00000002
PROP_RESETTABLE = 0x00000004
PROP_ENUM_OR_FLAG = 0x00000008
PROP_ALIAS = 0x00000010            # Qt 6
PROP_VIRTUAL = 0x00000020          # Qt 6.10 and later
PROP_OVERRIDE = 0x00000040         # Qt 6.10 and later
PROP_STD_CPP_SET = 0x00000100
PROP_CONSTANT = 0x00000400
PROP_FINAL = 0x00000800
PROP_DESIGNABLE = 0x00001000
PROP_RESOLVE_DESIGNABLE = 0x00002000   # Qt 5
PROP_SCRIPTABLE = 0x00004000
PROP_RESOLVE_SCRIPTABLE = 0x00008000   # Qt 5
PROP_STORED = 0x00010000
PROP_RESOLVE_STORED = 0x00020000   # Qt 5
PROP_EDITABLE = 0x00040000         # Qt 5
PROP_RESOLVE_EDITABLE = 0x00080000  # Qt 5
PROP_USER = 0x00100000
PROP_RESOLVE_USER = 0x00200000     # Qt 5
PROP_NOTIFY = 0x00400000           # Qt 5 (a notify array follows the property table)
PROP_REVISIONED = 0x00800000       # Qt 5 (a revision array follows the property table)
PROP_REQUIRED = 0x01000000         # Qt 5.15 and Qt 6
PROP_BINDABLE = 0x02000000         # Qt 6

PROPERTY_FLAG_NAMES_QT5: Tuple[Tuple[int, str], ...] = (
    (PROP_READABLE, "Readable"), (PROP_WRITABLE, "Writable"), (PROP_RESETTABLE, "Resettable"),
    (PROP_ENUM_OR_FLAG, "EnumOrFlag"), (PROP_STD_CPP_SET, "StdCppSet"), (PROP_CONSTANT, "Constant"),
    (PROP_FINAL, "Final"), (PROP_DESIGNABLE, "Designable"), (PROP_RESOLVE_DESIGNABLE, "ResolveDesignable"),
    (PROP_SCRIPTABLE, "Scriptable"), (PROP_RESOLVE_SCRIPTABLE, "ResolveScriptable"), (PROP_STORED, "Stored"),
    (PROP_RESOLVE_STORED, "ResolveStored"), (PROP_EDITABLE, "Editable"), (PROP_RESOLVE_EDITABLE, "ResolveEditable"),
    (PROP_USER, "User"), (PROP_RESOLVE_USER, "ResolveUser"), (PROP_NOTIFY, "Notify"),
    (PROP_REVISIONED, "Revisioned"), (PROP_REQUIRED, "Required"),
)
PROPERTY_FLAG_NAMES_QT6: Tuple[Tuple[int, str], ...] = (
    (PROP_READABLE, "Readable"), (PROP_WRITABLE, "Writable"), (PROP_RESETTABLE, "Resettable"),
    (PROP_ENUM_OR_FLAG, "EnumOrFlag"), (PROP_ALIAS, "Alias"), (PROP_VIRTUAL, "Virtual"),
    (PROP_OVERRIDE, "Override"), (PROP_STD_CPP_SET, "StdCppSet"), (PROP_CONSTANT, "Constant"),
    (PROP_FINAL, "Final"), (PROP_DESIGNABLE, "Designable"), (PROP_SCRIPTABLE, "Scriptable"),
    (PROP_STORED, "Stored"), (PROP_USER, "User"), (PROP_REQUIRED, "Required"), (PROP_BINDABLE, "Bindable"),
)


def _mask(table: Sequence[Tuple[int, str]]) -> int:
    value = 0
    for bit, _name in table:
        value |= bit
    return value


#: Every property flag bit the revision's Qt version defines.
PROPERTY_FLAGS_QT5 = _mask(PROPERTY_FLAG_NAMES_QT5)
PROPERTY_FLAGS_QT6 = _mask(PROPERTY_FLAG_NAMES_QT6)

# EnumFlags
ENUM_IS_FLAG = 0x1
ENUM_IS_SCOPED = 0x2
ENUM_IS_64BIT = 0x40     # revision 13
ENUM_FLAG_NAMES: Tuple[Tuple[int, str], ...] = ((ENUM_IS_FLAG, "Flag"), (ENUM_IS_SCOPED, "Scoped"),
                                              (ENUM_IS_64BIT, "64Bit"))

# MetaObjectFlag (header field "flags")
DYNAMIC_METAOBJECT = 0x01
REQUIRES_VARIANT_METAOBJECT = 0x02
PROPERTY_ACCESS_IN_STATIC_METACALL = 0x04
ALLOCATED_METAOBJECT = 0x08
METAOBJECT_FLAG_NAMES: Tuple[Tuple[int, str], ...] = (
    (DYNAMIC_METAOBJECT, "DynamicMetaObject"), (REQUIRES_VARIANT_METAOBJECT, "RequiresVariantMetaObject"),
    (PROPERTY_ACCESS_IN_STATIC_METACALL, "PropertyAccessInStaticMetaCall"),
    (ALLOCATED_METAOBJECT, "AllocatedMetaObject"),
)

#: ``QMetaObject::Call`` of Qt 5 and Qt 6 (the argument ``_c`` of ``qt_static_metacall``).
CALLS_QT5: Tuple[str, ...] = (
    "InvokeMetaMethod", "ReadProperty", "WriteProperty", "ResetProperty", "QueryPropertyDesignable",
    "QueryPropertyScriptable", "QueryPropertyStored", "QueryPropertyEditable", "QueryPropertyUser",
    "CreateInstance", "IndexOfMethod", "RegisterPropertyMetaType", "RegisterMethodArgumentMetaType",
)
CALLS_QT6: Tuple[str, ...] = (
    "InvokeMetaMethod", "ReadProperty", "WriteProperty", "ResetProperty", "CreateInstance", "IndexOfMethod",
    "RegisterPropertyMetaType", "RegisterMethodArgumentMetaType", "BindableProperty", "CustomCall",
    "ConstructInPlace",
)

#: Built-in ``QMetaType`` ids and the type names moc writes for them.
METATYPES_QT5: Dict[int, str] = {
    0: "", 1: "bool", 2: "int", 3: "uint", 4: "qlonglong", 5: "qulonglong", 6: "double", 7: "QChar",
    8: "QVariantMap", 9: "QVariantList", 10: "QString", 11: "QStringList", 12: "QByteArray", 13: "QBitArray",
    14: "QDate", 15: "QTime", 16: "QDateTime", 17: "QUrl", 18: "QLocale", 19: "QRect", 20: "QRectF", 21: "QSize",
    22: "QSizeF", 23: "QLine", 24: "QLineF", 25: "QPoint", 26: "QPointF", 27: "QRegExp", 28: "QVariantHash",
    29: "QEasingCurve", 30: "QUuid", 31: "void*", 32: "long", 33: "short", 34: "char", 35: "ulong", 36: "ushort",
    37: "uchar", 38: "float", 39: "QObject*", 40: "signed char", 41: "QVariant", 42: "QModelIndex", 43: "void",
    44: "QRegularExpression", 45: "QJsonValue", 46: "QJsonObject", 47: "QJsonArray", 48: "QJsonDocument",
    49: "QByteArrayList", 50: "QPersistentModelIndex", 51: "std::nullptr_t", 52: "QCborSimpleType",
    53: "QCborValue", 54: "QCborArray", 55: "QCborMap", 64: "QFont", 65: "QPixmap", 66: "QBrush", 67: "QColor",
    68: "QPalette", 69: "QIcon", 70: "QImage", 71: "QPolygon", 72: "QRegion", 73: "QBitmap", 74: "QCursor",
    75: "QKeySequence", 76: "QPen", 77: "QTextLength", 78: "QTextFormat", 79: "QMatrix", 80: "QTransform",
    81: "QMatrix4x4", 82: "QVector2D", 83: "QVector3D", 84: "QVector4D", 85: "QQuaternion", 86: "QPolygonF",
    87: "QColorSpace", 121: "QSizePolicy",
}
METATYPES_QT6: Dict[int, str] = {
    0: "", 1: "bool", 2: "int", 3: "uint", 4: "qlonglong", 5: "qulonglong", 6: "double", 7: "QChar",
    8: "QVariantMap", 9: "QVariantList", 10: "QString", 11: "QStringList", 12: "QByteArray", 13: "QBitArray",
    14: "QDate", 15: "QTime", 16: "QDateTime", 17: "QUrl", 18: "QLocale", 19: "QRect", 20: "QRectF", 21: "QSize",
    22: "QSizeF", 23: "QLine", 24: "QLineF", 25: "QPoint", 26: "QPointF", 28: "QVariantHash", 29: "QEasingCurve",
    30: "QUuid", 31: "void*", 32: "long", 33: "short", 34: "char", 35: "ulong", 36: "ushort", 37: "uchar",
    38: "float", 39: "QObject*", 40: "signed char", 41: "QVariant", 42: "QModelIndex", 43: "void",
    44: "QRegularExpression", 45: "QJsonValue", 46: "QJsonObject", 47: "QJsonArray", 48: "QJsonDocument",
    49: "QByteArrayList", 50: "QPersistentModelIndex", 51: "std::nullptr_t", 52: "QCborSimpleType",
    53: "QCborValue", 54: "QCborArray", 55: "QCborMap", 56: "char16_t", 57: "char32_t", 58: "QVariantPair",
    63: "qfloat16", 0x1000: "QFont", 0x1001: "QPixmap", 0x1002: "QBrush", 0x1003: "QColor", 0x1004: "QPalette",
    0x1005: "QIcon", 0x1006: "QImage", 0x1007: "QPolygon", 0x1008: "QRegion", 0x1009: "QBitmap",
    0x100A: "QCursor", 0x100B: "QKeySequence", 0x100C: "QPen", 0x100D: "QTextLength", 0x100E: "QTextFormat",
    0x1010: "QTransform", 0x1011: "QMatrix4x4", 0x1012: "QVector2D", 0x1013: "QVector3D", 0x1014: "QVector4D",
    0x1015: "QQuaternion", 0x1016: "QPolygonF", 0x1017: "QColorSpace", 0x2000: "QSizePolicy",
}
#: First id of the types registered at run time (never written by moc as a built-in id).
USER_TYPE_QT5 = 1024
USER_TYPE_QT6 = 65536


def qt_major(revision: int) -> int:
    """The Qt major version that writes moc output ``revision``."""
    return 5 if revision <= 8 else 6


def revision_label(revision: int) -> str:
    """``"Qt 6.6 to 6.8"`` for revision 12 (newer revisions are labelled as such)."""
    if revision in QT_LABELS:
        return QT_LABELS[revision]
    if revision > MAX_KNOWN_REVISION:
        return f"newer than Qt 6.9 (revision {revision})"
    return f"unsupported revision {revision}"


def type_name(type_id: int, revision: int) -> str:
    """The name of built-in metatype ``type_id`` (``QMetaType(0x...)`` for an unknown id)."""
    table = METATYPES_QT5 if qt_major(revision) == 5 else METATYPES_QT6
    name = table.get(type_id)
    return name if name is not None else f"QMetaType({type_id:#x})"


def is_builtin_id(type_id: int, revision: int) -> bool:
    """``type_id`` is below the first user type id of the revision's Qt version."""
    return 0 <= type_id < (USER_TYPE_QT5 if qt_major(revision) == 5 else USER_TYPE_QT6)


def call_names(revision: int) -> Sequence[str]:
    return CALLS_QT5 if qt_major(revision) == 5 else CALLS_QT6


def call_name(value: int, revision: int) -> str:
    """The ``QMetaObject::Call`` enumerator name of ``value`` for the revision's Qt version."""
    names = call_names(revision)
    return names[value] if 0 <= value < len(names) else f"Call({value})"


def call_value(name: str, revision: int) -> int:
    """The value of the ``QMetaObject::Call`` enumerator ``name`` (``-1`` if the version has none)."""
    names = call_names(revision)
    return names.index(name) if name in names else -1


def flag_names(value: int, table: Sequence[Tuple[int, str]]) -> Tuple[str, ...]:
    """The names of the bits of ``value`` in ``table``, then ``0x...`` for any unknown bits."""
    names = [name for bit, name in table if value & bit]
    known = 0
    for bit, _name in table:
        known |= bit
    if value & ~known:
        names.append(f"{value & ~known:#x}")
    return tuple(names)
