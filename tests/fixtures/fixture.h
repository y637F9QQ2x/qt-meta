// Fixture classes for the Qt Metadata Recovery tests.
//
// tests/synthfixtures.py generates the test suite's byte fixtures from these
// classes (as each Qt version's moc output describes them); the optional
// tests/fixtures/build.sh compiles this program with real Qt versions for a local
// cross-check (see tests/fixtures/PROVENANCE.md).  The classes cover what the parser
// has to decode: signals (one with a private-signal tag), slots of every access
// level, invokable methods (const, cloned by a default argument, revisioned,
// with unresolved parameter types), an invokable constructor, properties with
// READ/WRITE/RESET/NOTIFY/MEMBER/CONSTANT/REVISION, an enum, a flag type, class
// infos, a gadget and a gadget derived from it, a namespace, related meta
// objects (properties whose enum type belongs to another class) and an
// inheritance chain inside the module.

#ifndef QTMETA_FIXTURE_H
#define QTMETA_FIXTURE_H

#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QVariant>

namespace fx {
Q_NAMESPACE
enum class Channel { Red = 1, Green = 2, Blue = 4 };
Q_ENUM_NS(Channel)
}  // namespace fx

class Point
{
    Q_GADGET
    Q_PROPERTY(int x MEMBER x)
    Q_PROPERTY(int y MEMBER y)
public:
    enum Kind { Cartesian, Polar };
    Q_ENUM(Kind)
    Q_INVOKABLE int manhattan() const;
    int x = 0;
    int y = 0;
};

class Point3 : public Point
{
    Q_GADGET
    Q_PROPERTY(int z MEMBER z)
public:
    int z = 0;
};

class Counter : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("Author", "qt-meta fixture")
    Q_CLASSINFO("Version", "1.0")
    Q_PROPERTY(int value READ value WRITE setValue RESET resetValue NOTIFY valueChanged)
    Q_PROPERTY(QString label READ label WRITE setLabel NOTIFY labelChanged)
    Q_PROPERTY(Mode mode READ mode WRITE setMode)
    Q_PROPERTY(Options options READ options WRITE setOptions)
    Q_PROPERTY(int step MEMBER m_step)
    Q_PROPERTY(double ratio READ ratio CONSTANT)
    Q_PROPERTY(int level READ level WRITE setLevel NOTIFY levelChanged REVISION 3)

public:
    enum Mode { Off = 0, On = 1, Auto = 7 };
    Q_ENUM(Mode)
    enum Option { NoOption = 0x0, Wrap = 0x1, Clamp = 0x2, Loud = 0x80 };
    Q_DECLARE_FLAGS(Options, Option)
    Q_FLAG(Options)
#if defined(FX_WIDE_FLAGS)
    enum class Wide : quint64 { Low = 0x1, High = Q_UINT64_C(0x10000000000) };
    Q_DECLARE_FLAGS(Wides, Wide)
    Q_FLAG(Wides)
#endif

    Q_INVOKABLE explicit Counter(QObject *parent = nullptr);
    ~Counter() override;

    int value() const;
    QString label() const;
    Mode mode() const;
    Options options() const;
    double ratio() const;
    int level() const;
    void setLevel(int level);

    Q_INVOKABLE int add(int a, int b = 1) const;
    Q_INVOKABLE QString describe() const;
    Q_INVOKABLE void attach(fx::Channel channel, const Point &where, Counter *peer);
    Q_REVISION(2) Q_INVOKABLE void revisioned(qint64 big);

public Q_SLOTS:
    void setValue(int value);
    void setLabel(const QString &label);
    void setMode(Counter::Mode mode);
    void setOptions(Counter::Options options);
    void resetValue();
    void increment();

Q_SIGNALS:
    void valueChanged(int newValue);
    void labelChanged(const QString &label);
    void overflow(int value, int limit);
    void levelChanged();
    void secret(int code, QPrivateSignal);

private:
    int m_value = 0;
    int m_step = 1;
    int m_level = 0;
    Mode m_mode = Off;
    Options m_options;
    QString m_label;
};

Q_DECLARE_OPERATORS_FOR_FLAGS(Counter::Options)

namespace fx {
class Worker : public Counter
{
    Q_OBJECT
    Q_PROPERTY(fx::Channel channel MEMBER m_channel)
public:
    explicit Worker(QObject *parent = nullptr);
    Channel m_channel = Channel::Red;
public Q_SLOTS:
    void process(const QVariant &item, bool urgent);
protected Q_SLOTS:
    void tick();
Q_SIGNALS:
    void finished(const QString &result);
};
}  // namespace fx

class Display : public QObject
{
    Q_OBJECT
    Q_PROPERTY(Counter::Mode mode MEMBER mode)
public:
    explicit Display(QObject *parent = nullptr);
    int shown = 0;
    QString text;
    Counter::Mode mode = Counter::Off;
public Q_SLOTS:
    void show(int value);
    void showText(const QString &text);
    void onFinished(const QString &result);
};

#endif  // QTMETA_FIXTURE_H
