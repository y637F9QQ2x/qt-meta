// Out-of-line definitions of the fixture classes (kept apart from the moc output so the
// compiler cannot inline the slots into qt_static_metacall).

#include "fixture.h"

int Point::manhattan() const
{
    return x + y;
}

Counter::Counter(QObject *parent) : QObject(parent) {}

Counter::~Counter() = default;

int Counter::value() const
{
    return m_value;
}

QString Counter::label() const
{
    return m_label;
}

Counter::Mode Counter::mode() const
{
    return m_mode;
}

Counter::Options Counter::options() const
{
    return m_options;
}

double Counter::ratio() const
{
    return 0.5;
}

int Counter::level() const
{
    return m_level;
}

void Counter::setLevel(int level)
{
    if (m_level != level) {
        m_level = level;
        Q_EMIT levelChanged();
    }
}

int Counter::add(int a, int b) const
{
    return a + b + m_value;
}

QString Counter::describe() const
{
    return m_label + QString::number(m_value);
}

void Counter::attach(fx::Channel channel, const Point &where, Counter *peer)
{
    m_value += int(channel) + where.x;
    if (peer)
        peer->setValue(m_value);
}

void Counter::revisioned(qint64 big)
{
    m_value = int(big >> 3);
}

void Counter::setValue(int value)
{
    if (value == m_value)
        return;
    m_value = value;
    Q_EMIT valueChanged(value);
    if (value > 100)
        Q_EMIT overflow(value, 100);
    if (value < 0)
        Q_EMIT secret(value, QPrivateSignal());
}

void Counter::setLabel(const QString &label)
{
    if (label != m_label) {
        m_label = label;
        Q_EMIT labelChanged(label);
    }
}

void Counter::setMode(Counter::Mode mode)
{
    m_mode = mode;
}

void Counter::setOptions(Counter::Options options)
{
    m_options = options;
}

void Counter::resetValue()
{
    setValue(0);
}

void Counter::increment()
{
    setValue(m_value + m_step);
}

fx::Worker::Worker(QObject *parent) : Counter(parent) {}

void fx::Worker::process(const QVariant &item, bool urgent)
{
    setValue(item.toInt() + (urgent ? 1 : 0));
    Q_EMIT finished(describe());
}

void fx::Worker::tick()
{
    increment();
}

Display::Display(QObject *parent) : QObject(parent) {}

void Display::show(int value)
{
    shown += value;
}

void Display::showText(const QString &value)
{
    text = value;
}

void Display::onFinished(const QString &result)
{
    text = result;
    ++shown;
}
