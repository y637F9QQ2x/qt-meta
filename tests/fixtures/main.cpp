// Connections of every kind the plugin annotates: SIGNAL()/SLOT() strings and
// pointer-to-member connects (including one to a signal of a base class).

#include "fixture.h"

int main(int argc, char **argv)
{
    Q_UNUSED(argv);
    Counter counter;
    Display display;
    fx::Worker worker;

    QObject::connect(&counter, SIGNAL(valueChanged(int)), &display, SLOT(show(int)));
    QObject::connect(&counter, SIGNAL(labelChanged(QString)), &display, SLOT(showText(QString)));
    QObject::connect(&counter, &Counter::overflow, &display, &Display::show);
    QObject::connect(&worker, &fx::Worker::finished, &display, &Display::onFinished);
    QObject::connect(&worker, &Counter::valueChanged, &counter, &Counter::setValue);

    counter.setValue(argc);
    worker.process(QVariant(argc), true);
    return display.shown;
}
