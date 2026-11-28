#include "desfirevault-gui/cpp/app.h"
#include "desfirevault-gui/src/app.cxx.h"

#include <QApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QTranslator>
#include <QUrl>

namespace {
// Every qsTr() text goes through the Rust catalogue (crates/gui/i18n).
class RustTranslator : public QTranslator
{
public:
    bool isEmpty() const override { return false; }
    QString translate(const char *, const char *sourceText, const char *, int) const override
    {
        if (!sourceText) {
            return {};
        }
        const rust::String t = tr_lookup(rust::Str(sourceText));
        if (t.empty()) {
            return {};
        }
        return QString::fromUtf8(t.data(), static_cast<qsizetype>(t.size()));
    }
};
}

int run_app()
{
    static int argc = 1;
    static char arg0[] = "desfirevault-gui";
    static char *argv[] = {arg0, nullptr};
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("desfirevault"));
    QApplication::setApplicationDisplayName(QStringLiteral("DESFireVault"));
    QApplication::setDesktopFileName(QStringLiteral("org.desfirevault.DESFireVault"));
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("security-high")));
    static RustTranslator translator;
    QCoreApplication::installTranslator(&translator);
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE")) {
        QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
    }
    QQmlApplicationEngine engine;
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/org/desfirevault/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return app.exec();
}
