#include "desfirevault-gui/cpp/app.h"
#include "desfirevault-gui/cpp/clipboard.h"
#include "desfirevault-gui/src/app.cxx.h"

#include <QApplication>
#include <QIcon>
#include <QLoggingCategory>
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

bool request_quit()
{
    QCoreApplication *app = QCoreApplication::instance();
    if (!app) {
        return false;
    }
    // Queued: runs in the main thread's event loop, like closing the app.
    return QMetaObject::invokeMethod(app, &QCoreApplication::quit, Qt::QueuedConnection);
}

int run_app()
{
    static int argc = 1;
    static char arg0[] = "desfirevault-gui";
    static char *argv[] = {arg0, nullptr};
    // Our hardening (PR_SET_DUMPABLE = 0, no ptrace by other processes)
    // keeps the desktop portal from reading /proc/<pid>/root, so Qt warns
    // "Failed to register with host portal" at every start - wanted, not a
    // fault (#25). QT_LOGGING_RULES still overrides this.
    QLoggingCategory::setFilterRules(QStringLiteral("qt.qpa.services.warning=false"));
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
    // A secret copied to the clipboard does not outlive the app.
    QObject::connect(&app, &QCoreApplication::aboutToQuit, [] { clipboard_clear(); });
    QQmlApplicationEngine engine;
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/org/desfirevault/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return app.exec();
}
