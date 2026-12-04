use cxx_qt_build::{CxxQtBuilder, QmlModule};

fn main() {
    let builder = CxxQtBuilder::new_qml_module(QmlModule::new("org.desfirevault").qml_files([
        "qml/Main.qml",
        "qml/StatusPage.qml",
        "qml/SetupPage.qml",
        "qml/UnlockPage.qml",
        "qml/EntriesPage.qml",
        "qml/RevealDialog.qml",
        "qml/AddEntryPage.qml",
        "qml/InfoPage.qml",
        "qml/CardSettingsPage.qml",
        "qml/VaultSettingsPage.qml",
        "qml/AgentPage.qml",
        "qml/AboutPage.qml",
        "qml/ObserverLogPage.qml",
        "qml/ReaderPage.qml",
    ]))
    // Tray icons (scripts/make_tray_icons.py), next to the QML files:
    // qrc:/qt/qml/org/desfirevault/icons/...
    .qrc_resources([
        "icons/tray-noreader.svg",
        "icons/tray-nocard.svg",
        "icons/tray-empty.svg",
        "icons/tray-problem.svg",
        "icons/tray-locked.svg",
        "icons/tray-unlocked.svg",
        "icons/tray-unlocked-away.svg",
        "icons/tray-unlocked-warn.svg",
        "icons/tray-agent.svg",
        "icons/tray-agent-away.svg",
        "icons/tray-agent-warn.svg",
        // Start page "place your card" (same script).
        "icons/place-card.svg",
    ])
    .qt_module("Gui")
    .qt_module("Quick")
    .qt_module("QuickControls2")
    .qt_module("Widgets")
    .files(["src/backend.rs", "src/app.rs"])
    .cpp_file("cpp/app.cpp")
    .cpp_file("cpp/clipboard.cpp");
    // GCC 16 warns about Qt's own headers (qchar.h: "defining 'QChar', which
    // previously failed to be complete in a SFINAE context"). Not our code
    // and harmless; silence only this warning, only where it exists.
    // SAFETY: only adds a warning flag to the C++ compiler invocation.
    let builder = unsafe {
        builder.cc_builder(|cc| {
            cc.flag_if_supported("-Wno-sfinae-incomplete");
        })
    };
    builder.build();
    // cpp/app.cpp lives in the generated static library, which the linker
    // sees after the Qt libraries; with --as-needed it would drop Widgets
    // and QuickControls2 before QApplication / QQuickStyle are referenced.
    for lib in [
        "Qt6Widgets",
        "Qt6QuickControls2",
        "Qt6Quick",
        "Qt6Gui",
        "Qt6Qml",
        "Qt6Core",
    ] {
        println!("cargo:rustc-link-lib=dylib={lib}");
    }
}
