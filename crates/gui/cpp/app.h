#pragma once
// Runs the Qt application. A QApplication (not just QGuiApplication) is
// needed for KDE's desktop Qt Quick style (qqc2-desktop-style).
int run_app();
// Ask the running app to quit (from any thread); false if there is none.
bool request_quit();
