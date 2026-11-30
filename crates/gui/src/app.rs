//! The C++ side that creates the QApplication and the QML engine, the
//! translation lookup it calls for every `qsTr` text, and the clipboard for
//! secrets (cpp/clipboard.cpp; call only on the Qt thread).

#[cxx::bridge]
pub mod ffi {
    extern "Rust" {
        /// German text for `source`, or empty if none (see `i18n.rs`).
        fn tr_lookup(source: &str) -> String;
    }
    unsafe extern "C++" {
        include!("desfirevault-gui/cpp/app.h");
        fn run_app() -> i32;
        /// Ask the running app to quit, from any thread (Ctrl-C, SIGTERM).
        fn request_quit() -> bool;

        include!("desfirevault-gui/cpp/clipboard.h");
        /// Put a secret into the clipboard (KDE password hint, read counter).
        fn clipboard_set_secret(utf8: &[u8]);
        /// How often it was fetched since (not counting the desktop's own
        /// reads right at copying; close reads count once).
        fn clipboard_reads() -> u32;
        /// Empty the clipboard if it still holds our secret.
        fn clipboard_clear() -> bool;
    }
}

fn tr_lookup(source: &str) -> String {
    crate::i18n::lookup(source).unwrap_or_default()
}
