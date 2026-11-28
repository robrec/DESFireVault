//! The C++ side that creates the QApplication and the QML engine, and the
//! translation lookup it calls for every `qsTr` text.

#[cxx::bridge]
pub mod ffi {
    extern "Rust" {
        /// German text for `source`, or empty if none (see `i18n.rs`).
        fn tr_lookup(source: &str) -> String;
    }
    unsafe extern "C++" {
        include!("desfirevault-gui/cpp/app.h");
        fn run_app() -> i32;
    }
}

fn tr_lookup(source: &str) -> String {
    crate::i18n::lookup(source).unwrap_or_default()
}
