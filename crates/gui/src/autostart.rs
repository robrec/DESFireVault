//! Start at login, in the tray (issue #10): an XDG autostart entry
//! `$XDG_CONFIG_HOME/autostart/org.desfirevault.DESFireVault.desktop`
//! (KDE, GNOME and others read it; Plasma lists it under Autostart) that
//! runs the app with `--tray`. While it is on, closing the window hides it
//! in the tray instead of quitting.
//!
//! A window started for one reader (its port on the command line, issue
//! #26: one window per Proxmark3) gets an entry of its own,
//! `org.desfirevault.DESFireVault-<reader>.desktop`, that starts it with
//! that port again.

use std::path::{Path, PathBuf};

const FILE: &str = "org.desfirevault.DESFireVault.desktop";

/// Command-line flag: start hidden, only the tray icon.
pub const TRAY_FLAG: &str = "--tray";

fn path() -> PathBuf {
    path_for(cmdline_port().as_deref())
}

/// The entry of the window for `port` (`None`: the window without one).
fn path_for(port: Option<&str>) -> PathBuf {
    let file = match port {
        None => FILE.to_string(),
        Some(p) => format!("org.desfirevault.DESFireVault-{}.desktop", file_part(p)),
    };
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        });
    base.join("autostart").join(file)
}

/// A port as part of a file name: letters and digits, the rest `_`, at
/// most the last 48 characters (the socket is at the end of the path).
fn file_part(port: &str) -> String {
    let clean: String = port
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let skip = clean.chars().count().saturating_sub(48);
    clean.chars().skip(skip).collect()
}

/// An argument for `Exec=`, quoted as the desktop entry spec wants.
fn quoted(s: &str) -> String {
    let q = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$");
    format!("\"{q}\"")
}

/// The autostart entry exists (and is not switched off by `Hidden=true`).
pub fn enabled() -> bool {
    enabled_at(&path())
}

fn enabled_at(p: &Path) -> bool {
    std::fs::read_to_string(p).is_ok_and(|t| !t.lines().any(|l| l.trim() == "Hidden=true"))
}

/// `Exec=` value for `exe`: the plain name when installed (found in PATH),
/// else the quoted full path (a development build); the reader's port
/// after it for a window started for one reader.
fn exec_line(exe: &Path, port: Option<&str>) -> String {
    let program = if exe.starts_with("/usr/bin") {
        "desfirevault-gui".to_string()
    } else {
        quoted(&exe.to_string_lossy())
    };
    match port {
        None => format!("{program} {TRAY_FLAG}"),
        Some(p) => format!("{program} {TRAY_FLAG} {}", quoted(p)),
    }
}

fn entry(exe: &Path, port: Option<&str>) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=DESFireVault\n\
         Comment=Starts DESFireVault in the tray (set in the app's menu)\n\
         Exec={}\n\
         Icon=security-high\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        exec_line(exe, port)
    )
}

/// Switch starting at login on or off.
pub fn set(on: bool) -> Result<(), String> {
    let port = cmdline_port();
    set_at(
        &path_for(port.as_deref()),
        on,
        &std::env::current_exe().map_err(|e| e.to_string())?,
        port.as_deref(),
    )
}

fn set_at(p: &Path, on: bool, exe: &Path, port: Option<&str>) -> Result<(), String> {
    if on {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(p, entry(exe, port)).map_err(|e| format!("{}: {e}", p.display()))
    } else {
        match std::fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }
}

/// The app was started with `--tray` (by the autostart entry).
pub fn start_hidden() -> bool {
    std::env::args().skip(1).any(|a| a == TRAY_FLAG)
}

/// The Proxmark3 port given on the command line (first argument that is
/// not a flag), if any. Which port a window uses: `crate::readers::choose`.
pub fn cmdline_port() -> Option<String> {
    std::env::args().skip(1).find(|a| !a.starts_with("--"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_on_and_off() {
        let dir = std::env::temp_dir().join(format!("autostart-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("autostart").join(FILE);
        assert!(!enabled_at(&p));
        set_at(&p, true, Path::new("/usr/bin/desfirevault-gui"), None).unwrap();
        assert!(enabled_at(&p));
        let t = std::fs::read_to_string(&p).unwrap();
        assert!(t.contains("\nExec=desfirevault-gui --tray\n"), "{t}");
        // Switched off in the desktop's own settings.
        std::fs::write(&p, t.clone() + "Hidden=true\n").unwrap();
        assert!(!enabled_at(&p));
        set_at(&p, false, Path::new("/x"), None).unwrap();
        assert!(!p.exists());
        set_at(&p, false, Path::new("/x"), None).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn development_build_is_quoted() {
        assert_eq!(
            exec_line(Path::new("/home/a b/target/debug/desfirevault-gui"), None),
            "\"/home/a b/target/debug/desfirevault-gui\" --tray"
        );
        assert_eq!(
            exec_line(Path::new("/tmp/$x"), None),
            "\"/tmp/\\$x\" --tray"
        );
    }

    #[test]
    fn one_entry_per_reader() {
        let port = "/dev/serial/by-path/pci-0000:00:14.0-usb-0:2:1.0";
        assert_eq!(
            exec_line(Path::new("/usr/bin/desfirevault-gui"), Some(port)),
            format!("desfirevault-gui --tray \"{port}\"")
        );
        let a = path_for(Some(port));
        let b = path_for(Some("/dev/serial/by-path/pci-0000:00:14.0-usb-0:3:1.0"));
        assert_ne!(a, b, "each reader its own entry");
        assert_ne!(a, path_for(None));
        assert!(
            a.to_string_lossy().ends_with("usb_0_2_1_0.desktop"),
            "{}",
            a.display()
        );
    }
}
