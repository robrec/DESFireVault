//! Start at login, in the tray (issue #10): an XDG autostart entry
//! `$XDG_CONFIG_HOME/autostart/org.desfirevault.DESFireVault.desktop`
//! (KDE, GNOME and others read it; Plasma lists it under Autostart) that
//! runs the app with `--tray`. While it is on, closing the window hides it
//! in the tray instead of quitting.

use std::path::{Path, PathBuf};

const FILE: &str = "org.desfirevault.DESFireVault.desktop";

/// Command-line flag: start hidden, only the tray icon.
pub const TRAY_FLAG: &str = "--tray";

fn path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        });
    base.join("autostart").join(FILE)
}

/// The autostart entry exists (and is not switched off by `Hidden=true`).
pub fn enabled() -> bool {
    enabled_at(&path())
}

fn enabled_at(p: &Path) -> bool {
    std::fs::read_to_string(p).is_ok_and(|t| !t.lines().any(|l| l.trim() == "Hidden=true"))
}

/// `Exec=` value for `exe`: the plain name when installed (found in PATH),
/// else the quoted full path (a development build).
fn exec_line(exe: &Path) -> String {
    if exe.starts_with("/usr/bin") {
        format!("desfirevault-gui {TRAY_FLAG}")
    } else {
        let p = exe
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('`', "\\`")
            .replace('$', "\\$");
        format!("\"{p}\" {TRAY_FLAG}")
    }
}

fn entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=DESFireVault\n\
         Comment=Starts DESFireVault in the tray (set in the app's menu)\n\
         Exec={}\n\
         Icon=security-high\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        exec_line(exe)
    )
}

/// Switch starting at login on or off.
pub fn set(on: bool) -> Result<(), String> {
    set_at(
        &path(),
        on,
        &std::env::current_exe().map_err(|e| e.to_string())?,
    )
}

fn set_at(p: &Path, on: bool, exe: &Path) -> Result<(), String> {
    if on {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(p, entry(exe)).map_err(|e| format!("{}: {e}", p.display()))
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
/// not a flag), else `/dev/ttyACM0`.
pub fn port() -> String {
    std::env::args()
        .skip(1)
        .find(|a| !a.starts_with("--"))
        .unwrap_or_else(|| "/dev/ttyACM0".into())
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
        set_at(&p, true, Path::new("/usr/bin/desfirevault-gui")).unwrap();
        assert!(enabled_at(&p));
        let t = std::fs::read_to_string(&p).unwrap();
        assert!(t.contains("\nExec=desfirevault-gui --tray\n"), "{t}");
        // Switched off in the desktop's own settings.
        std::fs::write(&p, t.clone() + "Hidden=true\n").unwrap();
        assert!(!enabled_at(&p));
        set_at(&p, false, Path::new("/x")).unwrap();
        assert!(!p.exists());
        set_at(&p, false, Path::new("/x")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn development_build_is_quoted() {
        assert_eq!(
            exec_line(Path::new("/home/a b/target/debug/desfirevault-gui")),
            "\"/home/a b/target/debug/desfirevault-gui\" --tray"
        );
        assert_eq!(exec_line(Path::new("/tmp/$x")), "\"/tmp/\\$x\" --tray");
    }
}
