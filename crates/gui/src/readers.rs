// SPDX-License-Identifier: GPL-3.0-or-later
//! Several Proxmark3 readers (issue #26): find them, name them by the USB
//! socket they are plugged into, and remember the one chosen.
//!
//! `ttyACM0`/`ttyACM1` depend on the order the readers were plugged in, and
//! the Iceman firmware reports no USB serial number, so two Proxmark3 would
//! share one `/dev/serial/by-id` name. Stable is the path by USB socket,
//! `/dev/serial/by-path/…`, as long as each reader stays in its socket: that
//! is what is shown and saved.
//!
//! Which reader a window uses: the port on the command line, else the one
//! chosen in the app (saved in `$XDG_CONFIG_HOME/desfirevault/settings`),
//! else the only Proxmark3 connected, else `/dev/ttyACM0`.

use std::path::{Path, PathBuf};

/// USB vendor and product ID of the Proxmark3 (RRG/Iceman firmware).
const PM3_ID: (&str, &str) = ("9ac4", "4b8f");
/// Used when nothing else says which reader.
pub const DEFAULT_PORT: &str = "/dev/ttyACM0";
const SETTINGS_KEY: &str = "reader=";

/// One Proxmark3 that is connected now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    /// What to open and save: the path by USB socket if there is one, else
    /// the device itself.
    pub path: String,
    /// The device it is right now, e.g. `/dev/ttyACM1`.
    pub device: String,
    /// The socket, short, for people: "USB 0:2" (bus port path), or the
    /// device name when there is no path by socket.
    pub socket: String,
}

/// The Proxmark3 readers connected now, sorted by socket.
pub fn list() -> Vec<Reader> {
    list_in(
        Path::new("/sys/class/tty"),
        Path::new("/dev/serial/by-path"),
    )
}

fn list_in(sys_tty: &Path, by_path: &Path) -> Vec<Reader> {
    let links = socket_links(by_path);
    let Ok(entries) = std::fs::read_dir(sys_tty) else {
        return Vec::new();
    };
    let mut found: Vec<Reader> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with("ttyACM") || !is_proxmark(&e.path()) {
                return None;
            }
            let device = format!("/dev/{name}");
            Some(match links.iter().find(|(_, target)| *target == device) {
                Some((link, _)) => Reader {
                    path: link.clone(),
                    socket: socket_label(link).unwrap_or_else(|| name.clone()),
                    device,
                },
                None => Reader {
                    path: device.clone(),
                    device,
                    socket: name,
                },
            })
        })
        .collect();
    found.sort_by(|a, b| a.socket.cmp(&b.socket));
    found
}

/// The tty's USB device has the Proxmark3's vendor and product ID. The tty's
/// `device` is the USB interface; its parent is the USB device.
fn is_proxmark(tty: &Path) -> bool {
    let Ok(interface) = std::fs::canonicalize(tty.join("device")) else {
        return false;
    };
    let Some(usb) = interface.parent() else {
        return false;
    };
    let read = |f: &str| std::fs::read_to_string(usb.join(f)).map(|s| s.trim().to_lowercase());
    matches!((read("idVendor"), read("idProduct")), (Ok(v), Ok(p)) if (v.as_str(), p.as_str()) == PM3_ID)
}

/// Links in `/dev/serial/by-path` and the device each points to. udev may
/// make two per device (`…-usb-…` and `…-usbv2-…`); the first is kept.
fn socket_links(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut links: Vec<(String, String)> = entries
        .flatten()
        .filter_map(|e| {
            let target = std::fs::canonicalize(e.path()).ok()?;
            Some((
                e.path().to_string_lossy().to_string(),
                target.to_string_lossy().to_string(),
            ))
        })
        .collect();
    // "usb-" sorts before "usbv2-": the classic name wins.
    links.sort();
    links
}

/// "USB 0:2" from `…-usb-0:2:1.0` (or `…-usbv2-0:2:1.0`): the bus port path
/// without the interface. Several hubs deep it is "USB 0:2.3".
pub fn socket_label(link: &str) -> Option<String> {
    let name = link.rsplit('/').next()?;
    let ports = name
        .split_once("-usbv2-")
        .or_else(|| name.split_once("-usb-"))?
        .1;
    let ports = ports.rsplit_once(':').map_or(ports, |(p, _interface)| p);
    Some(format!("USB {ports}"))
}

/// The port this window uses (see the module text).
pub fn choose(cmdline: Option<String>, saved: Option<String>, found: &[Reader]) -> String {
    cmdline
        .or(saved)
        .or_else(|| match found {
            [only] => Some(only.path.clone()),
            _ => None,
        })
        .unwrap_or_else(|| DEFAULT_PORT.to_string())
}

/// How a port is shown: "USB 0:2 (ttyACM1)" for a connected reader, else the
/// port as it is.
pub fn label(port: &str, found: &[Reader]) -> String {
    match found.iter().find(|r| r.path == port || r.device == port) {
        Some(r) if r.path != r.device => {
            format!("{} ({})", r.socket, r.device.trim_start_matches("/dev/"))
        }
        Some(r) => r.socket.clone(),
        None => port.to_string(),
    }
}

/// The reader saved in the app's settings, if any.
pub fn saved() -> Option<String> {
    saved_in(&settings_path())
}

fn saved_in(file: &Path) -> Option<String> {
    std::fs::read_to_string(file).ok()?.lines().find_map(|l| {
        l.strip_prefix(SETTINGS_KEY)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
    })
}

/// Save `port` as the reader for windows started without one; other
/// settings lines are kept.
pub fn save(port: &str) -> Result<(), String> {
    save_in(&settings_path(), port)
}

fn save_in(file: &Path, port: &str) -> Result<(), String> {
    if port.contains('\n') {
        return Err("invalid reader path".into());
    }
    let old = std::fs::read_to_string(file).unwrap_or_default();
    let mut text: String = old
        .lines()
        .filter(|l| !l.starts_with(SETTINGS_KEY))
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&format!("{SETTINGS_KEY}{port}\n"));
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(file, text).map_err(|e| format!("{}: {e}", file.display()))
}

fn settings_path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        })
        .join("desfirevault")
        .join("settings")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(path: &str, device: &str, socket: &str) -> Reader {
        Reader {
            path: path.into(),
            device: device.into(),
            socket: socket.into(),
        }
    }

    #[test]
    fn socket_labels() {
        let p = "/dev/serial/by-path/pci-0000:00:14.0-usb-0:2:1.0";
        assert_eq!(socket_label(p).as_deref(), Some("USB 0:2"));
        let p = "/dev/serial/by-path/platform-xhci-hcd.1.auto-usbv2-0:1.4:1.0";
        assert_eq!(socket_label(p).as_deref(), Some("USB 0:1.4"));
        assert_eq!(socket_label("/dev/ttyACM0"), None);
    }

    #[test]
    fn command_line_then_saved_then_the_only_reader() {
        let one = [reader(
            "/dev/serial/by-path/x-usb-0:2:1.0",
            "/dev/ttyACM1",
            "USB 0:2",
        )];
        let two = [
            one[0].clone(),
            reader("/dev/ttyACM0", "/dev/ttyACM0", "ttyACM0"),
        ];
        assert_eq!(
            choose(Some("/dev/a".into()), Some("/dev/b".into()), &one),
            "/dev/a"
        );
        assert_eq!(choose(None, Some("/dev/b".into()), &one), "/dev/b");
        assert_eq!(
            choose(None, None, &one),
            "/dev/serial/by-path/x-usb-0:2:1.0"
        );
        assert_eq!(
            choose(None, None, &two),
            DEFAULT_PORT,
            "two readers: no guess"
        );
        assert_eq!(choose(None, None, &[]), DEFAULT_PORT);
    }

    #[test]
    fn labels() {
        let found = [
            reader(
                "/dev/serial/by-path/x-usb-0:2:1.0",
                "/dev/ttyACM1",
                "USB 0:2",
            ),
            reader("/dev/ttyACM0", "/dev/ttyACM0", "ttyACM0"),
        ];
        assert_eq!(
            label("/dev/serial/by-path/x-usb-0:2:1.0", &found),
            "USB 0:2 (ttyACM1)"
        );
        assert_eq!(
            label("/dev/ttyACM1", &found),
            "USB 0:2 (ttyACM1)",
            "by device too"
        );
        assert_eq!(label("/dev/ttyACM0", &found), "ttyACM0");
        assert_eq!(
            label("/dev/ttyUSB3", &found),
            "/dev/ttyUSB3",
            "not connected"
        );
    }

    #[test]
    fn settings_keep_other_lines() {
        let dir = std::env::temp_dir().join(format!("readers-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("desfirevault").join("settings");
        assert_eq!(saved_in(&file), None);
        save_in(&file, "/dev/serial/by-path/a").unwrap();
        assert_eq!(saved_in(&file).as_deref(), Some("/dev/serial/by-path/a"));
        std::fs::write(&file, "other=1\nreader=/dev/x\n").unwrap();
        save_in(&file, "/dev/y").unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "other=1\nreader=/dev/y\n"
        );
        assert!(save_in(&file, "a\nreader=b").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_proxmarks_in_sysfs() {
        // A fake /sys/class/tty and /dev/serial/by-path: ttyACM1 is a
        // Proxmark3 with a socket link, ttyACM0 a modem.
        let dir = std::env::temp_dir().join(format!("readers-sys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let usb = |name: &str, vid: &str, pid: &str| {
            let dev = dir.join("devices").join(name);
            std::fs::create_dir_all(dev.join(format!("{name}:1.0"))).unwrap();
            std::fs::write(dev.join("idVendor"), format!("{vid}\n")).unwrap();
            std::fs::write(dev.join("idProduct"), format!("{pid}\n")).unwrap();
            dev.join(format!("{name}:1.0"))
        };
        let tty = dir.join("tty");
        for (acm, iface) in [
            ("ttyACM0", usb("1-1", "1199", "9071")),
            ("ttyACM1", usb("1-2", "9ac4", "4b8f")),
        ] {
            std::fs::create_dir_all(tty.join(acm)).unwrap();
            std::os::unix::fs::symlink(&iface, tty.join(acm).join("device")).unwrap();
        }
        let by_path = dir.join("by-path");
        std::fs::create_dir_all(&by_path).unwrap();
        // The link points at a stand-in for /dev/ttyACM1; only its canonical
        // name is compared, so it has to resolve to "/dev/ttyACM1" - which a
        // test cannot create. Without a matching link the device itself is used.
        let found = list_in(&tty, &by_path);
        assert_eq!(
            found,
            vec![reader("/dev/ttyACM1", "/dev/ttyACM1", "ttyACM1")]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
