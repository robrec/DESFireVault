//! Takes the network down while a vault is open, and brings it back.
//!
//! A vault can ask for this (per card, see `Vault::offline`): after the
//! unlock and a confirmation, [`disconnect`] switches networking off in
//! NetworkManager (`nmcli networking off`, the same switch as "Enable
//! networking" in the network applet; allowed for the logged-in user by
//! default) and [`wait_offline`] checks that no route to the internet is
//! left. Dropping the returned [`Offline`] (on lock) switches it back on,
//! but only if it was on before.
//!
//! NetworkManager keeps that switch across reboots, so a crash must not
//! leave the computer offline: before switching off, the process writes
//! itself into a marker file (`$XDG_STATE_HOME/desfirevault/network-off`).
//! [`restore_stale`] (at every start) switches the network back on when the
//! process that took it down no longer runs, [`release`] does it when the
//! process quits, and [`release_on_termination`] when it is killed with
//! SIGTERM, SIGINT or SIGHUP (log out, Ctrl-C). Several DESFireVault
//! processes can hold the network down together; the last one brings it
//! back.
//!
//! Limits: interfaces that NetworkManager does not manage (some VPNs,
//! containers) are not switched off - [`wait_offline`] names them if they
//! still route to the internet. Bluetooth is not touched. A program that
//! already copied a secret can still send it once the network is back.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum Error {
    /// `nmcli` could not be started or NetworkManager is not running.
    NoNetworkManager(String),
    /// `nmcli` refused (e.g. no permission).
    Nmcli(String),
    /// The marker file could not be written.
    Marker(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoNetworkManager(e) => write!(f, "NetworkManager is not available: {e}"),
            Error::Nmcli(e) => write!(f, "NetworkManager refused: {e}"),
            Error::Marker(e) => write!(f, "cannot write the network marker file: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The networking switch.
trait Switch {
    fn enabled(&self) -> Result<bool, Error>;
    fn set(&self, on: bool) -> Result<(), Error>;
}

/// NetworkManager via `nmcli`.
struct Nmcli;

fn nmcli(args: &[&str]) -> Result<String, Error> {
    let out = Command::new("nmcli")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| Error::NoNetworkManager(format!("nmcli: {e}")))?;
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        // Exit code 8: NetworkManager is not running.
        return Err(if out.status.code() == Some(8) {
            Error::NoNetworkManager(stderr)
        } else {
            Error::Nmcli(stderr)
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

impl Switch for Nmcli {
    fn enabled(&self) -> Result<bool, Error> {
        match nmcli(&["-t", "networking"])?.as_str() {
            "enabled" => Ok(true),
            "disabled" => Ok(false),
            other => Err(Error::Nmcli(format!("unexpected answer {other:?}"))),
        }
    }

    fn set(&self, on: bool) -> Result<(), Error> {
        nmcli(&["networking", if on { "on" } else { "off" }]).map(|_| ())
    }
}

/// Interfaces with a route to the internet (a default route), from
/// `/proc/net/route` and `/proc/net/ipv6_route`. Loopback and IPv6
/// "unreachable" routes do not count.
pub fn default_route_interfaces(ipv4: &str, ipv6: &str) -> Vec<String> {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;
    let mut out = Vec::new();
    // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
    for line in ipv4.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if f[1] == "00000000" && f[7] == "00000000" && flags & RTF_UP != 0 && f[0] != "lo" {
            out.push(f[0].to_string());
        }
    }
    // dest prefixlen src srcprefixlen nexthop metric refcnt use flags iface
    for line in ipv6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let flags = u32::from_str_radix(f[8], 16).unwrap_or(0);
        if f[0].bytes().all(|b| b == b'0')
            && f[1] == "00"
            && flags & RTF_UP != 0
            && flags & RTF_REJECT == 0
            && f[9] != "lo"
        {
            out.push(f[9].to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Interfaces that route to the internet right now.
pub fn online_interfaces() -> Vec<String> {
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    default_route_interfaces(&v4, &v6)
}

/// Wait until no interface routes to the internet; `Err` names those that
/// still do after `timeout`.
pub fn wait_offline(timeout: Duration) -> Result<(), Vec<String>> {
    let start = Instant::now();
    loop {
        let left = online_interfaces();
        if left.is_empty() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(left);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// "pid starttime" of a process: the start time tells a reused pid apart.
fn process_id(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // pid (comm) state ppid ... - comm may contain spaces and parentheses;
    // starttime is field 22, the 20th after the closing parenthesis.
    let rest = &stat[stat.rfind(')')? + 1..];
    let start = rest.split_whitespace().nth(19)?;
    Some(format!("{pid} {start}"))
}

/// "pid starttime" of this process, for marker files: tells it apart from
/// a later process that gets the same pid.
pub fn me() -> String {
    process_id(std::process::id()).unwrap_or_else(|| format!("{} ?", std::process::id()))
}

/// The process of a marker entry ("pid starttime", optionally followed by
/// more fields) still runs.
pub fn alive(entry: &str) -> bool {
    let mut f = entry.split(' ');
    let (Some(pid), Some(start)) = (f.next().and_then(|p| p.parse::<u32>().ok()), f.next()) else {
        return false;
    };
    process_id(pid).is_some_and(|id| start == "?" || id == format!("{pid} {start}"))
}

/// `$XDG_STATE_HOME/desfirevault/<name>` (default `~/.local/state/...`).
pub fn state_file(name: &str) -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state")
        });
    base.join("desfirevault").join(name)
}

fn marker_path() -> PathBuf {
    state_file("network-off")
}

/// Lines of a marker file, `None` if it does not exist.
pub fn read_marker(path: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// Replace a marker file (atomically); creates its directory.
pub fn write_marker(path: &Path, entries: &[String]) -> Result<(), Error> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Marker)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, entries.join("\n") + "\n").map_err(Error::Marker)?;
    std::fs::rename(&tmp, path).map_err(Error::Marker)
}

/// The network is held down by this process until this is dropped (or
/// [`Offline::reconnect`] is called).
#[must_use = "dropping it brings the network back"]
pub struct Offline {
    /// This process is in the marker file: bring the network back when
    /// it is the last one. False if the network was off before.
    holds: bool,
    done: bool,
}

impl Offline {
    /// False if networking was already off before (it then stays off).
    pub fn switched_off(&self) -> bool {
        self.holds
    }

    /// Bring the network back now (if this process took it down and no
    /// other DESFireVault process still holds it).
    pub fn reconnect(mut self) -> Result<(), Error> {
        self.done = true;
        if self.holds { release() } else { Ok(()) }
    }
}

impl Drop for Offline {
    fn drop(&mut self) {
        if !self.done && self.holds {
            let _ = release();
        }
    }
}

fn disconnect_with(sw: &dyn Switch, marker: &Path, me: &str) -> Result<bool, Error> {
    let before = read_marker(marker);
    let mut entries: Vec<String> = before.clone().unwrap_or_default();
    entries.retain(|e| e != me);
    entries.push(me.to_string());
    if sw.enabled()? {
        // Marker first: a crash right after switching off is covered.
        write_marker(marker, &entries)?;
        if let Err(e) = sw.set(false) {
            match &before {
                Some(b) if !b.is_empty() => {
                    let _ = write_marker(marker, b);
                }
                _ => {
                    let _ = std::fs::remove_file(marker);
                }
            }
            return Err(e);
        }
        Ok(true)
    } else if before.is_some() {
        // Another (or a crashed) DESFireVault took it down: share it.
        write_marker(marker, &entries)?;
        Ok(true)
    } else {
        // The user had networking off already: leave it as it is.
        Ok(false)
    }
}

fn release_with(sw: &dyn Switch, marker: &Path, me: &str) -> Result<(), Error> {
    let Some(mut entries) = read_marker(marker) else {
        return Ok(());
    };
    if !entries.iter().any(|e| e == me) {
        return Ok(());
    }
    entries.retain(|e| e != me && alive(e));
    if entries.is_empty() {
        if !sw.enabled()? {
            sw.set(true)?;
        }
        let _ = std::fs::remove_file(marker);
        Ok(())
    } else {
        write_marker(marker, &entries)
    }
}

fn restore_stale_with(sw: &dyn Switch, marker: &Path) -> Result<bool, Error> {
    let Some(mut entries) = read_marker(marker) else {
        return Ok(false);
    };
    entries.retain(|e| alive(e));
    if !entries.is_empty() {
        return write_marker(marker, &entries).map(|_| false);
    }
    let turned_on = if sw.enabled()? {
        false
    } else {
        sw.set(true)?;
        true
    };
    let _ = std::fs::remove_file(marker);
    Ok(turned_on)
}

/// Switch networking off. The returned guard brings it back when dropped.
/// Call [`wait_offline`] afterwards to check that nothing still routes to
/// the internet.
pub fn disconnect() -> Result<Offline, Error> {
    let holds = disconnect_with(&Nmcli, &marker_path(), &me())?;
    Ok(Offline { holds, done: false })
}

/// This process no longer holds the network down: bring it back if no
/// other DESFireVault process does. Does nothing if this process never
/// took it down. For the end of `main` and signal handlers.
pub fn release() -> Result<(), Error> {
    release_with(&Nmcli, &marker_path(), &me())
}

/// At start: bring the network back if a DESFireVault process that took it
/// down is gone (crash, power loss). `Ok(true)`: it was switched back on.
pub fn restore_stale() -> Result<bool, Error> {
    let marker = marker_path();
    if !marker.exists() {
        return Ok(false);
    }
    restore_stale_with(&Nmcli, &marker)
}

/// Catch SIGTERM, SIGINT and SIGHUP: run `also` (e.g. remove SSH keys from
/// the agent), bring the network back ([`release`]) and exit. Call at the
/// very start of `main`, before any thread exists, so every later thread
/// inherits the blocked signals.
pub fn release_on_termination(also: fn()) {
    release_on_termination_graceful(|| false, also);
}

/// The signal that asked the process to end (SIGTERM, SIGINT, SIGHUP), if
/// one did - for the exit code `128 + signal`.
pub fn termination_signal() -> Option<i32> {
    match SIGNAL.load(std::sync::atomic::Ordering::SeqCst) {
        0 => None,
        s => Some(s),
    }
}

static SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// [`release_on_termination`] for a program with its own main loop (the
/// Qt app): on the signal, `quit` asks that loop to end; the program then
/// cleans up and exits from its main thread as usual. Exiting from the
/// signal thread while Qt still runs tore down Qt's globals under its feet
/// (segfault on Ctrl-C, issue #25). If `quit` returns false, or the program
/// has not ended within 5 seconds, it falls back to `also`, [`release`]
/// and exit right here.
pub fn release_on_termination_graceful(quit: fn() -> bool, also: fn()) {
    // SAFETY: signal set handling with valid pointers to a local set.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return;
        }
        set
    };
    let spawned = std::thread::Builder::new()
        .name("netguard-signals".into())
        .spawn(move || {
            let mut sig: libc::c_int = 0;
            // SAFETY: valid pointers to the copied set and a local int.
            if unsafe { libc::sigwait(&set, &mut sig) } == 0 {
                SIGNAL.store(sig, std::sync::atomic::Ordering::SeqCst);
                if quit() {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
                also();
                if let Err(e) = release() {
                    eprintln!("could not bring the network back: {e}");
                }
                std::process::exit(128 + sig);
            }
        });
    if spawned.is_err() {
        // SAFETY: as above.
        unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct Fake {
        on: Cell<bool>,
        refuse: bool,
        calls: RefCell<Vec<bool>>,
    }

    impl Fake {
        fn new(on: bool) -> Self {
            Self {
                on: Cell::new(on),
                refuse: false,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl Switch for Fake {
        fn enabled(&self) -> Result<bool, Error> {
            Ok(self.on.get())
        }
        fn set(&self, on: bool) -> Result<(), Error> {
            if self.refuse {
                return Err(Error::Nmcli("Not authorized".into()));
            }
            self.calls.borrow_mut().push(on);
            self.on.set(on);
            Ok(())
        }
    }

    fn marker(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("netguard-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("network-off")
    }

    /// An entry of a process that does not exist.
    const DEAD: &str = "4000000000 1";

    #[test]
    fn off_while_open_and_back_on_lock() {
        let (sw, m, me) = (Fake::new(true), marker("basic"), me());
        assert!(disconnect_with(&sw, &m, &me).unwrap());
        assert!(!sw.on.get());
        assert_eq!(read_marker(&m).unwrap(), vec![me.clone()]);
        release_with(&sw, &m, &me).unwrap();
        assert!(sw.on.get());
        assert!(!m.exists());
        assert_eq!(*sw.calls.borrow(), vec![false, true]);
    }

    #[test]
    fn network_that_was_off_stays_off() {
        let (sw, m, me) = (Fake::new(false), marker("was-off"), me());
        assert!(!disconnect_with(&sw, &m, &me).unwrap());
        assert!(!m.exists());
        release_with(&sw, &m, &me).unwrap();
        assert!(!sw.on.get());
        assert!(sw.calls.borrow().is_empty());
    }

    #[test]
    fn refused_switch_leaves_no_marker() {
        let (mut sw, m, me) = (Fake::new(true), marker("refused"), me());
        sw.refuse = true;
        assert!(matches!(
            disconnect_with(&sw, &m, &me),
            Err(Error::Nmcli(_))
        ));
        assert!(!m.exists());
        assert!(sw.on.get());
    }

    #[test]
    fn last_holder_brings_it_back() {
        let (sw, m) = (Fake::new(true), marker("shared"));
        let a = me();
        // A second live holder: this test process with a different start
        // time cannot be faked, so use the parent process.
        let b = process_id(std::os::unix::process::parent_id()).unwrap();
        assert!(disconnect_with(&sw, &m, &a).unwrap());
        assert!(disconnect_with(&sw, &m, &b).unwrap());
        release_with(&sw, &m, &a).unwrap();
        assert!(!sw.on.get(), "b still holds it");
        assert_eq!(read_marker(&m).unwrap(), vec![b.clone()]);
        release_with(&sw, &m, &b).unwrap();
        assert!(sw.on.get());
        assert!(!m.exists());
    }

    #[test]
    fn crashed_holder_is_cleaned_up_at_start() {
        let (sw, m) = (Fake::new(true), marker("stale"));
        assert!(disconnect_with(&sw, &m, DEAD).unwrap());
        assert!(!sw.on.get());
        assert!(restore_stale_with(&sw, &m).unwrap());
        assert!(sw.on.get());
        assert!(!m.exists());
        // Nothing to do without a marker.
        assert!(!restore_stale_with(&sw, &m).unwrap());
    }

    #[test]
    fn live_holder_is_left_alone_at_start() {
        let (sw, m, me) = (Fake::new(true), marker("live"), me());
        assert!(disconnect_with(&sw, &m, &me).unwrap());
        assert!(!restore_stale_with(&sw, &m).unwrap());
        assert!(!sw.on.get());
        release_with(&sw, &m, &me).unwrap();
        assert!(sw.on.get());
    }

    #[test]
    fn taking_over_after_a_crash_restores_later() {
        // Crashed holder left networking off; a new process opens a vault.
        let (sw, m, me) = (Fake::new(true), marker("takeover"), me());
        disconnect_with(&sw, &m, DEAD).unwrap();
        assert!(disconnect_with(&sw, &m, &me).unwrap());
        release_with(&sw, &m, &me).unwrap();
        assert!(sw.on.get());
        assert!(!m.exists());
    }

    #[test]
    fn release_without_holding_changes_nothing() {
        let (sw, m) = (Fake::new(false), marker("other"));
        write_marker(&m, &[DEAD.to_string()]).unwrap();
        release_with(&sw, &m, &me()).unwrap();
        assert!(!sw.on.get());
        assert!(m.exists());
    }

    #[test]
    fn default_routes() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            wlan0\t0002A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
            docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003  wg0\n\
            fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlan0\n\
            00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n";
        assert_eq!(default_route_interfaces(v4, v6), vec!["wg0", "wlan0"]);
        let header =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        assert!(default_route_interfaces(header, "").is_empty());
    }

    #[test]
    fn process_ids() {
        let me = me();
        assert!(alive(&me));
        assert!(!alive(DEAD));
        assert!(!alive("garbage"));
        let pid = me.split(' ').next().unwrap();
        assert!(!alive(&format!("{pid} 1")), "pid reused by another process");
        assert!(alive(&format!("{me} AAAAC3NzaC1lZDI1NTE5")), "extra fields");
    }
}
