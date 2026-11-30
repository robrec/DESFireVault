//! Is someone watching? Looks for what can be seen from a normal user
//! process on a Linux desktop before a secret is shown:
//!
//! - screen sharing / recording: an active PipeWire video source that is not
//!   a camera (on Wayland every screen capture goes through the portal and
//!   PipeWire), plus the apps consuming it;
//! - camera and microphone in use (video call);
//! - remote-desktop servers and screen recorders that are running;
//! - an X11 session (there every program can read the screen and the
//!   keyboard unnoticed) or DESFireVault itself running as an X client;
//! - keystroke readers: the user in group `input`, other programs of this
//!   user that hold input devices open, a library injected via `LD_PRELOAD`.
//!
//! It can NOT see root malware, kernel keyloggers, hardware capture or a
//! phone filming the screen. Callers must therefore only ever warn - never
//! claim that showing a secret is safe.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Worth knowing (e.g. microphone in use).
    Info = 1,
    /// Could record or read along (recorder running, camera on).
    Caution = 2,
    /// The screen or keyboard is very likely observable right now.
    Danger = 3,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Caution => "caution",
            Level::Danger => "danger",
        }
    }
}

/// One thing that was found. `text` is English; the GUI translates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub text: String,
}

fn f(level: Level, text: impl Into<String>) -> Finding {
    Finding {
        level,
        text: text.into(),
    }
}

/// Run every check. Takes a few tens of milliseconds.
pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(session_findings(
        std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
        std::env::var("QT_QPA_PLATFORM").ok().as_deref(),
    ));
    if let Some(p) = std::env::var_os("LD_PRELOAD")
        && !p.is_empty()
    {
        out.push(f(
            Level::Danger,
            format!(
                "A library is injected into DESFireVault (LD_PRELOAD={}).",
                p.to_string_lossy()
            ),
        ));
    }
    if in_group("input") {
        out.push(f(
            Level::Danger,
            "Your user is in the group \"input\": every program you run can read the keyboard directly.",
        ));
    }
    if let Some(json) = pw_dump() {
        out.extend(pipewire_findings(&json));
    }
    out.extend(process_findings(&own_processes()));
    out.sort_by_key(|x| std::cmp::Reverse(x.level));
    out.dedup();
    out
}

/// The highest level among `findings`, 0 if none.
pub fn worst(findings: &[Finding]) -> u8 {
    findings.iter().map(|f| f.level as u8).max().unwrap_or(0)
}

// ---- session ---------------------------------------------------------------

pub fn session_findings(
    session: Option<&str>,
    wayland: Option<&str>,
    display: Option<&str>,
    qt_platform: Option<&str>,
) -> Vec<Finding> {
    let set = |v: Option<&str>| v.is_some_and(|s| !s.is_empty());
    let x11 = session == Some("x11") || (!set(wayland) && set(display));
    if x11 {
        return vec![f(
            Level::Danger,
            "X11 session: every program can read the screen and the keyboard unnoticed. Use a Plasma Wayland session.",
        )];
    }
    if set(wayland) && qt_platform.is_some_and(|p| p.starts_with("xcb")) {
        return vec![f(
            Level::Danger,
            "DESFireVault runs as an X11 program (QT_QPA_PLATFORM=xcb): other X11 programs can read its window and keystrokes.",
        )];
    }
    Vec::new()
}

// ---- PipeWire ----------------------------------------------------------------

/// `pw-dump` output, or `None` if PipeWire is not there (2 s timeout).
fn pw_dump() -> Option<String> {
    let mut child = Command::new("pw-dump")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut stdout, &mut s)
            .ok()
            .map(|_| s)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    reader.join().ok().flatten()
}

struct Node {
    id: u64,
    class: String,
    state: String,
    camera: bool,
    app: Option<String>,
    client: Option<u64>,
}

/// A PipeWire client: the program behind a node. `pid` comes from the
/// socket credentials (`pipewire.sec.pid`), which the program cannot fake.
#[derive(Default)]
struct Client {
    name: Option<String>,
    binary: Option<String>,
    pid: Option<u64>,
}

/// "Name (binary, PID n)" for the program behind `node`: the node's own
/// application name, else its client's; binary and PID from the client.
fn who(node: &Node, clients: &std::collections::HashMap<u64, Client>) -> Option<String> {
    let c = node.client.and_then(|id| clients.get(&id));
    let name = node
        .app
        .clone()
        .or_else(|| c.and_then(|c| c.name.clone()))
        .or_else(|| c.and_then(|c| c.binary.clone()))?;
    let mut extra = Vec::new();
    if let Some(b) = c.and_then(|c| c.binary.as_deref())
        && !b.eq_ignore_ascii_case(&name)
    {
        extra.push(b.to_string());
    }
    if let Some(pid) = c.and_then(|c| c.pid) {
        extra.push(format!("PID {pid}"));
    }
    Some(if extra.is_empty() {
        name
    } else {
        format!("{name} ({})", extra.join(", "))
    })
}

type Graph = (
    Vec<Node>,
    Vec<(u64, u64)>,
    std::collections::HashMap<u64, Client>,
);

fn nodes(json: &str) -> Graph {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return (Vec::new(), Vec::new(), Default::default());
    };
    let mut nodes = Vec::new();
    let mut links = Vec::new();
    let mut clients = std::collections::HashMap::new();
    for o in &items {
        let info = &o["info"];
        let props = &info["props"];
        let s = |k: &str| props[k].as_str().map(str::to_string);
        match o["type"].as_str() {
            Some("PipeWire:Interface:Node") => {
                let name = s("node.name").unwrap_or_default();
                nodes.push(Node {
                    id: o["id"].as_u64().unwrap_or(0),
                    class: s("media.class").unwrap_or_default(),
                    state: info["state"].as_str().unwrap_or("").to_string(),
                    camera: s("media.role").as_deref() == Some("Camera")
                        || name.starts_with("v4l2_")
                        || name.starts_with("libcamera"),
                    app: s("application.name").or(s("application.process.binary")),
                    client: props["client.id"]
                        .as_u64()
                        .or_else(|| props["client.id"].as_str().and_then(|v| v.parse().ok())),
                });
            }
            Some("PipeWire:Interface:Client") => {
                let num = |k: &str| {
                    props[k]
                        .as_u64()
                        .or_else(|| props[k].as_str().and_then(|v| v.parse().ok()))
                };
                clients.insert(
                    o["id"].as_u64().unwrap_or(0),
                    Client {
                        name: s("application.name").filter(|n| !n.is_empty()),
                        binary: s("application.process.binary").filter(|n| !n.is_empty()),
                        pid: num("pipewire.sec.pid").or(num("application.process.id")),
                    },
                );
            }
            Some("PipeWire:Interface:Link") => {
                let out = info["output-node-id"].as_u64();
                let inp = info["input-node-id"].as_u64();
                if let (Some(a), Some(b)) = (out, inp) {
                    links.push((a, b));
                }
            }
            _ => {}
        }
    }
    (nodes, links, clients)
}

/// Findings from a `pw-dump` JSON document.
pub fn pipewire_findings(json: &str) -> Vec<Finding> {
    let (nodes, links, clients) = nodes(json);
    let running = |n: &&Node| n.state == "running";
    // Who consumes the output of `src`? (programs linked to it, named by
    // their node or, if the node has no name, by their PipeWire client)
    let consumers = |src: u64| -> Vec<String> {
        let mut v: Vec<String> = links
            .iter()
            .filter(|(a, _)| *a == src)
            .filter_map(|(_, b)| nodes.iter().find(|n| n.id == *b))
            .filter_map(|n| who(n, &clients))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let mut out = Vec::new();
    let is_video_source = |n: &Node| {
        n.class.starts_with("Video/Source") || n.class.starts_with("Stream/Output/Video")
    };
    for n in nodes.iter().filter(running) {
        if is_video_source(n) && !n.camera {
            let who = consumers(n.id);
            out.push(f(
                Level::Danger,
                if who.is_empty() {
                    "Your screen is being shared or recorded.".to_string()
                } else {
                    format!(
                        "Your screen is being shared or recorded by {}.",
                        who.join(", ")
                    )
                },
            ));
        } else if is_video_source(n) && n.camera {
            let who = consumers(n.id);
            out.push(f(
                Level::Caution,
                if who.is_empty() {
                    "The camera is in use (video call?).".to_string()
                } else {
                    format!("The camera is in use by {} (video call?).", who.join(", "))
                },
            ));
        } else if n.class == "Stream/Input/Audio"
            && let Some(app) = who(n, &clients)
        {
            out.push(f(
                Level::Info,
                format!("The microphone is in use by {app} (call?)."),
            ));
        }
    }
    out
}

// ---- processes ---------------------------------------------------------------

/// A process of this user: its program name and the devices it holds open.
#[derive(Debug, Clone, Default)]
pub struct Proc {
    pub name: String,
    pub input_devices: bool,
}

const REMOTE_DESKTOP: &[&str] = &[
    "krfb",
    "krdpserver",
    "x11vnc",
    "wayvnc",
    "vino-server",
    "gnome-remote-desktop-daemon",
    "anydesk",
    "teamviewer",
    "TeamViewer",
    "teamviewerd",
    "rustdesk",
    "sunshine",
    "chrome-remote-desktop-host",
];
const RECORDERS: &[&str] = &[
    "obs",
    "simplescreenrecorder",
    "kazam",
    "vokoscreenNG",
    "peek",
    "kooha",
    "gpu-screen-recorder",
    "wf-recorder",
    "recordmydesktop",
    "kmsgrab",
];
const CALL_APPS: &[&str] = &[
    "zoom",
    "teams",
    "teams-for-linux",
    "skypeforlinux",
    "webex",
    "discord",
    "Discord",
    "slack",
    "jitsi-meet",
];
/// Clipboard managers that keep a history of everything copied (KDE's
/// Klipper is not among them: it honours the password hint DESFireVault
/// sets, and it runs inside plasmashell anyway).
const CLIPBOARD_KEEPERS: &[&str] = &[
    "copyq",
    "cliphist",
    "clipman",
    "clipse",
    "clipcat",
    "clipcatd",
    "gpaste-daemon",
    "diodon",
    "parcellite",
    "clipit",
    "greenclip",
    "xfce4-clipman",
    "wl-clip-persist",
    // `wl-paste --watch ...` feeds most of the Wayland history tools.
    "wl-paste",
];

/// Programs of this user that may keep or read everything copied to the
/// clipboard (names, without duplicates).
pub fn clipboard_readers() -> Vec<String> {
    let mut v: Vec<String> = own_processes()
        .into_iter()
        .map(|p| p.name)
        .filter(|n| CLIPBOARD_KEEPERS.contains(&n.as_str()))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Programs that read input devices for good reasons.
const INPUT_OK: &[&str] = &["kwin_wayland", "Xorg", "Xwayland", "systemd-logind"];

/// Findings from the processes of this user.
pub fn process_findings(procs: &[Proc]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in procs {
        if !seen.insert((p.name.clone(), p.input_devices)) {
            continue;
        }
        let n = p.name.as_str();
        if REMOTE_DESKTOP.contains(&n) {
            out.push(f(
                Level::Danger,
                format!("Remote-desktop software is running ({n}): someone may see your screen."),
            ));
        } else if RECORDERS.contains(&n) {
            out.push(f(
                Level::Caution,
                format!("A screen recorder is running ({n})."),
            ));
        } else if CALL_APPS.contains(&n) {
            out.push(f(
                Level::Info,
                format!("A video-call app is open ({n}) - is your screen shared?"),
            ));
        }
        if p.input_devices && !INPUT_OK.contains(&n) {
            out.push(f(
                Level::Caution,
                format!("{n} reads input devices directly (could log keystrokes)."),
            ));
        }
    }
    out
}

fn own_processes() -> Vec<Proc> {
    let my_uid = uid_of(Path::new("/proc/self"));
    let me = std::process::id().to_string();
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str() else { continue };
        if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
            continue;
        }
        let path = e.path();
        if my_uid.is_none() || uid_of(&path) != my_uid {
            continue;
        }
        let Some(prog) = program_name(&path) else {
            continue;
        };
        out.push(Proc {
            name: prog,
            input_devices: holds_input_device(&path),
        });
    }
    out
}

fn uid_of(proc_dir: &Path) -> Option<u32> {
    let s = fs::read_to_string(proc_dir.join("status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Program name: basename of argv[0] (comm is cut at 15 characters).
fn program_name(proc_dir: &Path) -> Option<String> {
    let cmd = fs::read(proc_dir.join("cmdline")).ok()?;
    let argv0 = cmd.split(|b| *b == 0).next().filter(|a| !a.is_empty());
    let name = match argv0 {
        Some(a) => String::from_utf8_lossy(a)
            .rsplit('/')
            .next()
            .unwrap_or("")
            .split(' ')
            .next()
            .unwrap_or("")
            .to_string(),
        None => fs::read_to_string(proc_dir.join("comm"))
            .ok()?
            .trim()
            .to_string(),
    };
    (!name.is_empty()).then_some(name)
}

/// Does the process hold a `/dev/input/event*` device open?
fn holds_input_device(proc_dir: &Path) -> bool {
    let Ok(fds) = fs::read_dir(proc_dir.join("fd")) else {
        return false;
    };
    fds.flatten().any(|fd| {
        fs::read_link(fd.path())
            .map(|t| t.to_string_lossy().starts_with("/dev/input/event"))
            .unwrap_or(false)
    })
}

fn in_group(group: &str) -> bool {
    let Ok(etc) = fs::read_to_string("/etc/group") else {
        return false;
    };
    let Some(gid) = etc.lines().find_map(|l| {
        let mut it = l.split(':');
        (it.next() == Some(group)).then(|| it.nth(1).map(str::to_string))?
    }) else {
        return false;
    };
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Groups:"))
                .map(|g| g.split_whitespace().any(|x| x == gid))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u64, class: &str, state: &str, extra: &str) -> String {
        format!(
            r#"{{"id":{id},"type":"PipeWire:Interface:Node","info":{{"state":"{state}","props":{{"media.class":"{class}"{extra}}}}}}}"#
        )
    }
    fn link(out: u64, inp: u64) -> String {
        format!(
            r#"{{"id":900,"type":"PipeWire:Interface:Link","info":{{"output-node-id":{out},"input-node-id":{inp}}}}}"#
        )
    }

    #[test]
    fn screen_capture_camera_and_microphone() {
        let json = format!(
            "[{},{},{},{},{},{},{}]",
            node(
                10,
                "Video/Source",
                "running",
                r#","node.name":"kwin-screencast""#
            ),
            node(
                11,
                "Stream/Input/Video",
                "running",
                r#","application.name":"Firefox""#
            ),
            link(10, 11),
            node(
                20,
                "Video/Source",
                "running",
                r#","media.role":"Camera","node.name":"v4l2_input.x""#
            ),
            node(
                21,
                "Stream/Input/Video",
                "running",
                r#","application.name":"Zoom""#
            ),
            link(20, 21),
            node(
                30,
                "Stream/Input/Audio",
                "running",
                r#","application.name":"Zoom""#
            ),
        );
        let f = pipewire_findings(&json);
        assert_eq!(
            f[0],
            Finding {
                level: Level::Danger,
                text: "Your screen is being shared or recorded by Firefox.".into()
            }
        );
        assert_eq!(f[1].level, Level::Caution);
        assert!(f[1].text.contains("Zoom"));
        assert_eq!(f[2].level, Level::Info);
        // A consumer without a name on its node: named by its client.
        let client = r#"{"id":50,"type":"PipeWire:Interface:Client","info":{"props":{"application.name":"Spectacle","application.process.binary":"spectacle","pipewire.sec.pid":4711}}}"#;
        let by_client = format!(
            "[{},{},{},{}]",
            node(
                10,
                "Video/Source",
                "running",
                r#","node.name":"kwin-screencast""#
            ),
            node(12, "Stream/Input/Video", "running", r#","client.id":50"#),
            client,
            link(10, 12)
        );
        assert_eq!(
            pipewire_findings(&by_client)[0].text,
            "Your screen is being shared or recorded by Spectacle (PID 4711)."
        );
        // Idle / suspended sources are not reported.
        let quiet = format!(
            "[{},{}]",
            node(10, "Video/Source", "suspended", ""),
            node(99, "Video/Source", "idle", r#","media.role":"Camera""#)
        );
        assert!(pipewire_findings(&quiet).is_empty());
        // Broken input never panics.
        assert!(pipewire_findings("not json").is_empty());
    }

    #[test]
    fn processes_and_session() {
        let p = |n: &str, i: bool| Proc {
            name: n.into(),
            input_devices: i,
        };
        let f = process_findings(&[
            p("krfb", false),
            p("obs", false),
            p("zoom", false),
            p("kwin_wayland", true),
            p("evil", true),
            p("evil", true),
            p("bash", false),
        ]);
        let levels: Vec<Level> = f.iter().map(|x| x.level).collect();
        assert_eq!(
            levels,
            [Level::Danger, Level::Caution, Level::Info, Level::Caution]
        );
        assert!(f[3].text.starts_with("evil reads input devices"));

        assert_eq!(
            session_findings(Some("x11"), None, Some(":0"), None)[0].level,
            Level::Danger
        );
        assert!(session_findings(Some("wayland"), Some("wayland-1"), Some(":0"), None).is_empty());
        assert_eq!(
            session_findings(Some("wayland"), Some("wayland-1"), Some(":0"), Some("xcb")).len(),
            1
        );
        assert_eq!(worst(&f), 3);
        assert_eq!(worst(&[]), 0);
    }
}
