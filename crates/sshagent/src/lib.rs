//! SSH keys from an open vault in the running SSH agent (issue #2).
//!
//! Keys are added with `ssh-add` (reads the key from stdin, never from a
//! file; asks for a passphrase with `SSH_ASKPASS`, e.g. ksshaskpass) with a
//! lifetime, so the agent drops them by itself if everything else fails.
//! They are listed and removed through the agent protocol by their public
//! key, which an OpenSSH private key file carries unencrypted.
//!
//! Every key this process adds is written to a marker file
//! (`$XDG_STATE_HOME/desfirevault/agent-keys`, lines "pid starttime
//! public-key-base64"). [`release`] takes this process's keys out again
//! (lock, quit, SIGTERM/SIGINT/SIGHUP via `netguard`), [`restore_stale`]
//! (at start) those of a process that is gone (crash).
//!
//! `gpg-agent` with SSH support keeps added keys on disk
//! (`~/.gnupg/private-keys-v1.d`): [`agent_kind`] tells it apart so the app
//! can refuse or warn.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use zeroize::Zeroizing;

#[derive(Debug)]
pub enum Error {
    /// `SSH_AUTH_SOCK` is not set or nobody listens there.
    NoAgent(String),
    /// `ssh-add` failed (wrong passphrase, cancelled, ...).
    Add(String),
    /// The agent answered something unexpected.
    Protocol(&'static str),
    Marker(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoAgent(e) => write!(f, "no SSH agent: {e}"),
            Error::Add(e) => write!(f, "ssh-add: {e}"),
            Error::Protocol(e) => write!(f, "SSH agent: {e}"),
            Error::Marker(e) => write!(f, "cannot write the SSH key marker file: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Which agent listens on `SSH_AUTH_SOCK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    /// OpenSSH's ssh-agent or another agent that keeps keys in memory.
    InMemory,
    /// gpg-agent: stores added SSH keys permanently in ~/.gnupg.
    GpgAgent,
}

/// Safety net: the agent forgets a key by itself after this long. The app
/// adds it again before (while the vault stays open and the card is there).
pub const LIFETIME: Duration = Duration::from_secs(8 * 3600);

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;

/// The agent socket from `SSH_AUTH_SOCK`.
pub fn socket() -> Result<PathBuf, Error> {
    std::env::var_os("SSH_AUTH_SOCK")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| Error::NoAgent("SSH_AUTH_SOCK is not set".into()))
}

/// What kind of agent `SSH_AUTH_SOCK` points to (by its path: gpg-agent's
/// socket lives in a `gnupg` directory, `S.gpg-agent.ssh`).
pub fn agent_kind_of(sock: &Path) -> AgentKind {
    let s = sock.to_string_lossy();
    if s.contains("gpg-agent") || s.contains("/gnupg/") {
        AgentKind::GpgAgent
    } else {
        AgentKind::InMemory
    }
}

pub fn agent_kind() -> Result<AgentKind, Error> {
    Ok(agent_kind_of(&socket()?))
}

fn request(sock: &Path, kind: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), Error> {
    let mut s = UnixStream::connect(sock)
        .map_err(|e| Error::NoAgent(format!("{}: {e}", sock.display())))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut msg = ((payload.len() + 1) as u32).to_be_bytes().to_vec();
    msg.push(kind);
    msg.extend_from_slice(payload);
    s.write_all(&msg)
        .map_err(|e| Error::NoAgent(e.to_string()))?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len)
        .map_err(|_| Error::Protocol("no answer"))?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > 256 * 1024 {
        return Err(Error::Protocol("bad answer length"));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)
        .map_err(|_| Error::Protocol("short answer"))?;
    Ok((body[0], body[1..].to_vec()))
}

fn string(b: &[u8], at: &mut usize) -> Result<Vec<u8>, Error> {
    let bad = Error::Protocol("bad identities answer");
    let n = u32::from_be_bytes(
        b.get(*at..*at + 4)
            .ok_or(Error::Protocol("bad identities answer"))?
            .try_into()
            .unwrap(),
    ) as usize;
    *at += 4;
    let v = b.get(*at..*at + n).ok_or(bad)?.to_vec();
    *at += n;
    Ok(v)
}

/// Public key blobs of all keys in the agent at `sock`.
pub fn list_at(sock: &Path) -> Result<Vec<Vec<u8>>, Error> {
    let (t, b) = request(sock, SSH_AGENTC_REQUEST_IDENTITIES, &[])?;
    if t != SSH_AGENT_IDENTITIES_ANSWER || b.len() < 4 {
        return Err(Error::Protocol("unexpected answer to the key list"));
    }
    let n = u32::from_be_bytes(b[..4].try_into().unwrap());
    let mut at = 4;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(string(&b, &mut at)?);
        string(&b, &mut at)?; // comment
    }
    Ok(out)
}

/// Take the key with this public blob out of the agent at `sock`. `Ok`
/// also if it was not there.
pub fn remove_at(sock: &Path, public: &[u8]) -> Result<(), Error> {
    let mut p = (public.len() as u32).to_be_bytes().to_vec();
    p.extend_from_slice(public);
    match request(sock, SSH_AGENTC_REMOVE_IDENTITY, &p)?.0 {
        SSH_AGENT_SUCCESS => Ok(()),
        SSH_AGENT_FAILURE if !list_at(sock)?.iter().any(|k| k == public) => Ok(()),
        _ => Err(Error::Protocol("the agent did not remove the key")),
    }
}

/// Add an OpenSSH private key (text) to the agent at `sock` with
/// [`LIFETIME`]. A key with a passphrase is asked for with `SSH_ASKPASS`
/// (ksshaskpass if nothing is set and it is installed).
pub fn add_at(sock: &Path, key: &str, lifetime: Duration) -> Result<(), Error> {
    let mut cmd = Command::new("ssh-add");
    cmd.args(["-q", "-t", &lifetime.as_secs().max(1).to_string(), "-"])
        .env("SSH_AUTH_SOCK", sock)
        // The key comes on stdin, so a passphrase can only come from askpass.
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if std::env::var_os("SSH_ASKPASS").is_none() && Path::new("/usr/bin/ksshaskpass").exists() {
        cmd.env("SSH_ASKPASS", "/usr/bin/ksshaskpass");
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Add(format!("cannot start ssh-add: {e}")))?;
    {
        let mut stdin = child.stdin.take().expect("piped");
        let mut text = Zeroizing::new(key.trim_end().to_string());
        text.push('\n');
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| Error::Add(e.to_string()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Add(e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(Error::Add(if msg.is_empty() {
            "the key was not added (passphrase cancelled?)".into()
        } else {
            msg
        }))
    }
}

// ---- marker: keys this process put into the agent -------------------------

fn marker_path() -> PathBuf {
    netguard::state_file("agent-keys")
}

fn entry(me: &str, public: &[u8]) -> String {
    format!("{me} {}", data_encoding::BASE64.encode(public))
}

fn public_of(entry: &str) -> Option<Vec<u8>> {
    data_encoding::BASE64
        .decode(entry.split(' ').nth(2)?.as_bytes())
        .ok()
}

fn mark(marker: &Path, me: &str, public: &[u8]) -> Result<(), Error> {
    let mut lines = netguard::read_marker(marker).unwrap_or_default();
    let e = entry(me, public);
    if !lines.contains(&e) {
        lines.push(e);
    }
    netguard::write_marker(marker, &lines).map_err(|e| Error::Marker(e.to_string()))
}

fn unmark(marker: &Path, keep: impl Fn(&str) -> bool) -> Result<Vec<String>, Error> {
    let Some(lines) = netguard::read_marker(marker) else {
        return Ok(Vec::new());
    };
    let (stay, gone): (Vec<String>, Vec<String>) = lines.into_iter().partition(|l| keep(l));
    if stay.is_empty() {
        let _ = std::fs::remove_file(marker);
    } else {
        netguard::write_marker(marker, &stay).map_err(|e| Error::Marker(e.to_string()))?;
    }
    Ok(gone)
}

/// Add `key` (with public blob `public`) to the agent, noted in the marker
/// first so a crash right after cannot leave it behind unnoticed.
pub fn add(key: &str, public: &[u8]) -> Result<(), Error> {
    let sock = socket()?;
    mark(&marker_path(), &netguard::me(), public)?;
    add_at(&sock, key, LIFETIME).inspect_err(|_| {
        let me = netguard::me();
        let e = entry(&me, public);
        let _ = unmark(&marker_path(), |l| l != e);
    })
}

/// Take one key of this process out of the agent.
pub fn remove(public: &[u8]) -> Result<(), Error> {
    let sock = socket()?;
    remove_at(&sock, public)?;
    let e = entry(&netguard::me(), public);
    unmark(&marker_path(), |l| l != e).map(|_| ())
}

/// The key with this public blob is in the agent right now.
pub fn contains(public: &[u8]) -> Result<bool, Error> {
    Ok(list_at(&socket()?)?.iter().any(|k| k == public))
}

fn remove_entries(sock: &Path, entries: &[String]) -> Result<usize, Error> {
    let mut n = 0;
    for e in entries {
        if let Some(p) = public_of(e) {
            remove_at(sock, &p)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Take every key this process added out of the agent (lock, quit).
pub fn release() -> Result<usize, Error> {
    let me = netguard::me();
    let prefix = format!("{me} ");
    let gone = unmark(&marker_path(), |l| !l.starts_with(&prefix))?;
    if gone.is_empty() {
        return Ok(0);
    }
    remove_entries(&socket()?, &gone)
}

/// [`release`] for signal handlers and the end of `main`: errors only
/// printed.
pub fn release_quietly() {
    if let Err(e) = release() {
        eprintln!("could not take the SSH keys out of the agent: {e}");
    }
}

/// At start: take keys out that a DESFireVault process which is gone
/// (crash) left in the agent. Returns how many.
pub fn restore_stale() -> Result<usize, Error> {
    let marker = marker_path();
    if !marker.exists() {
        return Ok(0);
    }
    let gone = unmark(&marker, netguard::alive)?;
    if gone.is_empty() {
        return Ok(0);
    }
    remove_entries(&socket()?, &gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway key made for these tests only (ssh-keygen -t ed25519), the
    // same as in vault/src/entry.rs.
    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACAYV/mmhGWDSsU2j6BMxO3GVMoUQOY1XS49Ii8uF8QMtAAAAJBIyM6MSMjO\njAAAAAtzc2gtZWQyNTUxOQAAACAYV/mmhGWDSsU2j6BMxO3GVMoUQOY1XS49Ii8uF8QMtA\nAAAECktI2BM18HhkkBOsPPmMpzVrpPgcGoMeH500Xm4SFRFxhX+aaEZYNKxTaPoEzE7cZU\nyhRA5jVdLj0iLy4XxAy0AAAACHRlc3RAZGZ2AQIDBAU=\n-----END OPENSSH PRIVATE KEY-----";
    const PUBLIC: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIBhX+aaEZYNKxTaPoEzE7cZUyhRA5jVdLj0iLy4XxAy0";

    /// A private ssh-agent for one test, never the user's.
    struct TestAgent {
        child: std::process::Child,
        dir: PathBuf,
    }

    impl TestAgent {
        fn start(name: &str) -> Option<Self> {
            let dir =
                std::env::temp_dir().join(format!("sshagent-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).ok()?;
            let sock = dir.join("agent.sock");
            let child = Command::new("ssh-agent")
                .args(["-D", "-a"])
                .arg(&sock)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            for _ in 0..50 {
                if sock.exists() {
                    return Some(Self { child, dir });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            None
        }
        fn sock(&self) -> PathBuf {
            self.dir.join("agent.sock")
        }
    }

    impl Drop for TestAgent {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn add_list_remove_in_a_private_agent() {
        let Some(agent) = TestAgent::start("basic") else {
            eprintln!("ssh-agent/ssh-add not installed: skipped");
            return;
        };
        if Command::new("ssh-add").arg("-h").output().is_err() {
            eprintln!("ssh-add not installed: skipped");
            return;
        }
        let public = data_encoding::BASE64.decode(PUBLIC.as_bytes()).unwrap();
        let sock = agent.sock();
        assert!(list_at(&sock).unwrap().is_empty());
        add_at(&sock, KEY, Duration::from_secs(60)).unwrap();
        assert_eq!(list_at(&sock).unwrap(), vec![public.clone()]);
        remove_at(&sock, &public).unwrap();
        assert!(list_at(&sock).unwrap().is_empty());
        // Removing again is fine.
        remove_at(&sock, &public).unwrap();
        // A broken key is refused by ssh-add.
        assert!(add_at(&sock, &KEY.replace("b3Bl", "AAAA"), Duration::from_secs(60)).is_err());
    }

    #[test]
    fn marker_keeps_only_what_is_still_in_use() {
        let dir = std::env::temp_dir().join(format!("sshagent-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let m = dir.join("agent-keys");
        let me = netguard::me();
        mark(&m, &me, b"one").unwrap();
        mark(&m, &me, b"one").unwrap();
        mark(&m, "4000000000 1", b"two").unwrap();
        assert_eq!(netguard::read_marker(&m).unwrap().len(), 2);
        // Start: the dead process's key goes, ours stays.
        let gone = unmark(&m, netguard::alive).unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(public_of(&gone[0]).unwrap(), b"two");
        let prefix = format!("{me} ");
        let gone = unmark(&m, |l| !l.starts_with(&prefix)).unwrap();
        assert_eq!(public_of(&gone[0]).unwrap(), b"one");
        assert!(!m.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gpg_agent_is_recognised() {
        assert_eq!(
            agent_kind_of(Path::new("/run/user/1000/gnupg/S.gpg-agent.ssh")),
            AgentKind::GpgAgent
        );
        assert_eq!(
            agent_kind_of(Path::new("/run/user/1000/ssh-agent.socket")),
            AgentKind::InMemory
        );
        assert_eq!(
            agent_kind_of(Path::new("/tmp/ssh-XXXX/agent.123")),
            AgentKind::InMemory
        );
    }
}
