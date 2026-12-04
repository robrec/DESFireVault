//! The reader, the card and the open vault, in a thread of their own.
//!
//! Like the KDE app's worker (`gui/src/worker.rs`): this thread is the only one
//! that talks to the Proxmark3, it holds the unlocked vault, and the interface
//! only ever sees what [`Seen`] says – state and entry names, no secrets.
//!
//! Polling as in the KDE app: one short anticollision every 2 s, so the HF field
//! is on for a few milliseconds only; a card counts as gone after 3 misses in a
//! row. A new card is read once: card version and the vault's public header
//! (`vault::probe`, no authentication).
//!
//! An open vault stays open when the card goes away for a moment and locks when a
//! different card is put on. A vault with the "network off" option shows nothing
//! until `netguard` has switched the network off (DESIGN.md, issue #1).

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use desfire::{Desfire, TransportError};
use pm3::Proxmark3;
use vault::{CardState, Factor, Header, SlotKind};
use zeroize::Zeroizing;

/// Where the Proxmark3 is on the device. `DESFIREVAULT_PM3` overrides it.
pub const DEFAULT_PORT: &str = "/dev/ttyACM0";
const POLL: Duration = Duration::from_secs(2);
/// Single attempts miss now and then: the card counts as gone only after this
/// many misses in a row.
const MISSES: u32 = 3;
/// How long `netguard` may take to bring every interface down.
const OFFLINE_WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Reader {
    /// Not looked yet.
    #[default]
    Searching,
    /// No Proxmark3 at the port (or it stopped answering).
    Missing,
    /// It answers, but its firmware is older than the protocol we speak.
    TooOld,
    Ready,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Contents {
    /// ISO 14443-4, but not a DESFire.
    NotDesfire,
    /// A DESFire without a vault.
    Empty { free: u32 },
    /// A vault: which unlock methods it has and how many are needed.
    Vault { methods: Vec<&'static str>, needed: u8 },
    /// A DESFireVault application without a valid header (setup interrupted).
    Unfinished,
    /// Reading failed; the text is the error, for the screen.
    Unreadable(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Card {
    /// What tells this card from another: the UID, or for a card with random
    /// UIDs its vault ID (see [`identify`]). Not shown.
    pub id: String,
    /// The UID as shown: hex, or "random" for a card with random UIDs.
    pub uid: String,
    /// "DESFire EV3" and the like, empty for a card that is not a DESFire.
    pub kind: String,
    pub contents: Contents,
}

/// One entry as the list shows it: its name and its kind. Never its secret.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub label: String,
    pub kind: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub enum Session {
    #[default]
    Locked,
    /// The password is being checked (Argon2 and the card take a few seconds).
    Unlocking,
    /// Unlocked, but the vault keeps the network off while open: nothing is
    /// shown until that is done. Waits for "Continue" or "Lock".
    ConfirmOffline,
    GoingOffline,
    /// The network could not be switched off; the text says why. Only "Lock".
    OfflineFailed(String),
    Open { entries: Vec<Entry> },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub reader: Reader,
    pub card: Option<Card>,
    pub session: Session,
    /// The outcome of the last thing asked for, when it went wrong ("Wrong
    /// password.") or locked the vault ("Card changed - vault locked.").
    pub note: Option<String>,
}

/// What the interface asks the worker to do.
pub enum Cmd {
    /// Unlock the vault on the card with this password.
    Unlock(Zeroizing<String>),
    /// Switch the network off and show the vault (after [`Session::ConfirmOffline`]).
    Continue,
    Lock,
}

/// The port to use: `DESFIREVAULT_PM3`, else [`DEFAULT_PORT`].
pub fn port() -> String {
    std::env::var("DESFIREVAULT_PM3")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PORT.to_string())
}

/// Start the worker: what it sees, and where to send it commands.
pub fn start(port: String) -> (Arc<Mutex<Seen>>, Sender<Cmd>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (tx, rx) = mpsc::channel();
    let shared = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut w = Worker {
            port,
            pm3: None,
            misses: 0,
            header: None,
            vault: None,
            offline: None,
            seen: Seen::default(),
            shared,
        };
        w.run(rx);
    });
    (seen, tx)
}

struct Worker {
    port: String,
    pm3: Option<Proxmark3>,
    misses: u32,
    /// The header of the vault on the card, as read by `probe`.
    header: Option<Header>,
    vault: Option<vault::Vault>,
    /// Holds the network off while it lives (dropping it brings it back).
    offline: Option<netguard::Offline>,
    seen: Seen,
    shared: Arc<Mutex<Seen>>,
}

impl Worker {
    fn run(&mut self, rx: Receiver<Cmd>) {
        loop {
            match rx.recv_timeout(POLL) {
                Ok(cmd) => self.command(cmd),
                Err(RecvTimeoutError::Timeout) => self.poll(),
                Err(RecvTimeoutError::Disconnected) => {
                    // The interface is gone: lock (which also brings the network
                    // back) and stop.
                    self.lock(None);
                    return;
                }
            }
            self.publish();
        }
    }

    fn publish(&self) {
        let mut s = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if *s != self.seen {
            *s = self.seen.clone();
        }
    }

    fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Unlock(password) => self.unlock(&password),
            Cmd::Continue => self.go_offline(),
            Cmd::Lock => self.lock(None),
        }
    }

    /// Forget the open vault and give the network back.
    fn lock(&mut self, note: Option<&str>) {
        self.vault = None;
        self.offline = None;
        self.seen.session = Session::Locked;
        self.seen.note = note.map(str::to_string);
    }

    fn unlock(&mut self, password: &Zeroizing<String>) {
        self.seen.note = None;
        let Some(header) = self.header.clone() else {
            self.seen.note = Some("No vault on the reader.".into());
            return;
        };
        let Some(want) = self.seen.card.as_ref().map(|c| c.id.clone()) else {
            self.seen.note = Some("Place the card on the reader.".into());
            return;
        };
        self.seen.session = Session::Unlocking;
        self.publish();
        let Some(p) = self.pm3.as_mut() else {
            self.lock(Some("Connect the Proxmark3."));
            return;
        };
        let uid = match p.connect() {
            Ok(info) => info.uid,
            Err(_) => {
                p.drop_field();
                self.lock(Some("Place the card on the reader."));
                return;
            }
        };
        if identify(p, &uid).as_deref() != Some(want.as_str()) {
            p.drop_field();
            self.lock(Some("This is a different card."));
            return;
        }
        let mut d = Desfire::new(&mut *p);
        let unlocked = vault::unlock(&mut d, header, &Factor::Password(password.as_bytes()));
        drop(d);
        p.drop_field();
        match unlocked {
            Ok(v) => {
                let offline = v.offline();
                self.vault = Some(v);
                self.seen.session =
                    if offline { Session::ConfirmOffline } else { self.open_session() };
            }
            Err(vault::Error::WrongFactor) => self.lock(Some("Wrong password.")),
            Err(vault::Error::NeedSecondMethod) => {
                self.lock(Some("This vault needs two factors."))
            }
            Err(e) => self.lock(Some(&e.to_string())),
        }
    }

    fn go_offline(&mut self) {
        if self.vault.is_none() || self.seen.session != Session::ConfirmOffline {
            return;
        }
        self.seen.session = Session::GoingOffline;
        self.publish();
        match netguard::disconnect() {
            Ok(off) => match netguard::wait_offline(OFFLINE_WAIT) {
                Ok(()) => {
                    self.offline = Some(off);
                    self.seen.session = self.open_session();
                }
                Err(up) => {
                    // `off` is dropped here, which gives the network back.
                    self.seen.session =
                        Session::OfflineFailed(format!("Still online: {}", up.join(", ")));
                }
            },
            Err(e) => self.seen.session = Session::OfflineFailed(e.to_string()),
        }
    }

    fn open_session(&self) -> Session {
        let entries = self
            .vault
            .as_ref()
            .map(|v| {
                v.entries()
                    .iter()
                    .map(|m| Entry { label: m.label.clone(), kind: kind_name(m.kind) })
                    .collect()
            })
            .unwrap_or_default();
        Session::Open { entries }
    }

    fn poll(&mut self) {
        if self.pm3.is_none() {
            match Proxmark3::open(&self.port) {
                Ok(mut p) => match p.capabilities_version() {
                    Ok(v) if v >= pm3::CAPABILITIES_VERSION => {
                        self.pm3 = Some(p);
                        self.seen.reader = Reader::Ready;
                    }
                    Ok(_) => {
                        self.reader_gone(Reader::TooOld);
                        return;
                    }
                    Err(_) => {
                        self.reader_gone(Reader::Missing);
                        return;
                    }
                },
                Err(_) => {
                    self.reader_gone(Reader::Missing);
                    return;
                }
            }
        }
        let p = self.pm3.as_mut().expect("opened above");
        let info = match p.connect_attempts(1) {
            Ok(info) => info,
            Err(TransportError::Reader(_)) => {
                // USB gone or protocol broken: reopen next time.
                self.pm3 = None;
                self.reader_gone(Reader::Missing);
                return;
            }
            Err(_) => {
                p.drop_field();
                self.misses += 1;
                if self.misses >= MISSES && self.vault.is_none() {
                    // An open vault stays open while the card is away.
                    self.seen.card = None;
                    self.header = None;
                }
                return;
            }
        };
        self.misses = 0;
        let Some(id) = identify(p, &info.uid) else {
            // Random UID and its vault ID not readable right now: decide at the
            // next poll.
            p.drop_field();
            return;
        };
        if self.seen.card.as_ref().is_some_and(|c| c.id == id) {
            // The same card: nothing new to read.
            p.drop_field();
            return;
        }
        let uid = if is_random_uid(&info.uid) { "random".to_string() } else { hex_upper(&info.uid) };
        let (card, header) = read_card(p, id, uid);
        p.drop_field();
        if self.vault.is_some() {
            // A different card: nothing may be read from or written to the
            // wrong one.
            self.lock(Some("Card changed - vault locked."));
        } else {
            self.seen.note = None;
        }
        self.seen.card = Some(card);
        self.header = header;
    }

    /// The reader is not usable. An open vault stays open, as with the card.
    fn reader_gone(&mut self, reader: Reader) {
        self.seen.reader = reader;
        if self.vault.is_none() {
            self.seen.card = None;
            self.header = None;
        }
    }
}

/// A random UID (anticollision answers a new one every time): 4 bytes
/// starting with 0x08. Same rule as the KDE app.
fn is_random_uid(uid: &[u8]) -> bool {
    uid.len() == 4 && uid[0] == 0x08
}

/// What tells this card from another, as the KDE app does it: the UID itself,
/// or for a card with random UIDs the ID of its vault (public, no key needed).
/// `None` when that ID cannot be read right now.
fn identify(p: &mut Proxmark3, uid: &[u8]) -> Option<String> {
    if !is_random_uid(uid) {
        return Some(hex_upper(uid));
    }
    let mut d = Desfire::new(&mut *p);
    match vault::vault_id(&mut d) {
        Ok(Some(id)) => Some(format!("random:{}", hex_upper(&id))),
        Ok(None) => Some("random:-".into()),
        Err(_) => None,
    }
}

/// Card version and the public header of a card just selected.
fn read_card(p: &mut Proxmark3, id: String, uid: String) -> (Card, Option<Header>) {
    let mut d = Desfire::new(&mut *p);
    let kind = match d.card_version() {
        Ok(v) => format!("DESFire {}", v.generation()),
        Err(_) => {
            return (Card { id, uid, kind: String::new(), contents: Contents::NotDesfire }, None);
        }
    };
    let (contents, header) = match vault::probe(&mut d) {
        Ok(CardState::Empty { free }) => (Contents::Empty { free }, None),
        Ok(CardState::Vault(h)) => (
            Contents::Vault {
                methods: h.slots.iter().map(|s| method(&s.kind)).collect(),
                needed: h.threshold,
            },
            Some(h),
        ),
        Ok(CardState::Unfinished) => (Contents::Unfinished, None),
        Err(e) => (Contents::Unreadable(e.to_string()), None),
    };
    (Card { id, uid, kind, contents }, header)
}

/// A slot's kind as the screen names it.
fn method(kind: &SlotKind) -> &'static str {
    match kind {
        SlotKind::Password { .. } => "password",
        SlotKind::Recovery { .. } => "recovery key",
        SlotKind::Fido2 { .. } => "FIDO2",
        _ => "unknown",
    }
}

/// An entry's kind as the list names it.
fn kind_name(kind: vault::Kind) -> &'static str {
    match kind {
        vault::Kind::Bip39 => "BIP39",
        vault::Kind::Bip39Passphrase => "passphrase",
        vault::Kind::Text => "text",
        vault::Kind::SshKey => "SSH key",
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
