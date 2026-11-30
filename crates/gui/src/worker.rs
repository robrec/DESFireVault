//! The card worker: a background thread that owns the Proxmark3 and the
//! unlocked vault. All secrets live here, in this (hardened) process; the UI
//! only sends commands and receives state snapshots and results.
//!
//! The worker polls for cards, locks the vault as soon as the card leaves
//! the field, and reports whether a FIDO2 security key is plugged in.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use desfire::Desfire;
use pm3::Proxmark3;
use vault::entry::Kind;
use vault::{Argon2Params, CardState, Factor, RecoveryKey, SlotKind, Vault};
use zeroize::Zeroizing;

use crate::i18n::tr;

/// How often the worker looks for the card (one short anticollision each).
pub const POLL_INTERVAL: Duration = Duration::from_millis(2000);

/// Auto-lock after this much inactivity while unlocked.
pub const IDLE_LOCK: Duration = Duration::from_secs(5 * 60);
/// How long a read or write waits for the card to be put (back) on.
pub const CARD_WAIT: Duration = Duration::from_secs(15);
/// How long NetworkManager may take to bring all interfaces down.
pub const NETWORK_OFF_WAIT: Duration = Duration::from_secs(10);
/// Failed card polls in a row (about 2 s each) before the SSH keys leave
/// the agent.
pub const AGENT_MISSES: u32 = 5;

/// Is the screen locked? Plasma's screen saver interface, and logind's
/// LockedHint as a second source. Unknown counts as not locked.
fn screen_locked() -> bool {
    let ask = |args: &[&str]| {
        std::process::Command::new("busctl")
            .args(args)
            .stderr(std::process::Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "b true")
            .unwrap_or(false)
    };
    ask(&[
        "--user",
        "--timeout=1",
        "call",
        "org.freedesktop.ScreenSaver",
        "/ScreenSaver",
        "org.freedesktop.ScreenSaver",
        "GetActive",
    ]) || ask(&[
        "--timeout=1",
        "get-property",
        "org.freedesktop.login1",
        "/org/freedesktop/login1/session/auto",
        "org.freedesktop.login1.Session",
        "LockedHint",
    ])
}

/// What the UI asks for.
pub enum Cmd {
    /// Unlock with whatever the user gave; a two-factor vault needs two.
    Unlock(Methods),
    Lock,
    /// The vault wants the network down: switch it off, then open.
    ConfirmOffline,
    /// Switching the network off failed: open with the network on.
    OpenWithNetwork,
    /// The vault option "network off while open".
    SetOffline(bool),
    /// SSH agent mode (issue #17): load SSH key entry `id` into the agent
    /// (only while the card is on the reader). From then on the vault is
    /// locked for reading until the agent is ended.
    AgentStart(u32),
    /// In agent mode: one more key in, or one out.
    AgentAdd(u32),
    AgentRemove(u32),
    /// End agent mode: keys out of the agent, the vault locks.
    AgentStop,
    Create(CreateOpts),
    Add {
        kind: Kind,
        label: String,
        secret: Zeroizing<Vec<u8>>,
    },
    Reveal(u32),
    /// Put entry `id` into the clipboard (without showing it).
    Copy(u32),
    Remove(u32),
    /// New label for an entry (issue #23).
    RenameEntry(u32, String),
    Wipe,
    /// Key slots (vault settings). All need the unlocked vault.
    SetPassword(Zeroizing<String>),
    AddRecovery(RecoveryKey),
    AddFido2 {
        pin_on_unlock: bool,
        pin: Option<Zeroizing<String>>,
        name: String,
    },
    /// Register the plugged-in key in advance (issue #30); no vault needed.
    RegisterInAdvance {
        name: String,
        pin_on_unlock: bool,
        pin: Option<Zeroizing<String>>,
    },
    /// Add the key registered in advance under this name - without it.
    AddRegistered(String),
    /// Name an unlock method (shown in the vault settings).
    RenameSlot(usize, String),
    /// Find out which slot the plugged-in security key belongs to.
    IdentifyKey {
        pin: Option<Zeroizing<String>>,
    },
    RemoveSlot(usize),
    /// Switch "PIN on every unlock" for security key slot `index`, with
    /// that key plugged in (the PIN is needed to switch it on).
    SetKeyPin {
        index: usize,
        on: bool,
        pin: Option<Zeroizing<String>>,
    },
    /// Switch two-factor on or off, confirmed by two methods; all stay.
    SetTwoFactor {
        on: bool,
        methods: Methods,
    },
    /// Clone the open vault (issue #15). Step 1, with the original card on
    /// the reader: remember its card settings; `source_key` (AES hex) is the
    /// original's PICC master key if the card protection is to be copied
    /// as well (checked on the original right away).
    CloneStart {
        source_key: Option<Zeroizing<String>>,
    },
    /// Step 2, with the new card on the reader: copy the vault; with
    /// `target_key` (the new card's current PICC master key, hex) also the
    /// PICC master key and settings, and the random UID if `random_uid`.
    CloneRun {
        target_key: Option<Zeroizing<String>>,
        random_uid: bool,
    },
    /// Leave clone mode.
    CloneFinish,
    /// Write a backup file of the open vault (issue #18).
    ExportBackup(std::path::PathBuf),
    /// Open a backup file with unlock methods and write it to the empty
    /// card on the reader; the vault is open afterwards.
    RestoreBackup {
        path: std::path::PathBuf,
        methods: Methods,
    },
    /// Read everything about the card (Info page).
    CardInfo,
    /// Unlock the card settings with the PICC master key (hex): checked
    /// with the card, then kept for this card until it changes or goes
    /// away, or `PiccLock`. Answers with the card information (also what a
    /// card hides without the key).
    PiccUnlock {
        current: Zeroizing<String>,
    },
    PiccLock,
    /// Card level; `current` is the PICC master key (hex) the user typed,
    /// empty for the key the card settings were unlocked with.
    PiccChangeKey {
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    },
    PiccSettings {
        current: Zeroizing<String>,
        hide_directory: bool,
        free_create: bool,
    },
    PiccRandomUid {
        current: Zeroizing<String>,
    },
    PiccFormat {
        current: Zeroizing<String>,
    },
}

/// Unlock methods the user presented (each optional).
pub struct Methods {
    pub password: Option<Zeroizing<String>>,
    pub recovery: Option<Zeroizing<String>>,
    pub use_key: bool,
    pub pin: Option<Zeroizing<String>>,
}

/// Shortest password allowed; below `GOOD_PASSWORD` the UI warns.
pub const MIN_PASSWORD: usize = 8;

pub struct CreateOpts {
    pub password: Option<Zeroizing<String>>,
    pub fido2: bool,
    pub fido2_pin_on_unlock: bool,
    /// Any two of the chosen methods are needed to open the vault.
    pub two_factor: bool,
    pub pin: Option<Zeroizing<String>>,
    pub recovery: Option<RecoveryKey>,
}

/// Snapshot of the visible state.
#[derive(Clone, Default, PartialEq)]
pub struct View {
    /// noReader, noCard, notDesfire, empty, unfinished, locked, unlocked
    pub state: &'static str,
    pub card_uid: String,
    pub card_kind: String,
    pub security_notes: String,
    pub unlock_methods: String,
    pub entries_json: String,
    pub capacity: String,
    pub fido_key_present: bool,
    /// The card is on the reader right now. An unlocked vault stays open
    /// without it; the card is only needed to read or write.
    pub card_present: bool,
    /// The vault needs two methods.
    pub two_factor: bool,
    /// JSON array of the vault's key slots (public header data).
    pub slots_json: String,
    /// Unlocked, but the vault wants the network down first: "confirm"
    /// (ask the user), "failed" (switching off failed, see
    /// `offline_error`), "" (nothing pending).
    pub offline_step: &'static str,
    pub offline_error: String,
    /// The open vault's option "network off while open".
    pub offline_mode: bool,
    /// This app holds the network down.
    pub network_off: bool,
    /// ... and something routes to the internet again anyway.
    pub network_back: bool,
    /// SSH agent mode: the vault is locked for reading (issue #17).
    pub agent_active: bool,
    /// SSH keys of this vault in the SSH agent right now.
    pub agent_loaded: i32,
    /// SSH keys that go into the agent once the card is back.
    pub agent_waiting: i32,
    /// Why a key could not go into the agent (empty: no problem).
    pub agent_error: String,
    /// Cloning: "" (not), "waitTarget" (put the new card on), "done".
    pub clone_step: &'static str,
    /// JSON of the card on the reader as clone target: uid, state (ready,
    /// notEmpty, hidden, tooSmall, notDesfire, original), free, needed,
    /// applications, keyType, factoryKeyType. Empty while none is seen.
    pub clone_target_json: String,
    /// JSON of the original: protected (non-factory PICC key or settings),
    /// keyType, settings, randomUid, copyPicc.
    pub clone_source_json: String,
}

/// The original card while cloning.
struct CloneJob {
    /// Identity of the original (see `Worker::identify`).
    source_uid: String,
    settings: desfire::picc::KeySettings,
    /// `None` when the original hides its settings.
    key_type: Option<desfire::picc::PiccKeyType>,
    random_uid: bool,
    /// The original's PICC master key (AES, hex), to put on the new card.
    source_key: Option<Zeroizing<String>>,
    /// UID of the card last checked as target, and whether it was ready.
    target: Option<(String, bool)>,
    done: bool,
}

/// Messages to the UI thread.
pub enum Out {
    View(Box<View>),
    Busy(bool),
    Finished {
        op: &'static str,
        ok: bool,
        message: String,
    },
    Revealed {
        id: u32,
        kind: &'static str,
        text: Zeroizing<String>,
    },
    /// For the clipboard (the UI thread puts it there): label and secret.
    Copy {
        label: String,
        text: Zeroizing<String>,
    },
    TouchNeeded,
    /// JSON of the card report (Info page).
    CardInfo(String),
    /// The plugged-in key belongs to this slot.
    KeyIdentified(i32),
    /// Waiting for the card to be put back for a read or write.
    WaitingForCard(bool),
}

pub struct Worker {
    port: String,
    rx: Receiver<Cmd>,
    out: Arc<dyn Fn(Out) + Send + Sync>,
    pm3: Option<Proxmark3>,
    vault: Option<Vault>,
    /// Unlocked, waiting for the network to go down (`offline_step`).
    pending: Option<Vault>,
    /// Held while the network is down for the open vault.
    net: Option<netguard::Offline>,
    /// SSH agent mode is on, with these entries chosen.
    agent_active: bool,
    agent_wanted: Vec<u32>,
    /// SSH keys this app put into the agent: entry id, public key, when.
    agent: Vec<(u32, Vec<u8>, Instant)>,
    /// Entries whose key could not be added (passphrase cancelled, ...):
    /// not tried again until the card comes back or the user asks again.
    agent_failed: Vec<u32>,
    agent_error: String,
    clone: Option<CloneJob>,
    /// The PICC master key (hex) the card settings were unlocked with, and
    /// the UID of that card. Only for that card; forgotten when the card
    /// changes or goes away and when the card settings page closes.
    picc_unlocked: Option<(String, Zeroizing<String>)>,
    /// What identifies the card of the view: its UID, or for a card with
    /// random UIDs (a new one at every contact) its vault ID - see
    /// [`Worker::identify`].
    card_id: String,
    view: View,
    header: Option<vault::Header>,
    /// ATS of the current card (from anticollision).
    ats: Vec<u8>,
    misses: u32,
    last_activity: Instant,
    /// Wall-clock time of the last activity: `Instant` does not advance
    /// while the computer sleeps, the idle lock must count that time too.
    last_activity_wall: std::time::SystemTime,
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Bip39 => "bip39",
        Kind::Bip39Passphrase => "bip39-passphrase",
        Kind::Text => "text",
        Kind::SshKey => "ssh",
    }
}

/// Authenticate at card level with the PICC master key `hex`, whatever its
/// type (also on a card that hides its settings).
fn picc_auth(
    d: &mut Desfire<&mut Proxmark3>,
    hex: &str,
    wrong: &str,
) -> Result<desfire::picc::PiccKey, String> {
    d.picc_authenticate_hex(hex)
        .map_err(|e| picc_error(e, wrong))
}

/// A card error in words; `wrong` for a key the card refused.
fn picc_error(e: desfire::Error, wrong: &str) -> String {
    match e {
        desfire::Error::Status { sw2: 0xAE, .. } => wrong.to_string(),
        desfire::Error::InvalidArgument(_) => {
            "The PICC master key is not valid hex of the right length.".to_string()
        }
        e => e.to_string(),
    }
}

/// A random UID (anticollision answers a new one every time): 4 bytes
/// starting with 0x08.
fn is_random_uid(uid: &[u8]) -> bool {
    uid.len() == 4 && uid[0] == 0x08
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("OS RNG");
    b
}

impl Worker {
    pub fn new(port: String, rx: Receiver<Cmd>, out: Arc<dyn Fn(Out) + Send + Sync>) -> Self {
        Self {
            port,
            rx,
            out,
            pm3: None,
            vault: None,
            pending: None,
            net: None,
            agent_active: false,
            agent_wanted: Vec::new(),
            agent: Vec::new(),
            agent_failed: Vec::new(),
            agent_error: String::new(),
            clone: None,
            picc_unlocked: None,
            card_id: String::new(),
            view: View {
                state: "noReader",
                ..Default::default()
            },
            header: None,
            ats: Vec::new(),
            misses: 0,
            last_activity: Instant::now(),
            last_activity_wall: std::time::SystemTime::now(),
        }
    }

    fn emit_view(&mut self, v: View) {
        if v != self.view {
            self.view = v.clone();
            (self.out)(Out::View(Box::new(v)));
        }
    }

    fn finished(&self, op: &'static str, r: Result<String, String>) {
        let (ok, message) = match r {
            Ok(m) => (true, m),
            Err(m) => (false, m),
        };
        // "pinRequired" / "passwordRequired" are signals for the pages.
        let message = if message.ends_with("Required") {
            message
        } else {
            tr(&message)
        };
        (self.out)(Out::Finished { op, ok, message });
    }

    pub fn run(mut self) {
        loop {
            match self.rx.recv_timeout(POLL_INTERVAL) {
                Ok(cmd) => {
                    self.last_activity = Instant::now();
                    self.last_activity_wall = std::time::SystemTime::now();
                    (self.out)(Out::Busy(true));
                    self.handle(cmd);
                    (self.out)(Out::Busy(false));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if self.vault.is_some() || self.pending.is_some() {
                        let idle_wall = self.last_activity_wall.elapsed().unwrap_or(Duration::ZERO);
                        // SSH keys in the agent with the card on the reader:
                        // the card is the presence, inactivity in the app
                        // does not lock (the screen lock still does).
                        let agent_in_use = self.agent_active && self.card_here_for_agent();
                        if self.last_activity.elapsed() > IDLE_LOCK && !agent_in_use
                            || idle_wall > IDLE_LOCK && !agent_in_use
                        {
                            self.lock("Locked after inactivity.");
                        } else if screen_locked() {
                            self.lock("Locked because the screen was locked.");
                        }
                    }
                    self.poll();
                    self.watch_network();
                    self.sync_agent();
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn lock(&mut self, why: &str) {
        self.clone = None;
        let was_open = self.vault.take().is_some() | self.pending.take().is_some();
        // Keys out of the agent first; agent mode ends with the vault.
        self.agent_active = false;
        self.agent_wanted.clear();
        self.sync_agent();
        self.agent_failed.clear();
        // Secrets are gone; now the network may come back.
        let net = self.release_network();
        match (was_open, net) {
            (true, None) => self.finished("lock", Ok(why.to_string())),
            (true, Some(Ok(m))) => self.finished("lock", Ok(format!("{} {}", tr(why), tr(&m)))),
            (true, Some(Err(e))) => self.finished("lock", Err(format!("{} {}", tr(why), tr(&e)))),
            (false, Some(r)) => self.finished("network", r),
            (false, None) => {}
        }
        self.header = None;
        let mut v = self.view.clone();
        v.entries_json = "[]".into();
        v.capacity.clear();
        if v.state == "unlocked" {
            v.state = "locked";
        }
        self.net_view(&mut v);
        self.agent_view(&mut v);
        self.clone_view(&mut v);
        self.emit_view(v);
    }

    /// Bring the network back if this app took it down for the vault.
    /// `None` if there was nothing to do.
    fn release_network(&mut self) -> Option<Result<String, String>> {
        let net = self.net.take()?;
        let held = net.switched_off();
        match net.reconnect() {
            Ok(()) if held => Some(Ok("The network is on again.".into())),
            Ok(()) => None,
            Err(e) => Some(Err(format!("Could not switch the network back on: {e}"))),
        }
    }

    fn agent_ids(&self) -> Vec<u32> {
        self.agent.iter().map(|(i, _, _)| *i).collect()
    }

    /// Cloning: look at the card on the reader (the original or a target).
    fn clone_poll(&mut self, uid: &str, fido: bool) {
        let Some(job) = self.clone.as_ref() else {
            return;
        };
        if job.done || job.target.as_ref().is_some_and(|(u, _)| u == uid) {
            if let Some(p) = self.pm3.as_mut() {
                p.drop_field();
            }
            return;
        }
        let json = if uid == job.source_uid {
            format!("{{\"uid\":{},\"state\":\"original\"}}", json_str(uid))
        } else {
            let Some(pm3) = self.pm3.as_mut() else { return };
            let mut d = Desfire::new(&mut *pm3);
            let vault = self.vault.as_ref().expect("cloning needs the open vault");
            let state = match d.card_version() {
                Err(_) => "\"state\":\"notDesfire\"".to_string(),
                Ok(ver) => {
                    let kind = format!("MIFARE DESFire {}", ver.generation());
                    let (key_type, factory) = match d.picc_key_settings() {
                        Ok((_, kt)) => (kt.label(), kt == desfire::picc::PiccKeyType::Tdes),
                        Err(_) => ("?", false),
                    };
                    let head = format!(
                        "\"kind\":{},\"keyType\":{},\"factoryKeyType\":{factory},\"needed\":{}",
                        json_str(&kind),
                        json_str(key_type),
                        vault.clone_needs()
                    );
                    match vault.check_clone_target(&mut d) {
                        Ok(vault::CloneTarget::Ready { free }) => {
                            format!("\"state\":\"ready\",\"free\":{free},{head}")
                        }
                        Ok(vault::CloneTarget::NotEmpty { applications }) => {
                            format!("\"state\":\"notEmpty\",\"applications\":{applications},{head}")
                        }
                        Ok(vault::CloneTarget::Hidden) => format!("\"state\":\"hidden\",{head}"),
                        Ok(vault::CloneTarget::TooSmall { free, .. }) => {
                            format!("\"state\":\"tooSmall\",\"free\":{free},{head}")
                        }
                        Err(_) => return, // read error: try again next poll
                    }
                }
            };
            drop(d);
            pm3.drop_field();
            format!("{{\"uid\":{},{state}}}", json_str(uid))
        };
        let ready = json.contains("\"state\":\"ready\"");
        if let Some(job) = self.clone.as_mut() {
            job.target = Some((uid.to_string(), ready));
        }
        let mut v = self.view.clone();
        v.clone_target_json = json;
        v.fido_key_present = fido;
        self.emit_view(v);
    }

    fn clone_start(&mut self, source_key: Option<Zeroizing<String>>) -> Result<String, String> {
        if self.vault.is_none() {
            return Err("The vault is locked.".into());
        }
        let uid = self.view.card_uid.clone();
        let mut d = self.reconnect()?;
        // A card hiding its settings shows them only with its key; without
        // the key they are not copied, and all that is known is "hidden".
        let (settings, key_type) = match &source_key {
            Some(k) => {
                let key = picc_auth(&mut d, k, "Wrong PICC master key for the original card.")?;
                if !matches!(key, desfire::picc::PiccKey::Aes(_)) {
                    return Err("Only an AES PICC master key is copied; the original still has the factory key type.".into());
                }
                let (ks, kt) = d.picc_key_settings().map_err(|e| e.to_string())?;
                (ks, Some(kt))
            }
            None => match d.picc_key_settings() {
                Ok((ks, kt)) => (ks, Some(kt)),
                Err(e) if desfire::picc::needs_picc_key(&e) => {
                    (desfire::picc::KeySettings::FACTORY.with(0x02, false), None)
                }
                Err(e) => return Err(e.to_string()),
            },
        };
        drop(d);
        // A random UID is 4 bytes starting with 0x08.
        let random_uid = uid.len() == 8 && uid.starts_with("08");
        self.clone = Some(CloneJob {
            source_uid: self.card_id.clone(),
            settings,
            key_type,
            random_uid,
            source_key,
            target: None,
            done: false,
        });
        Ok("Now take the original away and put the new card on the reader.".into())
    }

    fn clone_run(
        &mut self,
        target_key: Option<Zeroizing<String>>,
        random_uid: bool,
    ) -> Result<String, String> {
        let job = self.clone.as_ref().ok_or("Start cloning first.")?;
        let (target_uid, ready) = job
            .target
            .clone()
            .ok_or("Put the new card on the reader.")?;
        if !ready {
            return Err("The card on the reader cannot take the copy.".into());
        }
        let copy_picc = job.source_key.clone();
        let settings = job.settings;
        let card = self
            .pm3
            .as_mut()
            .ok_or("No reader.")?
            .connect()
            .map_err(|e| e.to_string())?;
        if self.identify(&card.uid).as_deref() != Some(target_uid.as_str()) {
            return Err("The card on the reader changed - put the new card on again.".into());
        }
        let pm3 = self.pm3.as_mut().ok_or("No reader.")?;
        let mut d = Desfire::new(&mut *pm3);
        let vault = self.vault.as_ref().ok_or("The vault is locked.")?;
        vault.clone_to(&mut d).map_err(|e| e.to_string())?;
        let mut done = vec!["Vault copied to the new card and verified."];
        if let Some(src) = copy_picc {
            let cur = target_key.ok_or("Enter the current PICC master key of the new card.")?;
            picc_auth(
                &mut d,
                &cur,
                "The vault is on the new card, but its PICC master key was wrong - the card protection was not copied. Change it in the card settings.",
            )?;
            let Some(desfire::picc::PiccKey::Aes(new)) =
                desfire::picc::PiccKey::from_hex(&src, true)
            else {
                return Err("The PICC master key of the original is not valid.".into());
            };
            d.picc_change_master_key(&new, 1)
                .map_err(|e| e.to_string())?;
            let new = desfire::picc::PiccKey::Aes(new);
            d.picc_authenticate(&new).map_err(|_| {
                "The new card does not accept the copied PICC master key - check it!".to_string()
            })?;
            done.push("PICC master key copied and verified.");
            let (now, _) = d.picc_key_settings().map_err(|e| e.to_string())?;
            if now.0 != settings.0 {
                d.picc_authenticate(&new).map_err(|e| e.to_string())?;
                d.picc_change_key_settings(settings)
                    .map_err(|e| e.to_string())?;
                done.push("Card settings copied.");
            }
            if random_uid {
                d.picc_authenticate(&new).map_err(|e| e.to_string())?;
                d.picc_enable_random_uid().map_err(|e| e.to_string())?;
                done.push("Random UID switched on (permanent).");
            }
        }
        drop(d);
        pm3.drop_field();
        if let Some(job) = self.clone.as_mut() {
            job.done = true;
        }
        Ok(done.iter().map(|m| tr(m)).collect::<Vec<_>>().join(" "))
    }

    fn export_backup(&mut self, path: &std::path::Path) -> Result<String, String> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let v = self.vault.as_ref().ok_or("The vault is locked.")?;
        let data = v.backup();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        // An existing file keeps its mode on open: make it private too.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|_| f.write_all(&data))
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(format!("Backup saved: {}", path.display()))
    }

    fn restore_backup(&mut self, path: &std::path::Path, m: Methods) -> Result<String, String> {
        if self.vault.is_some() || self.pending.is_some() {
            return Err("Lock the open vault first.".into());
        }
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let b = vault::Backup::parse(&data).map_err(|e| e.to_string())?;
        let opened = self.prove(&b.header, m)?;
        let v = b.open(opened).map_err(|e| match e {
            vault::Error::NeedSecondMethod => {
                "This vault needs two unlock methods - add a second one.".to_string()
            }
            e => e.to_string(),
        })?;
        let mut d = self.reconnect()?;
        v.clone_to(&mut d).map_err(|e| e.to_string())?;
        drop(d);
        let n = v.entries().len();
        self.vault = Some(v);
        Ok(format!("Vault restored from the backup - {n} entries."))
    }

    /// The clone fields of the view.
    fn clone_view(&self, v: &mut View) {
        match &self.clone {
            None => {
                v.clone_step = "";
                v.clone_target_json.clear();
                v.clone_source_json.clear();
            }
            Some(job) => {
                v.clone_step = if job.done { "done" } else { "waitTarget" };
                let protected = job.key_type != Some(desfire::picc::PiccKeyType::Tdes)
                    || job.settings.0 != desfire::picc::KeySettings::FACTORY.0
                    || job.random_uid;
                v.clone_source_json = format!(
                    "{{\"protected\":{protected},\"keyType\":{},\"settings\":\"{:02X}\",\"randomUid\":{},\"copyPicc\":{}}}",
                    json_str(job.key_type.map_or("unknown", |t| t.label())),
                    job.settings.0,
                    job.random_uid,
                    job.source_key.is_some()
                );
                if job.target.is_none() {
                    v.clone_target_json.clear();
                } else {
                    v.clone_target_json = self.view.clone_target_json.clone();
                }
            }
        }
    }

    /// Publish the open vault (also without the card on the reader, when
    /// the refresh after the command cannot read it).
    fn show_open_vault(&mut self) {
        let mut v = self.view.clone();
        if let Some(vault) = &self.vault {
            v.state = "unlocked";
            v.entries_json = entries_json(vault, &self.agent_wanted, &self.agent_ids());
            v.capacity = capacity(vault);
            v.slots_json = slots_json(vault.header(), Some(vault));
        }
        self.net_view(&mut v);
        self.agent_view(&mut v);
        self.clone_view(&mut v);
        self.emit_view(v);
    }

    /// The card counts as gone for the SSH agent only after
    /// [`AGENT_MISSES`] failed polls in a row (single polls miss now and
    /// then, an implant more often).
    fn card_here_for_agent(&self) -> bool {
        self.pm3.is_some() && self.misses < AGENT_MISSES
    }

    /// Bring the SSH agent in line: the chosen keys of the open vault while
    /// the card is here, none otherwise. Keys about to expire in the agent
    /// (safety lifetime) are added again.
    fn sync_agent(&mut self) {
        let card_here = self.card_here_for_agent();
        if !card_here {
            self.agent_failed.clear();
        }
        let wanted: Vec<u32> = match &self.vault {
            Some(_) if card_here && self.agent_active => self.agent_wanted.clone(),
            _ => Vec::new(),
        };
        let before = (self.agent.len(), self.agent_error.clone());
        // Out: no longer wanted (lock, card away, switched off, removed).
        let mut keep = Vec::new();
        for (id, public, at) in std::mem::take(&mut self.agent) {
            if wanted.contains(&id) {
                keep.push((id, public, at));
            } else if let Err(e) = sshagent::remove(&public) {
                self.agent_error = format!("Could not take the SSH key out of the agent: {e}");
                keep.push((id, public, at));
            }
        }
        self.agent = keep;
        // In: wanted, not there yet (or soon to expire).
        let refresh = sshagent::LIFETIME.saturating_sub(Duration::from_secs(600));
        for id in wanted {
            let loaded = self.agent.iter().position(|(i, _, _)| *i == id);
            if loaded.is_some_and(|i| self.agent[i].2.elapsed() < refresh)
                || self.agent_failed.contains(&id)
            {
                continue;
            }
            match self.agent_add(id) {
                Ok(public) => {
                    if let Some(i) = loaded {
                        self.agent.remove(i);
                    }
                    self.agent.push((id, public, Instant::now()));
                    self.agent_error.clear();
                }
                Err(e) => {
                    self.agent_failed.push(id);
                    self.agent_error = e;
                }
            }
        }
        let after = (self.agent.len(), self.agent_error.clone());
        if before != after || self.view.agent_waiting != self.agent_waiting_count() {
            let mut v = self.view.clone();
            self.agent_view(&mut v);
            self.clone_view(&mut v);
            self.emit_view(v);
        }
    }

    fn agent_waiting_count(&self) -> i32 {
        if self.vault.is_none() || !self.agent_active {
            return 0;
        }
        self.agent_wanted
            .iter()
            .filter(|id| !self.agent.iter().any(|(i, _, _)| i == *id))
            .count() as i32
    }

    /// Agent mode on, or one more key chosen.
    fn agent_choose(&mut self, id: u32, start: bool) -> Result<String, String> {
        let v = self.vault.as_ref().ok_or("The vault is locked.")?;
        let label = v
            .entries()
            .iter()
            .find(|m| m.id == id && m.kind == Kind::SshKey)
            .map(|m| m.label.clone())
            .ok_or("Only SSH keys go into the SSH agent.")?;
        if !start && !self.agent_active {
            return Err("Start the SSH agent from an SSH entry first.".into());
        }
        self.agent_active = true;
        self.agent_failed.retain(|x| *x != id);
        self.agent_error.clear();
        if !self.agent_wanted.contains(&id) {
            self.agent_wanted.push(id);
        }
        self.sync_agent();
        if !self.agent_error.is_empty() {
            return Err(self.agent_error.clone());
        }
        Ok(if self.agent.iter().any(|(i, _, _)| *i == id) {
            format!(
                "SSH key \"{label}\" is in the SSH agent. The vault is locked for reading while the agent runs."
            )
        } else {
            format!("SSH key \"{label}\" goes into the SSH agent once the card is on the reader.")
        })
    }

    /// Put one SSH key entry into the agent; returns its public key.
    fn agent_add(&self, id: u32) -> Result<Vec<u8>, String> {
        let v = self.vault.as_ref().ok_or("The vault is locked.")?;
        let label = v
            .entries()
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.label.clone())
            .unwrap_or_default();
        match sshagent::agent_kind() {
            Ok(sshagent::AgentKind::GpgAgent) => {
                return Err("The SSH agent is gpg-agent, which stores added keys on disk. Use ssh-agent for keys from the vault.".into());
            }
            Ok(sshagent::AgentKind::InMemory) => {}
            Err(e) => return Err(e.to_string()),
        }
        let secret = v.reveal(id).ok_or("entry unreadable")?;
        let text = Zeroizing::new(String::from_utf8_lossy(&secret).into_owned());
        let info = vault::entry::ssh_key_info(&text).map_err(|e| e.to_string())?;
        sshagent::add(&text, &info.public)
            .map_err(|e| format!("SSH key \"{label}\" not in the agent: {e}"))?;
        Ok(info.public)
    }

    /// The SSH agent fields of the view.
    fn agent_view(&self, v: &mut View) {
        if let Some(vault) = &self.vault {
            v.entries_json = entries_json(vault, &self.agent_wanted, &self.agent_ids());
        }
        v.agent_active = self.agent_active && self.vault.is_some();
        v.agent_loaded = self.agent.len() as i32;
        v.agent_waiting = self.agent_waiting_count();
        v.agent_error = tr(&self.agent_error);
    }

    /// The network fields of the view.
    fn net_view(&self, v: &mut View) {
        v.offline_mode = self
            .vault
            .as_ref()
            .or(self.pending.as_ref())
            .is_some_and(Vault::offline);
        v.network_off = self
            .net
            .as_ref()
            .is_some_and(netguard::Offline::switched_off);
        v.network_back = v.network_off && self.view.network_back;
        if self.pending.is_none() {
            v.offline_step = "";
            v.offline_error.clear();
        } else {
            v.offline_step = if self.view.offline_step.is_empty() {
                "confirm"
            } else {
                self.view.offline_step
            };
            v.offline_error = self.view.offline_error.clone();
        }
    }

    /// While the network is down for the open vault: notice when something
    /// routes to the internet again (switched back on by hand, or an
    /// interface NetworkManager does not manage).
    fn watch_network(&mut self) {
        if self.vault.is_none()
            || !self
                .net
                .as_ref()
                .is_some_and(netguard::Offline::switched_off)
        {
            return;
        }
        let back = !netguard::online_interfaces().is_empty();
        if back != self.view.network_back {
            let mut v = self.view.clone();
            v.network_back = back;
            self.emit_view(v);
        }
    }

    /// Take the network down for the pending vault, then open it.
    fn confirm_offline(&mut self) -> Result<String, String> {
        if self.pending.is_none() {
            return Err("The vault is locked.".into());
        }
        let r = match self.net.take().map_or_else(netguard::disconnect, Ok) {
            Ok(net) => {
                let held = net.switched_off();
                self.net = Some(net);
                match netguard::wait_offline(NETWORK_OFF_WAIT) {
                    Ok(()) if held => {
                        Ok("The network is off until you lock the vault.".to_string())
                    }
                    Ok(()) => Ok("The network was already off; it stays off.".to_string()),
                    Err(left) => Err(format!(
                        "Still connected to the internet through: {}",
                        left.join(", ")
                    )),
                }
            }
            Err(e) => Err(e.to_string()),
        };
        match r {
            Ok(m) => {
                self.vault = self.pending.take();
                let mut v = self.view.clone();
                v.network_back = false;
                self.view = v;
                Ok(m)
            }
            Err(e) => {
                let mut v = self.view.clone();
                v.offline_step = "failed";
                v.offline_error = tr(&e);
                self.emit_view(v);
                Err(e)
            }
        }
    }

    /// Look for the reader, the card and USB security keys.
    ///
    /// An unlocked vault stays open when the card or the reader goes away:
    /// the card is only needed to read or write, and those wait for it
    /// ([`Worker::reconnect`]). The vault locks on "Lock", after inactivity,
    /// when the screen locks, and when a different card is put on.
    fn poll(&mut self) {
        let fido = !fido2::hid::list().is_empty();
        if self.pm3.is_none() {
            match Proxmark3::open(&self.port) {
                Ok(p) => self.pm3 = Some(p),
                Err(_) => {
                    if self.vault.is_some() {
                        self.card_gone(fido);
                    } else {
                        // No card in the view any more: the next one is new.
                        self.card_id.clear();
                        let v = View {
                            state: "noReader",
                            fido_key_present: fido,
                            ..Default::default()
                        };
                        self.emit_view(v);
                    }
                    return;
                }
            }
        }
        let pm3 = self.pm3.as_mut().expect("opened above");
        // One short anticollision every ~2 s: the HF field is on for a few
        // milliseconds only. The Proxmark3 draws a lot of current with the
        // field on; continuous polling made a USB-C port of the Mac shut down.
        let card = match pm3.connect_attempts(1) {
            Ok(c) => c,
            Err(desfire::TransportError::Reader(_)) => {
                // USB gone or protocol broken: reopen next time.
                self.pm3 = None;
                return;
            }
            Err(_) => {
                pm3.drop_field();
                self.misses += 1;
                // Single attempts miss now and then: count the card as gone
                // only after 3 misses in a row.
                if self.misses >= 3 {
                    self.picc_unlocked = None;
                    if self.vault.is_some() {
                        self.card_gone(fido);
                    } else {
                        // No card in the view any more: the next one is new.
                        self.card_id.clear();
                        let v = View {
                            state: "noCard",
                            fido_key_present: fido,
                            ..Default::default()
                        };
                        self.emit_view(v);
                    }
                }
                return;
            }
        };
        self.misses = 0;
        self.ats = card.ats.clone();
        let uid = hex_upper(&card.uid);
        let Some(id) = self.identify(&card.uid) else {
            // Random UID and its vault ID not readable right now: decide
            // at the next poll.
            if let Some(p) = self.pm3.as_mut() {
                p.drop_field();
            }
            return;
        };
        if self.clone.is_some() && self.vault.is_some() {
            self.clone_poll(&id, fido);
            return;
        }
        if id != self.card_id {
            // A different card: forget everything about the previous one,
            // so nothing can be written to the wrong card.
            self.picc_unlocked = None;
            self.lock("Card changed - vault locked.");
            self.refresh(&uid, &id, fido);
        } else {
            let mut v = self.view.clone();
            v.fido_key_present = fido;
            v.card_present = true;
            self.emit_view(v);
            if let Some(p) = self.pm3.as_mut() {
                p.drop_field();
            }
        }
    }

    /// The card (or the reader) is away while the vault is open: keep it
    /// open, only show that the card is missing.
    fn card_gone(&mut self, fido: bool) {
        let mut v = self.view.clone();
        v.card_present = false;
        v.fido_key_present = fido;
        self.emit_view(v);
    }

    /// Re-read the card (version, vault header) and publish the view.
    fn refresh(&mut self, uid: &str, id: &str, fido: bool) {
        // The same card keeps the UID shown, also when it answers with a new
        // random one at every contact (else every refresh would look like a
        // new card to the pages).
        let shown = if id == self.card_id && !self.view.card_uid.is_empty() {
            self.view.card_uid.clone()
        } else {
            uid.to_string()
        };
        self.card_id = id.to_string();
        let Some(pm3) = self.pm3.as_mut() else { return };
        let mut d = Desfire::new(&mut *pm3);
        let mut v = View {
            card_uid: shown,
            fido_key_present: fido,
            card_present: true,
            ..Default::default()
        };
        let version = match d.card_version() {
            Ok(ver) => ver,
            Err(_) => {
                v.state = "notDesfire";
                drop(d);
                pm3.drop_field();
                self.emit_view(v);
                return;
            }
        };
        v.card_kind = format!("MIFARE DESFire {}", version.generation());
        v.security_notes = version
            .security_notes()
            .iter()
            .map(|n| tr(n))
            .collect::<Vec<_>>()
            .join("\n");
        match vault::probe(&mut d) {
            Ok(CardState::Empty { free }) => {
                v.state = "empty";
                v.capacity = tr(&format!("{free} bytes free on the card"));
                self.header = None;
            }
            // The open vault's own card cannot be "unfinished": a header
            // that cannot be read now is a read error - keep the view and
            // look again at the next poll.
            Ok(CardState::Unfinished) if self.vault.is_some() => {
                drop(d);
                pm3.drop_field();
                return;
            }
            Ok(CardState::Unfinished) => {
                v.state = "unfinished";
                self.header = None;
            }
            Ok(CardState::Vault(h)) => {
                v.state = if self.vault.is_some() {
                    "unlocked"
                } else {
                    "locked"
                };
                v.unlock_methods = methods(&h);
                v.two_factor = h.threshold == 2;
                v.slots_json = slots_json(&h, self.vault.as_ref());
                self.header = Some(h);
            }
            Err(_) => v.state = "notDesfire",
        }
        if let Some(vault) = &self.vault {
            v.capacity = capacity(vault);
        }
        drop(d);
        pm3.drop_field();
        // The entries (with their SSH agent state) come from agent_view.
        self.net_view(&mut v);
        self.agent_view(&mut v);
        self.clone_view(&mut v);
        self.emit_view(v);
    }

    /// What identifies the card just connected (`uid` from anticollision):
    /// the UID itself, or - for a card with random UIDs, which answers every
    /// contact with a new one - "random:" and the ID of its vault (public
    /// header, no key needed), "random:-" without a vault. `None` if that
    /// cannot be read right now.
    fn identify(&mut self, uid: &[u8]) -> Option<String> {
        if !is_random_uid(uid) {
            return Some(hex_upper(uid));
        }
        let pm3 = self.pm3.as_mut()?;
        let mut d = Desfire::new(&mut *pm3);
        match vault::vault_id(&mut d) {
            Ok(Some(id)) => Some(format!("random:{}", hex_upper(&id))),
            Ok(None) => Some("random:-".into()),
            Err(_) => None,
        }
    }

    /// Connect to the card for a read or write. If it is not there, ask
    /// for it and keep trying for [`CARD_WAIT`]; with an open vault only its
    /// own card is accepted.
    fn reconnect(&mut self) -> Result<Desfire<&mut Proxmark3>, String> {
        let start = Instant::now();
        let mut asked = false;
        let want = self.vault.as_ref().map(|_| self.card_id.clone());
        let result = loop {
            if self.pm3.is_none() {
                self.pm3 = Proxmark3::open(&self.port).ok();
            }
            let connected = match self.pm3.as_mut().map(|p| p.connect()) {
                Some(Ok(card)) => Some(card.uid),
                Some(Err(desfire::TransportError::Reader(_))) => {
                    self.pm3 = None;
                    None
                }
                _ => None,
            };
            if let Some(uid) = connected {
                match (&want, self.identify(&uid)) {
                    (None, _) => break Ok(()),
                    (Some(w), Some(id)) if *w == id => break Ok(()),
                    (Some(_), Some(_)) => {
                        break Err(
                            "This is a different card - put the card of this vault on the reader."
                                .to_string(),
                        );
                    }
                    // Random UID, vault ID not readable now: try again.
                    (Some(_), None) => {}
                }
            }
            if start.elapsed() > CARD_WAIT {
                break Err(if self.pm3.is_none() {
                    "No reader.".to_string()
                } else {
                    "Place the card on the reader.".to_string()
                });
            }
            if !asked {
                asked = true;
                (self.out)(Out::WaitingForCard(true));
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        if asked {
            (self.out)(Out::WaitingForCard(false));
        }
        result?;
        let mut v = self.view.clone();
        v.card_present = true;
        self.emit_view(v);
        Ok(Desfire::new(self.pm3.as_mut().expect("connected above")))
    }

    fn handle(&mut self, cmd: Cmd) {
        // SSH agent mode: the vault is locked for reading and changing; only
        // the agent commands, locking and the read-only card info go through
        // (the UI hides the rest; this is the second line of defence).
        if self.agent_active
            && !matches!(
                cmd,
                Cmd::Lock
                    | Cmd::AgentStart(_)
                    | Cmd::AgentAdd(_)
                    | Cmd::AgentRemove(_)
                    | Cmd::AgentStop
                    | Cmd::CardInfo
                    | Cmd::PiccLock
            )
        {
            self.finished(
                "agent",
                Err("The SSH agent is running: the vault is locked for reading. End the SSH agent first.".into()),
            );
            return;
        }
        let cmd_start = match &cmd {
            Cmd::AgentStart(_) => Some(true),
            Cmd::AgentAdd(_) => Some(false),
            _ => None,
        };
        match cmd {
            Cmd::Lock => self.lock("Vault locked."),
            Cmd::ConfirmOffline => {
                let r = self.confirm_offline();
                // A failure is shown in the dialog, not in the banner.
                if r.is_ok() {
                    self.show_open_vault();
                    self.finished("offline", r);
                }
            }
            Cmd::OpenWithNetwork => {
                let r = match self.pending.take() {
                    Some(v) => {
                        self.vault = Some(v);
                        let held = self
                            .net
                            .as_ref()
                            .is_some_and(netguard::Offline::switched_off);
                        Ok(if held {
                            "Opened. The network is switched off, but something may still be connected."
                        } else {
                            "Opened with the network on."
                        }
                        .to_string())
                    }
                    None => Err("The vault is locked.".into()),
                };
                self.show_open_vault();
                self.finished("offline", r);
            }
            Cmd::AgentStart(id) | Cmd::AgentAdd(id) => {
                let start = matches!(cmd_start, Some(true));
                let r = self.agent_choose(id, start);
                self.show_open_vault();
                self.finished("agent", r);
            }
            Cmd::AgentRemove(id) => {
                self.agent_wanted.retain(|x| *x != id);
                self.agent_failed.retain(|x| *x != id);
                self.sync_agent();
                self.show_open_vault();
                self.finished("agent", Ok("SSH key taken out of the agent.".into()));
            }
            Cmd::AgentStop => self.lock("SSH agent ended - vault locked."),
            Cmd::SetOffline(on) => {
                let before = self.vault.as_ref().is_some_and(Vault::offline);
                let r = self.with_vault(|v, d| {
                    v.set_offline(on).map_err(|e| e.to_string())?;
                    v.save(d).map_err(|e| e.to_string())?;
                    Ok(if on {
                        "Saved. From the next unlock, the network is switched off while this vault is open."
                    } else {
                        "Saved. The network stays on when this vault is open."
                    }
                    .to_string())
                });
                if r.is_err() {
                    // Not saved: the card still has the old setting.
                    if let Some(v) = self.vault.as_mut() {
                        let _ = v.set_offline(before);
                    }
                }
                self.finished("offline", r);
            }
            Cmd::Unlock(m) => {
                let r = self.unlock(m);
                self.finished("unlock", r);
            }
            Cmd::Create(o) => {
                let r = self.create(o);
                self.finished("create", r);
            }
            Cmd::Add {
                kind,
                label,
                secret,
            } => {
                let r = self.with_vault(|v, d| {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |t| t.as_secs());
                    let id = v
                        .add(kind, &label, &secret, now)
                        .map_err(|e| e.to_string())?;
                    if let Err(e) = v.save(d) {
                        v.remove(id);
                        return Err(e.to_string());
                    }
                    Ok(format!("Saved \"{label}\" and verified it on the card."))
                });
                self.finished("add", r);
            }
            Cmd::RenameEntry(id, label) => {
                let r = self.with_vault(|v, d| {
                    let old = v
                        .entries()
                        .iter()
                        .find(|m| m.id == id)
                        .map(|m| m.label.clone())
                        .ok_or("No entry with this id.")?;
                    v.rename(id, &label).map_err(|e| e.to_string())?;
                    if let Err(e) = v.save(d) {
                        let _ = v.rename(id, &old);
                        return Err(e.to_string());
                    }
                    Ok("Entry renamed and saved.".to_string())
                });
                self.show_open_vault();
                self.finished("rename", r);
            }
            Cmd::Remove(id) => {
                let r = self.with_vault(|v, d| {
                    if !v.remove(id) {
                        return Err("No such entry.".into());
                    }
                    v.save(d).map_err(|e| e.to_string())?;
                    Ok("Entry removed.".into())
                });
                self.finished("remove", r);
            }
            Cmd::Copy(id) => match &self.vault {
                Some(v) => {
                    let Some(m) = v.entries().iter().find(|m| m.id == id).cloned() else {
                        return self.finished("copy", Err("No such entry.".into()));
                    };
                    if matches!(m.kind, Kind::Bip39 | Kind::SshKey) {
                        return self.finished(
                            "copy",
                            Err("Seeds and SSH keys are not copied to the clipboard.".into()),
                        );
                    }
                    let Some(secret) = v.reveal(id) else {
                        return self.finished("copy", Err("Entry unreadable.".into()));
                    };
                    let text = Zeroizing::new(String::from_utf8_lossy(&secret).into_owned());
                    (self.out)(Out::Copy {
                        label: m.label.clone(),
                        text,
                    });
                }
                None => self.finished("copy", Err("The vault is locked.".into())),
            },
            Cmd::Reveal(id) => match &self.vault {
                Some(v) => {
                    let Some(m) = v.entries().iter().find(|m| m.id == id).cloned() else {
                        return self.finished("reveal", Err("No such entry.".into()));
                    };
                    let Some(secret) = v.reveal(id) else {
                        return self.finished("reveal", Err("Entry unreadable.".into()));
                    };
                    let text = match m.kind {
                        Kind::Bip39 => match vault::entry::bip39_words_of(&secret) {
                            Ok(w) => Zeroizing::new(w.join(" ")),
                            Err(e) => return self.finished("reveal", Err(e.to_string())),
                        },
                        _ => Zeroizing::new(String::from_utf8_lossy(&secret).into_owned()),
                    };
                    (self.out)(Out::Revealed {
                        id,
                        kind: kind_name(m.kind),
                        text,
                    });
                }
                None => self.finished("reveal", Err("The vault is locked.".into())),
            },
            Cmd::CloneStart { source_key } => {
                let r = self.clone_start(source_key);
                self.finished("clone", r);
            }
            Cmd::CloneRun {
                target_key,
                random_uid,
            } => {
                let r = self.clone_run(target_key, random_uid);
                self.finished("clone", r);
            }
            Cmd::ExportBackup(path) => {
                let r = self.export_backup(&path);
                self.finished("backup", r);
            }
            Cmd::RestoreBackup { path, methods } => {
                let r = self.restore_backup(&path, methods);
                self.finished("restore", r);
            }
            Cmd::CloneFinish => {
                self.clone = None;
                // Back to normal: a card other than the vault's locks it at
                // the next poll, as always.
            }
            Cmd::CardInfo => {
                let r = self.card_info(None);
                match r {
                    Ok(json) => (self.out)(Out::CardInfo(json)),
                    Err(e) => self.finished("info", Err(e)),
                }
            }
            Cmd::PiccUnlock { current } => {
                let r = self.card_info(Some(&current));
                match r {
                    Ok(json) => {
                        self.picc_unlocked = Some((self.card_id.clone(), current));
                        (self.out)(Out::CardInfo(
                            json.replace("\"unlocked\":false", "\"unlocked\":true"),
                        ));
                        self.finished("piccUnlock", Ok("Card settings unlocked.".into()));
                    }
                    Err(e) => self.finished("piccUnlock", Err(e)),
                }
            }
            Cmd::PiccLock => self.picc_unlocked = None,
            Cmd::PiccChangeKey { current, new } => {
                let next = new.clone();
                let r = self.picc(&current, |d| {
                    let Some(desfire::picc::PiccKey::Aes(k)) =
                        desfire::picc::PiccKey::from_hex(&new, true)
                    else {
                        return Err("The new key must be 32 hex digits.".into());
                    };
                    d.picc_change_master_key(&k, 1).map_err(|e| e.to_string())?;
                    d.picc_authenticate(&desfire::picc::PiccKey::Aes(k))
                        .map_err(|_| {
                            "The card does not accept the new key - check it!".to_string()
                        })?;
                    Ok("PICC master key changed to AES-128 and verified.".into())
                });
                if r.is_ok() {
                    // Stays unlocked - with the new key.
                    self.picc_unlocked = Some((self.card_id.clone(), next));
                }
                self.finished("picc", r);
            }
            Cmd::PiccSettings {
                current,
                hide_directory,
                free_create,
            } => {
                let r = self.picc(&current, |d| {
                    let (ks, _) = d.picc_key_settings().map_err(|e| e.to_string())?;
                    if !ks.changeable() {
                        return Err("The card settings are frozen.".into());
                    }
                    let new = ks.with(0x02, !hide_directory).with(0x04, free_create);
                    d.picc_change_key_settings(new).map_err(|e| e.to_string())?;
                    Ok("Card settings changed.".into())
                });
                self.finished("picc", r);
            }
            Cmd::PiccRandomUid { current } => {
                let r = self.picc(&current, |d| {
                    d.picc_enable_random_uid().map_err(|e| e.to_string())?;
                    Ok("Random UID enabled (permanent).".into())
                });
                if r.is_ok() {
                    // From now on the card shows a new UID at every contact:
                    // recognise it by its vault ID, not as a new card.
                    if let Some(card) = self.pm3.as_mut().and_then(|p| p.connect().ok()) {
                        if let Some(id) = self.identify(&card.uid) {
                            if let Some((u, _)) = self.picc_unlocked.as_mut() {
                                if *u == self.card_id {
                                    *u = id.clone();
                                }
                            }
                            self.view.card_uid = hex_upper(&card.uid);
                            self.card_id = id;
                        }
                    }
                }
                self.finished("picc", r);
            }
            Cmd::PiccFormat { current } => {
                self.vault = None;
                let r = self.picc(&current, |d| {
                    d.format_picc().map_err(|e| e.to_string())?;
                    Ok("Card formatted.".into())
                });
                self.finished("picc", r);
            }
            Cmd::SetPassword(pw) => {
                let r = self.set_password(&pw);
                self.finished("slots", r);
            }
            Cmd::AddRecovery(rk) => {
                let r = self.with_vault(|v, d| {
                    if v.header()
                        .slots
                        .iter()
                        .any(|s| matches!(s.kind, SlotKind::Recovery { .. }))
                    {
                        return Err("This vault already has a recovery key.".into());
                    }
                    v.change_slots(d, |v| {
                        v.add_slot(
                            SlotKind::Recovery { salt: random16() },
                            &Factor::Recovery(&rk),
                        )
                    })
                    .map_err(|e| e.to_string())?;
                    Ok("Recovery key added and verified on the card.".into())
                });
                self.finished("recovery", r);
            }
            Cmd::AddFido2 {
                pin_on_unlock,
                pin,
                name,
            } => {
                let r = match self.vault {
                    None => Err("The vault is locked.".into()),
                    Some(_) => self
                        .register_key(pin_on_unlock, pin.as_deref().map(|p| p.as_str()), None)
                        .and_then(|slot| {
                            self.with_vault(|v, d| {
                                v.change_slots(d, |v| {
                                    v.add_slot(slot.kind.clone(), &slot.factor())?;
                                    let i = v.header().slots.len() - 1;
                                    v.set_slot_name(i, &name)
                                })
                                .map_err(|e| e.to_string())?;
                                Ok("Security key added and verified on the card.".into())
                            })
                        }),
                };
                self.finished("slots", r);
            }
            Cmd::RegisterInAdvance {
                name,
                pin_on_unlock,
                pin,
            } => {
                let r = self.register_in_advance(
                    &name,
                    pin_on_unlock,
                    pin.as_deref().map(|p| p.as_str()),
                );
                self.finished("registerKey", r);
            }
            Cmd::AddRegistered(name) => {
                let r = match vault::fido::list_registered()
                    .into_iter()
                    .find(|k| k.name == name)
                {
                    None => Err("This registered key is gone (its file was removed).".into()),
                    Some(key) => key.slot().map_err(|e| e.to_string()).and_then(|(kind, kek)| {
                        self.with_vault(|v, d| {
                            v.change_slots(d, |v| {
                                v.add_slot(kind.clone(), &vault::Factor::Kek(&kek))?;
                                let i = v.header().slots.len() - 1;
                                v.set_slot_name(i, &key.name)
                            })
                            .map_err(|e| e.to_string())?;
                            Ok(format!(
                                "\u{201c}{}\u{201d} added without the key. Try it at the vault once when you have it at hand.",
                                key.name
                            ))
                        })
                    }),
                };
                self.finished("slots", r);
            }
            Cmd::SetKeyPin { index, on, pin } => {
                let r = self.set_key_pin(index, on, pin.as_deref().map(|p| p.as_str()));
                self.finished("slots", r);
            }
            Cmd::RenameSlot(index, name) => {
                let r = self.with_vault(|v, d| {
                    v.change_slots(d, |v| v.set_slot_name(index, &name))
                        .map_err(|e| e.to_string())?;
                    Ok("Name saved.".into())
                });
                self.finished("slots", r);
            }
            Cmd::IdentifyKey { pin } => {
                let r = self.identify_key(pin);
                self.finished("identify", r);
            }
            Cmd::RemoveSlot(index) => {
                let r = self.with_vault(|v, d| {
                    let label = v
                        .header()
                        .slots
                        .get(index)
                        .map(|s| s.kind.label())
                        .ok_or("No such unlock method.")?;
                    v.change_slots(d, |v| v.remove_slot(index))
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Removed the {label}. It no longer opens the vault."
                    ))
                });
                self.finished("slots", r);
            }
            Cmd::SetTwoFactor { on, methods } => {
                let r = self.set_two_factor(on, methods);
                self.finished("slots", r);
            }
            Cmd::Wipe => {
                let r = match self.vault.take() {
                    Some(v) => match self.reconnect() {
                        Ok(mut d) => v
                            .wipe(&mut d)
                            .map(|_| "Vault wiped.".to_string())
                            .map_err(|e| e.to_string()),
                        Err(e) => {
                            self.vault = Some(v);
                            Err(e)
                        }
                    },
                    None => Err("The vault is locked.".into()),
                };
                self.finished("wipe", r);
            }
        }
        // SSH agent in line with the vault after every command.
        self.sync_agent();
        // Wiped or formatted: no vault open any more.
        if self.vault.is_none() && self.pending.is_none() && self.net.is_some() {
            if let Some(r) = self.release_network() {
                self.finished("network", r);
            }
            let mut v = self.view.clone();
            self.net_view(&mut v);
            self.agent_view(&mut v);
            self.clone_view(&mut v);
            self.emit_view(v);
        }
        // Refresh the view after every command - only from the card the
        // view is about (while cloning, the new card may be on the reader).
        let fido = self.view.fido_key_present;
        if self.clone.is_some() {
            let mut v = self.view.clone();
            self.clone_view(&mut v);
            self.emit_view(v);
        } else if !self.card_id.is_empty() {
            if let Some(card) = self.pm3.as_mut().and_then(|p| p.connect().ok()) {
                if let Some(id) = self.identify(&card.uid) {
                    if id == self.card_id {
                        self.refresh(&hex_upper(&card.uid), &id, fido);
                    }
                }
            }
        }
    }

    /// Authenticate at card level with the typed key, then run `f`.
    fn picc(
        &mut self,
        current: &str,
        f: impl FnOnce(&mut Desfire<&mut Proxmark3>) -> Result<String, String>,
    ) -> Result<String, String> {
        // Empty: the key the card settings were unlocked with.
        let key = if current.is_empty() {
            match &self.picc_unlocked {
                Some((id, k)) if *id == self.card_id => k.clone(),
                _ => return Err("Unlock the card settings with the PICC master key first.".into()),
            }
        } else {
            Zeroizing::new(current.to_string())
        };
        // Authenticating is retried after radio glitches (a wrong key is
        // not); what `f` changes on the card is never repeated blindly.
        let mut tries = 0;
        let mut d = loop {
            let mut d = self.reconnect()?;
            match d.picc_authenticate_hex(&key) {
                Ok(_) => break d,
                Err(e) if e.is_glitch() && tries < 3 => {
                    tries += 1;
                    drop(d);
                    std::thread::sleep(std::time::Duration::from_millis(200 * tries));
                }
                Err(e) => return Err(picc_error(e, "Wrong PICC master key.")),
            }
        };
        f(&mut d)
    }

    /// Card information; with `key` (the PICC master key, hex) - or the key
    /// the card settings were unlocked with - also the settings and
    /// applications of a card that hides them.
    fn card_info(&mut self, key: Option<&str>) -> Result<String, String> {
        let stored = match &self.picc_unlocked {
            Some((id, k)) if key.is_none() && *id == self.card_id => Some(k.clone()),
            _ => None,
        };
        if let Some(k) = stored {
            match self.card_info_report(Some(&k)) {
                Ok(json) => return Ok(json.replace("\"unlocked\":false", "\"unlocked\":true")),
                // Key no longer valid (changed elsewhere): locked again.
                Err(_) => self.picc_unlocked = None,
            }
        }
        self.card_info_report(key)
    }

    fn card_info_report(&mut self, key: Option<&str>) -> Result<String, String> {
        let uid_hex = self.view.card_uid.clone();
        let uid: Vec<u8> = (0..uid_hex.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&uid_hex[i..i + 2], 16).ok())
            .collect();
        let ats = self.ats.clone();
        // Read-only: retried after radio glitches (a wrong key is not).
        let mut tries = 0;
        let r = loop {
            let mut d = self.reconnect()?;
            let r = match key {
                None => d.card_report(&uid),
                Some(k) => d.card_report_with_key(&uid, k),
            };
            match r {
                Err(e) if e.is_glitch() && tries < 3 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(200 * tries));
                }
                r => break r.map_err(|e| picc_error(e, "Wrong PICC master key."))?,
            }
        };
        Ok(report_json(&r, &uid, &ats))
    }

    fn with_vault(
        &mut self,
        f: impl FnOnce(&mut Vault, &mut Desfire<&mut Proxmark3>) -> Result<String, String>,
    ) -> Result<String, String> {
        let mut v = self.vault.take().ok_or("The vault is locked.")?;
        let r = match self.reconnect() {
            Ok(mut d) => f(&mut v, &mut d),
            Err(e) => Err(e),
        };
        self.vault = Some(v);
        r
    }

    fn unlock_with(
        &mut self,
        f: impl FnOnce(&mut Desfire<&mut Proxmark3>, vault::Header) -> Result<Vault, String>,
    ) -> Result<String, String> {
        let mut d = self.reconnect()?;
        let h = match vault::probe(&mut d).map_err(|e| e.to_string())? {
            CardState::Vault(h) => h,
            _ => return Err("No vault on this card.".into()),
        };
        let v = f(&mut d, h)?;
        let n = v.entries().len();
        if v.offline() {
            // Nothing is shown until the network is down (or the user
            // chose to open anyway): the dialog asks first.
            self.pending = Some(v);
            let mut view = self.view.clone();
            view.offline_step = "confirm";
            view.offline_error.clear();
            self.emit_view(view);
            return Ok(String::new());
        }
        self.vault = Some(v);
        Ok(format!("Unlocked - {n} entries."))
    }

    fn touch_cb(&self) -> impl FnMut() + 'static {
        let out = Arc::clone(&self.out);
        move || out(Out::TouchNeeded)
    }

    fn usb_key(&self) -> Result<fido2::Client<fido2::hid::Hid>, String> {
        let keys = fido2::hid::list();
        if keys.is_empty() {
            return Err("Plug in your security key (USB).".into());
        }
        if keys.len() > 1 {
            return Err("More than one security key is plugged in - leave only one.".into());
        }
        let mut c = fido2::Client::usb().map_err(|e| e.to_string())?;
        if !c.info().supports_hmac_secret() {
            return Err("This security key does not support hmac-secret.".into());
        }
        c.on_touch_needed(self.touch_cb());
        Ok(c)
    }

    /// Switch "PIN on every unlock" for security key slot `index`: the
    /// key answers with its other secret, the slot is written anew (name
    /// and position stay).
    fn set_key_pin(&mut self, index: usize, on: bool, pin: Option<&str>) -> Result<String, String> {
        let header = self
            .vault
            .as_ref()
            .ok_or("The vault is locked.")?
            .header()
            .clone();
        let mut c = self.usb_key()?;
        let token = if on {
            let pin = pin.ok_or("pinRequired")?;
            Some(c.pin_token(pin).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let slot = match vault::fido::set_pin_required(&mut c, &header, index, on, token.as_ref()) {
            Ok(s) => s,
            Err(vault::Error::Fido(fido2::Error::NoCredential)) => {
                return Err("The plugged-in key is not the key of this entry.".into());
            }
            Err(e) => return Err(e.to_string()),
        };
        drop(c);
        self.with_vault(|v, d| {
            v.change_slots(d, |v| {
                v.replace_slot(index, slot.kind.clone(), &slot.factor())
            })
            .map_err(|e| e.to_string())?;
            Ok(if on {
                "PIN on every unlock is on for this key."
            } else {
                "This key opens the vault with a touch, without its PIN."
            }
            .to_string())
        })
    }

    /// Check every presented method against the vault's slots.
    fn prove(&self, header: &vault::Header, m: Methods) -> Result<Vec<vault::Opened>, String> {
        let mut opened: Vec<vault::Opened> = Vec::new();
        let mut password_used_by_key = false;
        if m.use_key {
            let mut c = self.usb_key()?;
            let token = match &m.pin {
                Some(pin) => Some(c.pin_token(pin).map_err(|e| e.to_string())?),
                None => None,
            };
            let (i, secret) = match vault::fido::find_key(&mut c, header, token.as_ref()) {
                Ok(x) => x,
                Err(vault::Error::Fido(fido2::Error::PinRequired)) => {
                    return Err("pinRequired".into());
                }
                Err(vault::Error::Fido(fido2::Error::NoCredential)) => {
                    return Err("This security key is not registered for this vault.".into());
                }
                Err(e) => return Err(e.to_string()),
            };
            let legacy_pw = matches!(
                header.slots[i].kind,
                SlotKind::Fido2 {
                    password: Some(_),
                    ..
                }
            );
            let pw = if legacy_pw {
                password_used_by_key = true;
                Some(m.password.as_ref().ok_or("passwordRequired")?)
            } else {
                None
            };
            opened.push(
                header
                    .open_slot_full(
                        i,
                        &Factor::Fido2 {
                            hmac_secret: &secret[..],
                            password: pw.map(|p| p.as_bytes()),
                        },
                    )
                    .map_err(|e| e.to_string())?,
            );
        }
        if let Some(pw) = &m.password {
            let has_pw_slot = header
                .slots
                .iter()
                .any(|s| matches!(s.kind, SlotKind::Password { .. }));
            if has_pw_slot {
                match header.find_slot(&Factor::Password(pw.as_bytes())) {
                    Ok(o) => opened.push(o),
                    Err(_) if password_used_by_key => {}
                    Err(vault::Error::WrongFactor) => return Err("Wrong password.".into()),
                    Err(e) => return Err(e.to_string()),
                }
            } else if !password_used_by_key {
                return Err("This vault has no password.".into());
            }
        }
        if let Some(text) = &m.recovery {
            let rk = RecoveryKey::parse(text).map_err(|e| e.to_string())?;
            match header.find_slot(&Factor::Recovery(&rk)) {
                Ok(o) => opened.push(o),
                Err(vault::Error::WrongFactor) => return Err("Wrong recovery key.".into()),
                Err(e) => return Err(e.to_string()),
            }
        }
        if opened.is_empty() {
            return Err("Enter a password, use your security key or the recovery key.".into());
        }
        Ok(opened)
    }

    /// Which slot the plugged-in key opens; the answer names it.
    fn identify_key(&mut self, pin: Option<Zeroizing<String>>) -> Result<String, String> {
        let header = self.header.clone().ok_or("No vault on this card.")?;
        let mut c = self.usb_key()?;
        let token = match &pin {
            Some(p) => Some(c.pin_token(p).map_err(|e| e.to_string())?),
            None => None,
        };
        match vault::fido::find_key(&mut c, &header, token.as_ref()) {
            Ok((i, _)) => {
                (self.out)(Out::KeyIdentified(i as i32));
                let n = header.slots[..=i]
                    .iter()
                    .filter(|s| matches!(s.kind, SlotKind::Fido2 { .. }))
                    .count();
                let name = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.name_for(&header.slots[i].kind))
                    .map(|n| format!("\u{201c}{n}\u{201d}"))
                    .unwrap_or_else(|| format!("security key {n}"));
                Ok(format!("This key is {name} (unlock method {}).", i + 1))
            }
            Err(vault::Error::Fido(fido2::Error::PinRequired)) => Err("pinRequired".into()),
            Err(vault::Error::Fido(fido2::Error::NoCredential)) => {
                Err("This security key is not registered for this vault.".into())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn unlock(&mut self, m: Methods) -> Result<String, String> {
        let header = self.header.clone().ok_or("No vault on this card.")?;
        let opened = self.prove(&header, m)?;
        self.unlock_with(|d, h| match vault::unlock_opened(d, h, opened) {
            Ok(v) => Ok(v),
            Err(vault::Error::NeedSecondMethod) => {
                Err("This vault needs two unlock methods - add a second one.".into())
            }
            Err(e) => Err(e.to_string()),
        })
    }

    fn set_two_factor(&mut self, on: bool, m: Methods) -> Result<String, String> {
        let header = self
            .vault
            .as_ref()
            .map(|v| v.header().clone())
            .ok_or("The vault is locked.")?;
        let opened = self.prove(&header, m)?;
        let n = header.slots.len();
        self.with_vault(|v, d| {
            v.change_slots(d, |v| v.set_threshold(if on { 2 } else { 1 }, &opened))
                .map_err(|e| e.to_string())?;
            Ok(if on {
                format!("Two-factor is on: any two of your {n} unlock methods open the vault.")
            } else {
                format!("Two-factor is off: each of your {n} unlock methods opens the vault alone.")
            })
        })
    }

    /// Register the plugged-in key in advance and save it (public data).
    /// Answers "pinRequired" if the key needs its PIN and none was given.
    fn register_in_advance(
        &self,
        name: &str,
        pin_on_unlock: bool,
        pin: Option<&str>,
    ) -> Result<String, String> {
        if name.trim().is_empty() {
            return Err("Give the key a name.".into());
        }
        let mut c = self.usb_key()?;
        let need_pin = pin_on_unlock || c.info().make_credential_needs_pin();
        let token = if need_pin {
            let pin = pin.ok_or("pinRequired")?;
            Some(c.pin_token(pin).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let key = vault::fido::register(&mut c, token.as_ref(), name, pin_on_unlock)
            .map_err(|e| e.to_string())?;
        vault::fido::save_registered(&key).map_err(|e| e.to_string())?;
        Ok(format!(
            "\u{201c}{}\u{201d} is registered and checked. You can now add it to vaults without it.",
            key.name
        ))
    }

    /// Register the plugged-in security key for a new slot. Answers
    /// "pinRequired" if the key needs its PIN and none was given.
    fn register_key(
        &self,
        pin_on_unlock: bool,
        pin: Option<&str>,
        password: Option<&[u8]>,
    ) -> Result<vault::fido::Fido2Slot, String> {
        let mut c = self.usb_key()?;
        let need_pin = pin_on_unlock || c.info().make_credential_needs_pin();
        let token = if need_pin {
            let pin = pin.ok_or("pinRequired")?;
            Some(c.pin_token(pin).map_err(|e| e.to_string())?)
        } else {
            None
        };
        vault::fido::new_slot(
            &mut c,
            token.as_ref(),
            &vault::fido::NewSlot {
                pin_on_unlock,
                password,
                label: "DESFireVault",
            },
        )
        .map_err(|e| e.to_string())
    }

    /// Replace the password slot (or add one); further plain password
    /// slots are removed so exactly the new password opens the vault.
    fn set_password(&mut self, pw: &str) -> Result<String, String> {
        if pw.chars().count() < MIN_PASSWORD {
            return Err(format!(
                "The password needs at least {MIN_PASSWORD} characters."
            ));
        }
        self.with_vault(|v, d| {
            let had = v
                .header()
                .slots
                .iter()
                .any(|s| matches!(s.kind, SlotKind::Password { .. }));
            v.change_slots(d, |v| {
                let mut idx: Vec<usize> = v
                    .header()
                    .slots
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| matches!(s.kind, SlotKind::Password { .. }))
                    .map(|(i, _)| i)
                    .collect();
                let kind = SlotKind::Password {
                    salt: random16(),
                    params: Argon2Params::DEFAULT,
                };
                let factor = Factor::Password(pw.as_bytes());
                if idx.is_empty() {
                    return v.add_slot(kind, &factor);
                }
                let first = idx.remove(0);
                v.replace_slot(first, kind, &factor)?;
                for i in idx.into_iter().rev() {
                    v.remove_slot(i)?;
                }
                Ok(())
            })
            .map_err(|e| e.to_string())?;
            Ok(if had {
                "Password changed. The old password no longer opens the vault.".into()
            } else {
                "Password added.".into()
            })
        })
    }

    fn create(&mut self, o: CreateOpts) -> Result<String, String> {
        if o.password
            .as_ref()
            .is_some_and(|p| p.chars().count() < MIN_PASSWORD)
        {
            return Err(format!(
                "The password needs at least {MIN_PASSWORD} characters."
            ));
        }
        let n_methods = usize::from(o.password.is_some())
            + usize::from(o.fido2)
            + usize::from(o.recovery.is_some());
        if o.two_factor && n_methods < 2 {
            return Err("Two-factor needs at least two unlock methods.".into());
        }
        let fido_slot = if o.fido2 {
            Some(self.register_key(
                o.fido2_pin_on_unlock,
                o.pin.as_deref().map(|p| p.as_str()),
                None,
            )?)
        } else {
            None
        };
        let mut slots: Vec<(SlotKind, Factor<'_>)> = Vec::new();
        if let Some(pw) = &o.password {
            slots.push((
                SlotKind::Password {
                    salt: random16(),
                    params: Argon2Params::DEFAULT,
                },
                Factor::Password(pw.as_bytes()),
            ));
        }
        if let Some(f) = &fido_slot {
            slots.push((f.kind.clone(), f.factor()));
        }
        if let Some(rk) = &o.recovery {
            slots.push((
                SlotKind::Recovery { salt: random16() },
                Factor::Recovery(rk),
            ));
        }
        if slots.is_empty() {
            return Err("Choose at least one way to unlock the vault.".into());
        }
        let mut d = self.reconnect()?;
        let v =
            vault::create_with_threshold(&mut d, &slots, None, if o.two_factor { 2 } else { 1 })
                .map_err(|e| e.to_string())?;
        drop(d);
        self.vault = Some(v);
        Ok(if o.two_factor {
            "Vault created and verified on the card. Any two of its unlock methods open it.".into()
        } else {
            "Vault created and verified on the card.".into()
        })
    }
}

fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn methods(h: &vault::Header) -> String {
    let mut m: Vec<&str> = Vec::new();
    for s in &h.slots {
        let n = match &s.kind {
            SlotKind::Password { .. } => "password",
            SlotKind::Recovery { .. } => "recovery",
            SlotKind::Fido2 {
                password: Some(_), ..
            } => "fido2+password",
            SlotKind::Fido2 { .. } | SlotKind::Fido2Registered { .. } => "fido2",
            SlotKind::Unknown { .. } => continue,
        };
        if !m.contains(&n) {
            m.push(n);
        }
    }
    m.join(",")
}

/// The key slots for the vault settings page. Only public header data.
fn slots_json(h: &vault::Header, vault: Option<&Vault>) -> String {
    let mut n_key = 0;
    let items: Vec<String> = h
        .slots
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let (kind, title, detail) = match &s.kind {
                SlotKind::Password { params, .. } => (
                    "password",
                    "Password".to_string(),
                    format!("Argon2id, {} MiB, {} passes", params.m_kib / 1024, params.t),
                ),
                SlotKind::Recovery { .. } => (
                    "recovery",
                    "Recovery key".to_string(),
                    "160-bit key on paper".to_string(),
                ),
                SlotKind::Fido2 {
                    pin_required,
                    password,
                    ..
                } => {
                    n_key += 1;
                    let mut d = vec![if *pin_required {
                        "touch + PIN on every unlock"
                    } else {
                        "touch to unlock"
                    }];
                    if password.is_some() {
                        d.push("and the password it was registered with");
                    }
                    (
                        if password.is_some() {
                            "fido2+password"
                        } else {
                            "fido2"
                        },
                        format!("Security key {n_key}"),
                        d.join(", "),
                    )
                }
                SlotKind::Fido2Registered { pin_required, .. } => {
                    n_key += 1;
                    (
                        "fido2",
                        format!("Security key {n_key}"),
                        if *pin_required {
                            "registered in advance; touch + PIN on every unlock"
                        } else {
                            "registered in advance; touch to unlock"
                        }
                        .to_string(),
                    )
                }
                SlotKind::Unknown { .. } => (
                    "unknown",
                    "Unknown unlock method".to_string(),
                    "from a newer DESFireVault - update to use it".to_string(),
                ),
            };
            let name = vault.and_then(|v| v.name_for(&s.kind));
            let title = match name {
                Some(n) => n.to_string(),
                None => title,
            };
            let pin = s.kind.fido2().is_some_and(|f| f.2);
            format!(
                "{{\"index\":{i},\"kind\":{},\"title\":{},\"detail\":{},\"named\":{},\"pin\":{pin}}}",
                json_str(kind),
                json_str(&if name.is_some() { title } else { tr(&title) }),
                json_str(&tr(&detail)),
                name.is_some()
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn entries_json(v: &Vault, agent: &[u32], in_agent: &[u32]) -> String {
    let items: Vec<String> = v
        .entries()
        .iter()
        .map(|m| {
            format!(
                "{{\"id\":{},\"kind\":{},\"kindLabel\":{},\"label\":{},\"created\":{},\"agent\":{},\"inAgent\":{}}}",
                m.id,
                json_str(kind_name(m.kind)),
                json_str(&tr(m.kind.label())),
                json_str(&m.label),
                m.created,
                agent.contains(&m.id),
                in_agent.contains(&m.id)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn capacity(v: &Vault) -> String {
    let (cap, used) = v.capacity();
    tr(&format!("{} of {cap} bytes free", cap.saturating_sub(used)))
}

/// Spawn the worker; returns the command channel.
pub fn spawn(port: String, out: Arc<dyn Fn(Out) + Send + Sync>) -> Sender<Cmd> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("card-worker".into())
        .spawn(move || Worker::new(port, rx, out).run())
        .expect("spawn worker");
    tx
}

fn report_json(r: &desfire::picc::CardReport, uid: &[u8], ats: &[u8]) -> String {
    use desfire::picc::Originality;
    let v = &r.version;
    let b = |x: bool| if x { "true" } else { "false" };
    let fsc = ats.get(1).map(|t0| {
        [16, 24, 32, 40, 48, 64, 96, 128, 256]
            .get(usize::from(t0 & 0x0F))
            .copied()
            .unwrap_or(256)
    });
    // A card switched to random UIDs uses that feature: DESFireVault then
    // recognises it by its vault ID.
    let random = is_random_uid(uid);
    let features: Vec<String> = v
        .features()
        .iter()
        .map(|f| {
            let on = random && f.name == "Random UID";
            format!(
                "{{\"name\":{},\"available\":{},\"used\":{},\"note\":{},\"detail\":{}}}",
                json_str(&tr(f.name)),
                b(f.available),
                b(f.used || on),
                json_str(&tr(if on {
                    "switched on for this card"
                } else {
                    f.note
                })),
                json_str(&tr(f.detail))
            )
        })
        .collect();
    let (orig_state, orig_text) = match &r.originality {
        Originality::Genuine(n) => (
            "genuine",
            format!("Genuine NXP chip (signature verified with the {n} key)"),
        ),
        Originality::Unverified => (
            "unverified",
            "The signature matches no known NXP key".to_string(),
        ),
        Originality::NotAvailable => ("none", "No NXP signature available".to_string()),
    };
    let orig_text = tr(&orig_text);
    let settings = match r.key_settings {
        Some((ks, kt)) => format!(
            "{{\"raw\":\"{:02X}\",\"keyType\":{},\"factoryKeyType\":{},\"keyChangeable\":{},\"freeDirectory\":{},\"freeCreate\":{},\"changeable\":{}}}",
            ks.0,
            json_str(kt.label()),
            b(kt != desfire::picc::PiccKeyType::Aes),
            b(ks.master_key_changeable()),
            b(ks.free_directory_list()),
            b(ks.free_create()),
            b(ks.changeable())
        ),
        None => "null".into(),
    };
    let apps = match &r.applications {
        Some(a) => format!(
            "[{}]",
            a.iter()
                .map(|x| json_str(&x.to_string()))
                .collect::<Vec<_>>()
                .join(",")
        ),
        None => "null".into(),
    };
    format!(
        "{{\"generation\":{},\"uid\":{},\"randomUid\":{},\"hw\":\"{:02X}.{:02X}\",\"sw\":\"{:02X}.{:02X}\",\"storage\":{},\"free\":{},\"production\":{},\"batch\":\"{}\",\"certification\":{},\"originality\":\"{}\",\"originalityText\":{},\"settings\":{},\"settingsHidden\":{},\"applications\":{},\"features\":[{}],\"notes\":{},\"ats\":\"{}\",\"fsc\":{},\"ev2\":{},\"unlocked\":false}}",
        json_str(&tr(v.generation())),
        json_str(&hex_upper(uid)),
        b(uid.len() == 4 && uid.first() == Some(&0x08)),
        v.hw.major,
        v.hw.minor,
        v.sw.major,
        v.sw.minor,
        v.storage_bytes().map_or("null".into(), |x| x.to_string()),
        r.free_memory.map_or("null".into(), |x| x.to_string()),
        json_str(&tr(&format!(
            "week {:02x} / 20{:02x}",
            v.production_week, v.production_year
        ))),
        hex_upper(&v.batch),
        json_str(v.certification().unwrap_or("unknown")),
        orig_state,
        json_str(&orig_text),
        settings,
        b(r.hidden),
        apps,
        features.join(","),
        json_str(
            &v.security_notes()
                .iter()
                .map(|n| tr(n))
                .collect::<Vec<_>>()
                .join("\n")
        ),
        hex_upper(ats),
        fsc.map_or("null".into(), |x| x.to_string()),
        b(v.supports_ev2_secure_messaging()),
    )
}
