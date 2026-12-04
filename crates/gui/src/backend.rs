//! The QObject the QML UI talks to. It forwards commands to the card worker
//! (`worker.rs`) and turns the worker's messages into properties/signals.
//!
//! Secrets typed into the UI (password, PIN, seed words) pass through Qt
//! strings, which cannot be wiped - a known limit of any Qt UI. They are
//! moved into zeroizing buffers as soon as they reach Rust, and the worker
//! keeps the vault itself in hardened memory.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    // camelCase names on the C++/QML side (cardUid, unlockKey, touchNeeded, ...)
    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, state)]
        #[qproperty(QString, card_uid)]
        #[qproperty(QString, card_kind)]
        #[qproperty(QString, security_notes)]
        #[qproperty(QString, unlock_methods)]
        #[qproperty(QString, entries_json)]
        #[qproperty(QString, capacity)]
        #[qproperty(bool, busy)]
        #[qproperty(bool, fido_key_present)]
        /// JSON array of the vault's unlock methods (key slots).
        #[qproperty(QString, slots_json)]
        /// The vault needs two unlock methods.
        #[qproperty(bool, two_factor)]
        /// What may be watching (screen sharing, recorders, keyloggers):
        /// JSON array of {level, text}; level 0 = nothing found, 1 info,
        /// 2 caution, 3 danger.
        #[qproperty(QString, observers_json)]
        #[qproperty(i32, observer_level)]
        /// Log of possible onlookers: JSON array, newest first, of {index,
        /// start, end (null while going on), level, seen, text}; and how
        /// many events are not looked at yet.
        #[qproperty(QString, observer_log_json)]
        #[qproperty(i32, observer_unseen)]
        /// A secret in the clipboard: its label (empty: none), when it is
        /// cleared (ms since the epoch), how often it was pasted, and
        /// clipboard-history programs running that may keep a copy.
        #[qproperty(QString, clipboard_label)]
        #[qproperty(f64, clipboard_deadline)]
        #[qproperty(i32, clipboard_reads)]
        #[qproperty(QString, clipboard_keepers)]
        /// The card is on the reader (an unlocked vault stays open without).
        #[qproperty(bool, card_present)]
        /// A read or write waits for the card to be put on.
        #[qproperty(bool, waiting_for_card)]
        /// The unlocked vault wants the network down before it opens:
        /// "confirm", "failed" (see `offline_error`) or "".
        #[qproperty(QString, offline_step)]
        #[qproperty(QString, offline_error)]
        /// The open vault's option "network off while open".
        #[qproperty(bool, offline_mode)]
        /// The app holds the network down for the open vault ...
        #[qproperty(bool, network_off)]
        /// ... and something is connected to the internet again anyway.
        #[qproperty(bool, network_back)]
        /// SSH agent mode: the vault is locked for reading (issue #17).
        #[qproperty(bool, agent_active)]
        /// SSH keys of the open vault in the SSH agent right now ...
        #[qproperty(i32, agent_loaded)]
        /// ... and those that go in once the card is back on the reader.
        #[qproperty(i32, agent_waiting)]
        /// Why a key could not go into the agent (empty: fine).
        #[qproperty(QString, agent_error)]
        /// Starts at login in the tray; closing the window then hides it.
        #[qproperty(bool, autostart)]
        /// The reader this window uses, for people ("USB 0:2 (ttyACM1)"),
        /// and how many Proxmark3 are connected (issue #26).
        #[qproperty(QString, reader_label)]
        #[qproperty(i32, reader_count)]
        /// Cloning the vault: "", "waitTarget", "done"; JSON of the card on
        /// the reader as target and of the original (see worker::View).
        #[qproperty(QString, clone_step)]
        #[qproperty(QString, clone_target_json)]
        #[qproperty(QString, clone_source_json)]
        type Backend = super::BackendRust;

        /// Switch "start at login, in the tray"; empty or the problem.
        #[qinvokable]
        fn change_autostart(self: Pin<&mut Backend>, on: bool) -> QString;
        /// The app's version (from Cargo).
        #[qinvokable]
        fn app_version(self: &Backend) -> QString;
        /// Started with `--tray`: keep the window hidden.
        #[qinvokable]
        fn start_hidden(self: &Backend) -> bool;
        /// Proxmark3 port from the command line, else /dev/ttyACM0.
        #[qinvokable]
        fn port_argument(self: &Backend) -> QString;
        /// The Proxmark3 connected now: JSON array of {path, device,
        /// socket, current}.
        #[qinvokable]
        fn readers_json(self: &Backend) -> QString;
        /// Use the reader at `path` from now on and save it for the next
        /// start; empty or the problem.
        #[qinvokable]
        fn choose_reader(self: Pin<&mut Backend>, path: &QString) -> QString;
        /// Look again which readers are connected (`reader_label`,
        /// `reader_count`).
        #[qinvokable]
        fn refresh_readers(self: Pin<&mut Backend>);

        /// Start the card worker for the Proxmark3 at `port` (e.g. /dev/ttyACM0).
        #[qinvokable]
        fn start(self: Pin<&mut Backend>, port: &QString);

        /// Unlock with what the user gave; empty strings mean "not given".
        /// A two-factor vault needs two of password, recovery key, security key.
        #[qinvokable]
        fn unlock(
            self: Pin<&mut Backend>,
            password: &QString,
            recovery: &QString,
            use_key: bool,
            pin: &QString,
        );
        #[qinvokable]
        fn lock(self: Pin<&mut Backend>);
        /// `offline_step` "confirm": switch the network off, then open.
        #[qinvokable]
        fn confirm_offline(self: Pin<&mut Backend>);
        /// `offline_step` "failed": open with the network on.
        #[qinvokable]
        fn open_with_network(self: Pin<&mut Backend>);
        /// Vault option: switch the network off while this vault is open.
        #[qinvokable]
        fn change_offline_mode(self: Pin<&mut Backend>, on: bool);
        /// SSH agent mode with SSH key entry `id` (locks the vault for
        /// reading until `agent_stop`); in agent mode add / remove keys.
        #[qinvokable]
        fn agent_start(self: Pin<&mut Backend>, id: i32);
        #[qinvokable]
        fn agent_add(self: Pin<&mut Backend>, id: i32);
        #[qinvokable]
        fn agent_remove(self: Pin<&mut Backend>, id: i32);
        /// End agent mode: keys out of the agent, the vault locks.
        #[qinvokable]
        fn agent_stop(self: Pin<&mut Backend>);

        /// Generate a recovery key for the next `create_vault`; returns its display form.
        #[qinvokable]
        fn prepare_recovery(self: Pin<&mut Backend>) -> QString;
        /// Whether `text` is group `n` (1-based) of the prepared recovery key.
        #[qinvokable]
        fn check_recovery_group(self: &Backend, n: i32, text: &QString) -> bool;
        #[qinvokable]
        fn create_vault(
            self: Pin<&mut Backend>,
            password: &QString,
            fido2: bool,
            fido2_pin: bool,
            two_factor: bool,
            recovery: bool,
            pin: &QString,
        );

        /// JSON array of BIP39 words starting with `prefix`.
        #[qinvokable]
        fn bip39_suggest(self: &Backend, prefix: &QString) -> QString;
        /// Empty if `words` is a valid BIP39 mnemonic, else the problem.
        #[qinvokable]
        fn bip39_check(self: &Backend, words: &QString) -> QString;
        /// JSON: 3 questions `{position, options[4], answer}` for `words`.
        #[qinvokable]
        fn bip39_quiz(self: &Backend, words: &QString) -> QString;
        /// Empty if `text` is plausible for `kind` (ssh, text, ...), else the problem.
        #[qinvokable]
        fn check_secret(self: &Backend, kind: &QString, text: &QString) -> QString;
        /// What an OpenSSH private key is (type, passphrase), empty if invalid.
        #[qinvokable]
        fn ssh_key_summary(self: &Backend, text: &QString) -> QString;

        #[qinvokable]
        fn add_entry(self: Pin<&mut Backend>, kind: &QString, label: &QString, secret: &QString);
        #[qinvokable]
        fn reveal(self: Pin<&mut Backend>, id: i32);
        #[qinvokable]
        fn remove_entry(self: Pin<&mut Backend>, id: i32);
        /// New label for entry `id`.
        #[qinvokable]
        fn rename_entry(self: Pin<&mut Backend>, id: i32, label: &QString);
        #[qinvokable]
        fn wipe(self: Pin<&mut Backend>);

        /// Vault settings (unlocked vault). Change or add the password.
        #[qinvokable]
        fn set_password(self: Pin<&mut Backend>, password: &QString);
        /// Add the recovery key prepared with `prepare_recovery`.
        #[qinvokable]
        fn add_recovery(self: Pin<&mut Backend>);
        /// Register the plugged-in security key. Empty `pin` means "not given".
        #[qinvokable]
        fn add_fido2(self: Pin<&mut Backend>, pin_on_unlock: bool, pin: &QString, name: &QString);
        /// Name unlock method `index` (empty removes the name).
        #[qinvokable]
        fn rename_slot(self: Pin<&mut Backend>, index: i32, name: &QString);
        /// Which unlock method is the plugged-in key? Answered by
        /// `key_identified` (and a message). Empty `pin` = not given.
        #[qinvokable]
        fn identify_key(self: Pin<&mut Backend>, pin: &QString);
        /// Switch two-factor on/off. Every method to keep is given again
        /// (empty = not given; unconfirmed methods are removed).
        #[qinvokable]
        fn change_two_factor(
            self: Pin<&mut Backend>,
            on: bool,
            password: &QString,
            recovery: &QString,
            use_key: bool,
            pin: &QString,
        );
        #[qinvokable]
        fn remove_slot(self: Pin<&mut Backend>, index: i32);
        /// Clone, step 1 (original on the reader). `source_key`: the
        /// original's PICC master key (AES hex) to copy it too; empty: not.
        #[qinvokable]
        fn clone_start(self: Pin<&mut Backend>, source_key: &QString);
        /// Clone, step 2 (new card on the reader). `target_key`: the new
        /// card's current PICC master key (hex), needed if the key is copied.
        #[qinvokable]
        fn clone_run(self: Pin<&mut Backend>, target_key: &QString, random_uid: bool);
        #[qinvokable]
        fn clone_finish(self: Pin<&mut Backend>);
        /// Save a backup file of the open vault (`file_url`: file:// URL
        /// from the file dialog).
        #[qinvokable]
        fn export_backup(self: Pin<&mut Backend>, file_url: &QString);
        /// Restore a backup file onto the empty card on the reader, opened
        /// with these unlock methods (empty = not given).
        #[qinvokable]
        fn restore_backup(
            self: Pin<&mut Backend>,
            file_url: &QString,
            password: &QString,
            recovery: &QString,
            use_key: bool,
            pin: &QString,
        );
        /// "PIN on every unlock" on/off for security key slot `index`
        /// (that key plugged in; empty `pin` = not given).
        #[qinvokable]
        fn set_key_pin(self: Pin<&mut Backend>, index: i32, on: bool, pin: &QString);

        /// Copy entry `id` to the clipboard for [`CLIPBOARD_SECONDS`] s.
        #[qinvokable]
        fn copy_secret(self: Pin<&mut Backend>, id: i32);
        /// Every ~0.25 s while something is in the clipboard: read count,
        /// and clearing when the time is up.
        #[qinvokable]
        fn clipboard_tick(self: Pin<&mut Backend>);
        /// Empty the clipboard now (only if it still holds the secret).
        #[qinvokable]
        fn clear_clipboard(self: Pin<&mut Backend>);
        /// Mark onlooker log event `index` as seen (-1: all).
        #[qinvokable]
        fn mark_observer_seen(self: Pin<&mut Backend>, index: i32);
        /// Forget all ended onlooker events.
        #[qinvokable]
        fn clear_observer_log(self: Pin<&mut Backend>);
        /// Read everything about the card; answered by `card_info_ready`.
        #[qinvokable]
        fn request_card_info(self: Pin<&mut Backend>);
        /// Unlock the card settings with the PICC master key (hex): answered
        /// by `card_info_ready` (with "unlocked": true) and
        /// `finished("piccUnlock", ...)`. Kept for this card only.
        #[qinvokable]
        fn picc_unlock(self: Pin<&mut Backend>, current: &QString);
        /// Forget the unlocked PICC master key.
        #[qinvokable]
        fn picc_lock(self: Pin<&mut Backend>);
        /// A random AES-128 key as 32 hex digits (for a new PICC master key).
        #[qinvokable]
        fn generate_picc_key(self: &Backend) -> QString;
        /// The AES-128 PICC key (32 hex digits) derived from a password
        /// (Argon2id, see DESIGN.md); empty if the password is too short.
        #[qinvokable]
        fn picc_key_from_password(self: &Backend, password: &QString) -> QString;
        /// Card level. `current` is the PICC master key in hex, empty for the
        /// key the card settings were unlocked with.
        #[qinvokable]
        fn picc_change_key(self: Pin<&mut Backend>, current: &QString, new_key: &QString);
        #[qinvokable]
        fn picc_settings(
            self: Pin<&mut Backend>,
            current: &QString,
            hide_directory: bool,
            free_create: bool,
        );
        #[qinvokable]
        fn picc_random_uid(self: Pin<&mut Backend>, current: &QString);
        #[qinvokable]
        fn picc_format(self: Pin<&mut Backend>, current: &QString);

        /// An operation finished. `op`: unlock, create, add, remove, reveal, wipe, lock.
        #[qsignal]
        fn finished(self: Pin<&mut Backend>, op: QString, ok: bool, message: QString);
        /// The secret of entry `id`, for display. Clear it from the UI soon.
        #[qsignal]
        fn revealed(self: Pin<&mut Backend>, id: i32, kind: QString, text: QString);
        /// The security key waits for a touch.
        #[qsignal]
        fn touch_needed(self: Pin<&mut Backend>);
        /// JSON card report for the Info page.
        #[qsignal]
        fn card_info_ready(self: Pin<&mut Backend>, json: QString);
        /// The plugged-in key is unlock method `index`.
        #[qsignal]
        fn key_identified(self: Pin<&mut Backend>, index: i32);
    }

    impl cxx_qt::Threading for Backend {}
}

use core::pin::Pin;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use vault::RecoveryKey;
use vault::entry::{self, Kind};
use zeroize::Zeroizing;

use crate::observer_log::Log as ObserverLog;

/// How long a copied secret stays in the clipboard.
const CLIPBOARD_SECONDS: f64 = 15.0;

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |t| t.as_secs_f64() * 1000.0)
}
use crate::worker::{self, Cmd, CreateOpts, Out};

pub struct BackendRust {
    state: QString,
    card_uid: QString,
    card_kind: QString,
    security_notes: QString,
    unlock_methods: QString,
    entries_json: QString,
    capacity: QString,
    busy: bool,
    fido_key_present: bool,
    slots_json: QString,
    two_factor: bool,
    observers_json: QString,
    observer_level: i32,
    observer_log_json: QString,
    observer_unseen: i32,
    observer_log: Arc<Mutex<ObserverLog>>,
    clipboard_label: QString,
    clipboard_deadline: f64,
    clipboard_reads: i32,
    clipboard_keepers: QString,
    card_present: bool,
    waiting_for_card: bool,
    offline_step: QString,
    offline_error: QString,
    offline_mode: bool,
    network_off: bool,
    network_back: bool,
    agent_active: bool,
    agent_loaded: i32,
    agent_waiting: i32,
    agent_error: QString,
    autostart: bool,
    reader_label: QString,
    reader_count: i32,
    clone_step: QString,
    clone_target_json: QString,
    clone_source_json: QString,
    tx: Option<Sender<Cmd>>,
    pending_recovery: Option<RecoveryKey>,
    /// The port the worker uses.
    port: String,
}

impl Default for BackendRust {
    fn default() -> Self {
        Self {
            state: QString::from("noReader"),
            card_uid: QString::default(),
            card_kind: QString::default(),
            security_notes: QString::default(),
            unlock_methods: QString::default(),
            entries_json: QString::from("[]"),
            capacity: QString::default(),
            busy: false,
            fido_key_present: false,
            slots_json: QString::from("[]"),
            two_factor: false,
            observers_json: QString::from("[]"),
            observer_level: 0,
            observer_log_json: QString::from("[]"),
            observer_unseen: 0,
            observer_log: Arc::new(Mutex::new(ObserverLog::open())),
            clipboard_label: QString::default(),
            clipboard_deadline: 0.0,
            clipboard_reads: 0,
            clipboard_keepers: QString::default(),
            card_present: false,
            waiting_for_card: false,
            offline_step: QString::default(),
            offline_error: QString::default(),
            offline_mode: false,
            network_off: false,
            network_back: false,
            agent_active: false,
            agent_loaded: 0,
            agent_waiting: 0,
            agent_error: QString::default(),
            autostart: crate::autostart::enabled(),
            reader_label: QString::default(),
            reader_count: 0,
            clone_step: QString::default(),
            clone_target_json: QString::default(),
            clone_source_json: QString::default(),
            tx: None,
            pending_recovery: None,
            port: String::new(),
        }
    }
}

fn secret(q: &QString) -> Zeroizing<String> {
    Zeroizing::new(String::from(q))
}

fn opt_secret(q: &QString) -> Option<Zeroizing<String>> {
    let s = secret(q);
    (!s.is_empty()).then_some(s)
}

fn observers_json(found: &[observers::Finding]) -> String {
    let items: Vec<String> = found
        .iter()
        .map(|f| {
            let text = crate::i18n::tr(&f.text)
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            format!("{{\"level\":\"{}\",\"text\":\"{text}\"}}", f.level.name())
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn methods(
    password: &QString,
    recovery: &QString,
    use_key: bool,
    pin: &QString,
) -> worker::Methods {
    worker::Methods {
        password: opt_secret(password),
        recovery: opt_secret(recovery),
        use_key,
        pin: opt_secret(pin),
    }
}

/// A local path from a file:// URL of a file dialog (percent-decoded);
/// anything else is taken as a path already.
fn local_path(url: &str) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let Some(rest) = url.strip_prefix("file://") else {
        return url.into();
    };
    let b = rest.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("x"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    std::ffi::OsString::from_vec(out).into()
}

fn kind_from(s: &str) -> Option<Kind> {
    Some(match s {
        "bip39" => Kind::Bip39,
        "bip39-passphrase" => Kind::Bip39Passphrase,
        "text" => Kind::Text,
        "ssh" => Kind::SshKey,
        _ => return None,
    })
}

impl qobject::Backend {
    fn send(&self, cmd: Cmd) {
        if let Some(tx) = &self.rust().tx {
            let _ = tx.send(cmd);
        }
    }

    pub fn start(mut self: Pin<&mut Self>, port: &QString) {
        if self.rust().tx.is_some() {
            return;
        }
        let qt = self.qt_thread();
        let out: Arc<dyn Fn(Out) + Send + Sync> = Arc::new(move |msg: Out| {
            let _ = qt.queue(move |mut q: Pin<&mut qobject::Backend>| match msg {
                Out::View(v) => {
                    q.as_mut().set_state(QString::from(v.state));
                    q.as_mut().set_card_uid(QString::from(v.card_uid.as_str()));
                    q.as_mut()
                        .set_card_kind(QString::from(v.card_kind.as_str()));
                    q.as_mut()
                        .set_security_notes(QString::from(v.security_notes.as_str()));
                    q.as_mut()
                        .set_unlock_methods(QString::from(v.unlock_methods.as_str()));
                    q.as_mut()
                        .set_entries_json(QString::from(if v.entries_json.is_empty() {
                            "[]"
                        } else {
                            v.entries_json.as_str()
                        }));
                    q.as_mut().set_capacity(QString::from(v.capacity.as_str()));
                    q.as_mut().set_fido_key_present(v.fido_key_present);
                    q.as_mut().set_two_factor(v.two_factor);
                    q.as_mut().set_card_present(v.card_present);
                    q.as_mut().set_offline_step(QString::from(v.offline_step));
                    q.as_mut()
                        .set_offline_error(QString::from(v.offline_error.as_str()));
                    q.as_mut().set_offline_mode(v.offline_mode);
                    q.as_mut().set_network_off(v.network_off);
                    q.as_mut().set_network_back(v.network_back);
                    q.as_mut().set_agent_active(v.agent_active);
                    q.as_mut().set_agent_loaded(v.agent_loaded);
                    q.as_mut().set_clone_step(QString::from(v.clone_step));
                    q.as_mut()
                        .set_clone_target_json(QString::from(v.clone_target_json.as_str()));
                    q.as_mut()
                        .set_clone_source_json(QString::from(v.clone_source_json.as_str()));
                    q.as_mut().set_agent_waiting(v.agent_waiting);
                    q.as_mut()
                        .set_agent_error(QString::from(v.agent_error.as_str()));
                    q.as_mut()
                        .set_slots_json(QString::from(if v.slots_json.is_empty() {
                            "[]"
                        } else {
                            v.slots_json.as_str()
                        }));
                }
                Out::Busy(b) => q.as_mut().set_busy(b),
                Out::Finished { op, ok, message } => {
                    if (op == "create" || op == "recovery") && ok {
                        q.as_mut().rust_mut().pending_recovery = None;
                    }
                    q.as_mut()
                        .finished(QString::from(op), ok, QString::from(message.as_str()))
                }
                Out::Revealed { id, kind, text } => q.as_mut().revealed(
                    id as i32,
                    QString::from(kind),
                    QString::from(text.as_str()),
                ),
                Out::Copy { label, text } => q.as_mut().put_in_clipboard(&label, &text),
                Out::TouchNeeded => q.as_mut().touch_needed(),
                Out::CardInfo(json) => q.as_mut().card_info_ready(QString::from(json.as_str())),
                Out::KeyIdentified(i) => q.as_mut().key_identified(i),
                Out::WaitingForCard(w) => q.as_mut().set_waiting_for_card(w),
            });
        });
        let tx = worker::spawn(String::from(port), out);
        self.as_mut().rust_mut().tx = Some(tx);
        self.as_mut().rust_mut().port = String::from(port);
        self.as_mut().refresh_readers();

        // Look every 2 s for screen sharing, recorders and keystroke readers,
        // and log when each appears and goes away.
        let qt = self.qt_thread();
        let log = Arc::clone(&self.observer_log);
        self.as_mut().publish_observer_log();
        let _ = std::thread::Builder::new()
            .name("observers".into())
            .spawn(move || {
                let mut last = String::new();
                loop {
                    let found = observers::scan();
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |t| t.as_secs());
                    let logged = log
                        .lock()
                        .map(|mut l| l.update(&found, now))
                        .unwrap_or(false);
                    if logged {
                        let sent =
                            qt.queue(|q: Pin<&mut qobject::Backend>| q.publish_observer_log());
                        if sent.is_err() {
                            return;
                        }
                    }
                    let json = observers_json(&found);
                    if json != last {
                        last = json.clone();
                        let level = i32::from(observers::worst(&found));
                        let sent = qt.queue(move |mut q: Pin<&mut qobject::Backend>| {
                            q.as_mut().set_observers_json(QString::from(json.as_str()));
                            q.as_mut().set_observer_level(level);
                        });
                        if sent.is_err() {
                            return; // the UI is gone
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            });
    }

    pub fn unlock(
        self: Pin<&mut Self>,
        password: &QString,
        recovery: &QString,
        use_key: bool,
        pin: &QString,
    ) {
        self.send(Cmd::Unlock(methods(password, recovery, use_key, pin)));
    }

    pub fn lock(self: Pin<&mut Self>) {
        self.send(Cmd::Lock);
    }

    pub fn prepare_recovery(mut self: Pin<&mut Self>) -> QString {
        let rk = RecoveryKey::generate();
        let shown = QString::from(rk.display().as_str());
        self.as_mut().rust_mut().pending_recovery = Some(rk);
        shown
    }

    pub fn check_recovery_group(&self, n: i32, text: &QString) -> bool {
        let Some(rk) = &self.rust().pending_recovery else {
            return false;
        };
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        rk.group(n)
            .is_some_and(|g| g.eq_ignore_ascii_case(String::from(text).trim()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_vault(
        self: Pin<&mut Self>,
        password: &QString,
        fido2: bool,
        fido2_pin: bool,
        two_factor: bool,
        recovery: bool,
        pin: &QString,
    ) {
        // Pass a copy: if creating fails (e.g. the PIN is still missing) the
        // recovery key the user just wrote down must stay valid for the retry.
        let rk = if recovery {
            self.rust()
                .pending_recovery
                .as_ref()
                .and_then(|k| RecoveryKey::parse(&k.display()).ok())
        } else {
            None
        };
        self.send(Cmd::Create(CreateOpts {
            password: opt_secret(password),
            fido2,
            fido2_pin_on_unlock: fido2_pin,
            two_factor,
            pin: opt_secret(pin),
            recovery: rk,
        }));
    }

    pub fn bip39_suggest(&self, prefix: &QString) -> QString {
        let words = entry::bip39_suggest(&String::from(prefix));
        let items: Vec<String> = words.iter().map(|w| format!("\"{w}\"")).collect();
        QString::from(format!("[{}]", items.join(",")).as_str())
    }

    pub fn bip39_check(&self, words: &QString) -> QString {
        match entry::bip39_parse(&secret(words)) {
            Ok(_) => QString::default(),
            Err(e) => QString::from(crate::i18n::tr(&e.to_string()).as_str()),
        }
    }

    pub fn bip39_quiz(&self, words: &QString) -> QString {
        let list: Vec<String> = secret(words)
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let qs = entry::bip39_quiz(&list, 3, 4);
        let items: Vec<String> = qs
            .iter()
            .map(|q| {
                let opts: Vec<String> = q.options.iter().map(|o| format!("\"{o}\"")).collect();
                format!(
                    "{{\"position\":{},\"options\":[{}],\"answer\":{}}}",
                    q.position,
                    opts.join(","),
                    q.answer
                )
            })
            .collect();
        QString::from(format!("[{}]", items.join(",")).as_str())
    }

    pub fn check_secret(&self, kind: &QString, text: &QString) -> QString {
        let t = secret(text);
        let r = match String::from(kind).as_str() {
            "bip39" => entry::bip39_parse(&t).map(|_| ()),
            "ssh" => entry::ssh_key_check(&t),
            _ if t.is_empty() => Err(vault::Error::Invalid("The secret is empty.".into())),
            _ => Ok(()),
        };
        match r {
            Ok(()) => QString::default(),
            Err(e) => QString::from(crate::i18n::tr(&e.to_string()).as_str()),
        }
    }

    pub fn ssh_key_summary(&self, text: &QString) -> QString {
        let t = match entry::ssh_key_info(&secret(text)) {
            Ok(i) if i.encrypted => format!(
                "✓ {} key, protected by its own passphrase - keep that passphrase as well (e.g. as a separate entry).",
                i.key_type
            ),
            Ok(i) => format!("✓ {} key without a passphrase.", i.key_type),
            Err(_) => return QString::default(),
        };
        QString::from(crate::i18n::tr(&t).as_str())
    }

    pub fn add_entry(self: Pin<&mut Self>, kind: &QString, label: &QString, secret_text: &QString) {
        let Some(kind) = kind_from(&String::from(kind)) else {
            return;
        };
        let text = secret(secret_text);
        let payload = match kind {
            Kind::Bip39 => match entry::bip39_parse(&text) {
                Ok(e) => e,
                Err(_) => return,
            },
            _ => Zeroizing::new(text.as_bytes().to_vec()),
        };
        self.send(Cmd::Add {
            kind,
            label: String::from(label),
            secret: payload,
        });
    }

    pub fn copy_secret(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::Copy(id));
        }
    }

    fn put_in_clipboard(mut self: Pin<&mut Self>, label: &str, text: &str) {
        crate::app::ffi::clipboard_set_secret(text.as_bytes());
        let keepers = observers::clipboard_readers().join(", ");
        self.as_mut().set_clipboard_reads(0);
        self.as_mut()
            .set_clipboard_keepers(QString::from(keepers.as_str()));
        self.as_mut()
            .set_clipboard_deadline(now_ms() + CLIPBOARD_SECONDS * 1000.0);
        self.as_mut().set_clipboard_label(QString::from(label));
    }

    pub fn clipboard_tick(mut self: Pin<&mut Self>) {
        if self.clipboard_label.is_empty() {
            return;
        }
        let reads = i32::try_from(crate::app::ffi::clipboard_reads()).unwrap_or(i32::MAX);
        if reads != self.clipboard_reads {
            self.as_mut().set_clipboard_reads(reads);
        }
        if now_ms() >= self.clipboard_deadline {
            self.clear_clipboard();
        }
    }

    pub fn clear_clipboard(mut self: Pin<&mut Self>) {
        crate::app::ffi::clipboard_clear();
        self.as_mut().set_clipboard_label(QString::default());
        self.as_mut().set_clipboard_deadline(0.0);
    }

    pub fn reveal(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::Reveal(id));
        }
    }

    pub fn remove_entry(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::Remove(id));
        }
    }

    pub fn wipe(self: Pin<&mut Self>) {
        self.send(Cmd::Wipe);
    }

    pub fn set_password(self: Pin<&mut Self>, password: &QString) {
        self.send(Cmd::SetPassword(secret(password)));
    }

    pub fn add_recovery(self: Pin<&mut Self>) {
        // A copy, so a failed attempt can be retried with the key already written down.
        let rk = self
            .rust()
            .pending_recovery
            .as_ref()
            .and_then(|k| RecoveryKey::parse(&k.display()).ok());
        if let Some(rk) = rk {
            self.send(Cmd::AddRecovery(rk));
        }
    }

    pub fn add_fido2(self: Pin<&mut Self>, pin_on_unlock: bool, pin: &QString, name: &QString) {
        self.send(Cmd::AddFido2 {
            pin_on_unlock,
            pin: opt_secret(pin),
            name: String::from(name),
        });
    }

    pub fn rename_slot(self: Pin<&mut Self>, index: i32, name: &QString) {
        if let Ok(i) = usize::try_from(index) {
            self.send(Cmd::RenameSlot(i, String::from(name)));
        }
    }

    pub fn identify_key(self: Pin<&mut Self>, pin: &QString) {
        self.send(Cmd::IdentifyKey {
            pin: opt_secret(pin),
        });
    }

    pub fn change_autostart(mut self: Pin<&mut Self>, on: bool) -> QString {
        match crate::autostart::set(on) {
            Ok(()) => {
                self.as_mut().set_autostart(on);
                QString::default()
            }
            Err(e) => {
                let now = crate::autostart::enabled();
                self.as_mut().set_autostart(now);
                QString::from(
                    crate::i18n::tr(&format!("Could not change the autostart entry: {e}")).as_str(),
                )
            }
        }
    }

    pub fn app_version(&self) -> QString {
        QString::from(env!("CARGO_PKG_VERSION"))
    }

    pub fn start_hidden(&self) -> bool {
        crate::autostart::start_hidden()
    }

    pub fn port_argument(&self) -> QString {
        let port = crate::readers::choose(
            crate::autostart::cmdline_port(),
            crate::readers::saved(),
            &crate::readers::list(),
        );
        QString::from(port.as_str())
    }

    pub fn readers_json(&self) -> QString {
        let current = &self.rust().port;
        let items: Vec<String> = crate::readers::list()
            .iter()
            .map(|r| {
                format!(
                    "{{\"path\":{},\"device\":{},\"socket\":{},\"current\":{}}}",
                    worker::json_str(&r.path),
                    worker::json_str(&r.device),
                    worker::json_str(&r.socket),
                    &r.path == current || &r.device == current
                )
            })
            .collect();
        QString::from(format!("[{}]", items.join(",")).as_str())
    }

    pub fn choose_reader(mut self: Pin<&mut Self>, path: &QString) -> QString {
        let port = String::from(path);
        if port.is_empty() {
            return QString::default();
        }
        let saved = crate::readers::save(&port);
        self.send(Cmd::SetPort(port.clone()));
        self.as_mut().rust_mut().port = port;
        self.as_mut().refresh_readers();
        match saved {
            Ok(()) => QString::default(),
            Err(e) => {
                QString::from(crate::i18n::tr(&format!("Could not save the reader: {e}")).as_str())
            }
        }
    }

    pub fn refresh_readers(mut self: Pin<&mut Self>) {
        let found = crate::readers::list();
        let label = crate::readers::label(&self.rust().port, &found);
        self.as_mut().set_reader_count(found.len() as i32);
        self.as_mut()
            .set_reader_label(QString::from(label.as_str()));
    }

    pub fn confirm_offline(self: Pin<&mut Self>) {
        self.send(Cmd::ConfirmOffline);
    }

    pub fn open_with_network(self: Pin<&mut Self>) {
        self.send(Cmd::OpenWithNetwork);
    }

    pub fn change_offline_mode(self: Pin<&mut Self>, on: bool) {
        self.send(Cmd::SetOffline(on));
    }

    pub fn rename_entry(self: Pin<&mut Self>, id: i32, label: &QString) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::RenameEntry(id, String::from(label)));
        }
    }

    pub fn agent_start(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::AgentStart(id));
        }
    }

    pub fn agent_add(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::AgentAdd(id));
        }
    }

    pub fn agent_remove(self: Pin<&mut Self>, id: i32) {
        if let Ok(id) = u32::try_from(id) {
            self.send(Cmd::AgentRemove(id));
        }
    }

    pub fn agent_stop(self: Pin<&mut Self>) {
        self.send(Cmd::AgentStop);
    }

    pub fn clone_start(self: Pin<&mut Self>, source_key: &QString) {
        self.send(Cmd::CloneStart {
            source_key: opt_secret(source_key),
        });
    }

    pub fn clone_run(self: Pin<&mut Self>, target_key: &QString, random_uid: bool) {
        self.send(Cmd::CloneRun {
            target_key: opt_secret(target_key),
            random_uid,
        });
    }

    pub fn clone_finish(self: Pin<&mut Self>) {
        self.send(Cmd::CloneFinish);
    }

    pub fn export_backup(self: Pin<&mut Self>, file_url: &QString) {
        self.send(Cmd::ExportBackup(local_path(&String::from(file_url))));
    }

    pub fn restore_backup(
        self: Pin<&mut Self>,
        file_url: &QString,
        password: &QString,
        recovery: &QString,
        use_key: bool,
        pin: &QString,
    ) {
        self.send(Cmd::RestoreBackup {
            path: local_path(&String::from(file_url)),
            methods: methods(password, recovery, use_key, pin),
        });
    }

    pub fn set_key_pin(self: Pin<&mut Self>, index: i32, on: bool, pin: &QString) {
        if let Ok(index) = usize::try_from(index) {
            self.send(Cmd::SetKeyPin {
                index,
                on,
                pin: opt_secret(pin),
            });
        }
    }

    pub fn change_two_factor(
        self: Pin<&mut Self>,
        on: bool,
        password: &QString,
        recovery: &QString,
        use_key: bool,
        pin: &QString,
    ) {
        self.send(Cmd::SetTwoFactor {
            on,
            methods: methods(password, recovery, use_key, pin),
        });
    }

    pub fn remove_slot(self: Pin<&mut Self>, index: i32) {
        if let Ok(i) = usize::try_from(index) {
            self.send(Cmd::RemoveSlot(i));
        }
    }

    pub fn picc_key_from_password(&self, password: &QString) -> QString {
        match vault::kdf::picc_key_from_password(&secret(password)) {
            Ok(k) => {
                let hex = Zeroizing::new(k.iter().map(|b| format!("{b:02X}")).collect::<String>());
                QString::from(hex.as_str())
            }
            Err(_) => QString::default(),
        }
    }

    /// Hand the onlooker log to QML (properties `observerLogJson`,
    /// `observerUnseen`).
    fn publish_observer_log(mut self: Pin<&mut Self>) {
        let (json, unseen) = match self.observer_log.lock() {
            Ok(l) => (l.json(crate::i18n::tr), l.unseen()),
            Err(_) => return,
        };
        self.as_mut()
            .set_observer_log_json(QString::from(json.as_str()));
        self.as_mut()
            .set_observer_unseen(i32::try_from(unseen).unwrap_or(i32::MAX));
    }

    pub fn mark_observer_seen(self: Pin<&mut Self>, index: i32) {
        if let Ok(mut l) = self.observer_log.lock() {
            l.mark_seen(usize::try_from(index).ok());
        }
        self.publish_observer_log();
    }

    pub fn clear_observer_log(self: Pin<&mut Self>) {
        if let Ok(mut l) = self.observer_log.lock() {
            l.clear();
        }
        self.publish_observer_log();
    }

    pub fn request_card_info(self: Pin<&mut Self>) {
        self.send(Cmd::CardInfo);
    }

    pub fn picc_unlock(self: Pin<&mut Self>, current: &QString) {
        self.send(Cmd::PiccUnlock {
            current: secret(current),
        });
    }

    pub fn picc_lock(self: Pin<&mut Self>) {
        self.send(Cmd::PiccLock);
    }

    pub fn generate_picc_key(&self) -> QString {
        let mut k = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut *k).expect("OS RNG");
        let hex: Zeroizing<String> = Zeroizing::new(k.iter().map(|b| format!("{b:02X}")).collect());
        QString::from(hex.as_str())
    }

    pub fn picc_change_key(self: Pin<&mut Self>, current: &QString, new_key: &QString) {
        self.send(Cmd::PiccChangeKey {
            current: secret(current),
            new: secret(new_key),
        });
    }

    pub fn picc_settings(
        self: Pin<&mut Self>,
        current: &QString,
        hide_directory: bool,
        free_create: bool,
    ) {
        self.send(Cmd::PiccSettings {
            current: secret(current),
            hide_directory,
            free_create,
        });
    }

    pub fn picc_random_uid(self: Pin<&mut Self>, current: &QString) {
        self.send(Cmd::PiccRandomUid {
            current: secret(current),
        });
    }

    pub fn picc_format(self: Pin<&mut Self>, current: &QString) {
        self.send(Cmd::PiccFormat {
            current: secret(current),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::local_path;

    #[test]
    fn file_urls() {
        assert_eq!(
            local_path("file:///home/a/My%20Backups/vault%C3%A4.dfvbak"),
            std::path::PathBuf::from("/home/a/My Backups/vaultä.dfvbak")
        );
        assert_eq!(local_path("/tmp/x"), std::path::PathBuf::from("/tmp/x"));
        assert_eq!(
            local_path("file:///tmp/100%"),
            std::path::PathBuf::from("/tmp/100%")
        );
    }
}
