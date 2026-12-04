//! The vault on a DESFire card.
//!
//! Application [`active_aid()`] with 3 AES keys and two backup data files:
//! - file 00: header, MAC mode, read: free, write: key 2
//! - file 01: body,   full mode, read: key 1, write: key 2
//!
//! Both are backup files, so one `CommitTransaction` updates header and body
//! together or not at all.

use desfire::{AccessRights, AesKey, Aid, CommMode, Desfire, Error as DfError, Transport};
use zeroize::Zeroizing;

use crate::Error;
use crate::entry::{self, Kind, Meta, Plain};
use crate::header::{Factor, Header, Opened, PREFIX_LEN, SlotKind, fingerprint};
use crate::kdf::VaultKeys;
use crate::secmem::{Locked, SealedStore, getrandom_fill};
use crate::share::Secret;

/// AID of the DESFireVault application.
pub const VAULT_AID: Aid = Aid(0xF0DF56);
/// AID used by developer self-tests, so a test can never touch a real vault.
pub const TEST_VAULT_AID: Aid = Aid(0xF0DF57);

static ACTIVE_AID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(VAULT_AID.0);

/// The application ID vault operations use ([`VAULT_AID`] unless switched
/// with [`use_test_application`]).
pub fn active_aid() -> Aid {
    Aid(ACTIVE_AID.load(std::sync::atomic::Ordering::Relaxed))
}

/// Developer tests only: run all vault operations of this process against
/// [`TEST_VAULT_AID`] instead of the real vault application.
pub fn use_test_application() {
    use_test_application_aid(TEST_VAULT_AID);
}

/// Developer tests only: like [`use_test_application`] with a specific AID
/// from the test range `F0DF57..=F0DF5F`.
pub fn use_test_application_aid(aid: Aid) {
    assert!((0xF0DF57..=0xF0DF5F).contains(&aid.0), "not a test AID");
    ACTIVE_AID.store(aid.0, std::sync::atomic::Ordering::Relaxed);
}
pub const HEADER_FILE: u8 = 0x00;
pub const BODY_FILE: u8 = 0x01;
/// Header file size (fits a password slot, a recovery slot and several FIDO2 keys).
pub const HEADER_SIZE: u32 = 768;
/// Largest header size accepted when reading a card.
const MAX_HEADER_SIZE: u32 = 4096;

/// File sizes of a new vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub header: u32,
    pub body: u32,
}
/// Application key settings: keys changeable with key 0, config changeable,
/// no free file creation, free directory listing (file IDs and sizes are not
/// secret; the header is public anyway).
const KEY_SETTINGS: u8 = 0x0B;
/// Card overhead of an application with 3 AES keys (measured 96–128 on EV3).
const APP_OVERHEAD: u32 = 128;
/// Memory left untouched, so the card stays usable for something small.
const RESERVE: u32 = 128;
const MIN_BODY: u32 = 256;

const APP_ZERO_KEY: [u8; 16] = [0; 16]; // initial key of every new application (NXP spec)

fn df(e: DfError) -> Error {
    Error::Card(e)
}

/// What [`probe`] found on the card.
pub enum CardState {
    /// No DESFireVault application.
    Empty { free: u32 },
    /// A vault; needs one of its slots to unlock.
    Vault(Header),
    /// A DESFireVault application without a valid header: a setup that was
    /// interrupted before the first save. See [`cleanup_unfinished`].
    Unfinished,
}

/// How often [`probe`] reads again before it calls a vault unfinished.
const UNFINISHED_CHECKS: usize = 3;

/// Read the public header (no authentication). Retried after radio
/// glitches; a header that cannot be read counts as an unfinished setup
/// only when it stays so over several reads, so one bad moment does not
/// turn a vault into "unfinished".
pub fn probe<T: Transport>(d: &mut Desfire<T>) -> Result<CardState, Error> {
    let mut state = retrying(d, probe_once)?;
    for _ in 1..UNFINISHED_CHECKS {
        if !matches!(state, CardState::Unfinished) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = d.reconnect();
        state = retrying(d, probe_once)?;
    }
    Ok(state)
}

fn probe_once<T: Transport>(d: &mut Desfire<T>) -> Result<CardState, Error> {
    if !app_exists(d)? {
        d.select_application(Aid::PICC)?;
        return Ok(CardState::Empty {
            free: d.free_memory()?,
        });
    }
    match read_header(d) {
        Ok(h) => Ok(CardState::Vault(h)),
        Err(Error::Format(_)) | Err(Error::Card(DfError::Status { sw2: 0xF0, .. })) => {
            Ok(CardState::Unfinished)
        }
        Err(e) => Err(e),
    }
}

/// The ID of the vault on the card (public, no key needed), `None` if the
/// card holds no vault. Recognises a card whose UID is random: it shows a
/// new UID at every contact, its vault ID stays.
pub fn vault_id<T: Transport>(d: &mut Desfire<T>) -> Result<Option<[u8; 16]>, Error> {
    retrying(d, |d| {
        if !app_exists(d)? {
            return Ok(None);
        }
        // magic(4) | len(2) | version(1) | vault_id(16) in both versions.
        let p = match d.read_data(HEADER_FILE, 0, (PREFIX_LEN + 17) as u32, CommMode::Plain) {
            Ok(p) => p,
            Err(DfError::Status { sw2: 0xF0, .. }) => return Ok(None),
            Err(e) => return Err(df(e)),
        };
        if Header::encoded_len(&p).is_none() || p.len() < PREFIX_LEN + 17 {
            return Ok(None);
        }
        Ok(Some(
            p[PREFIX_LEN + 1..PREFIX_LEN + 17]
                .try_into()
                .expect("16 bytes"),
        ))
    })
}

fn read_header<T: Transport>(d: &mut Desfire<T>) -> Result<Header, Error> {
    let prefix = d.read_data(HEADER_FILE, 0, PREFIX_LEN as u32, CommMode::Plain)?;
    let len = Header::encoded_len(&prefix).ok_or(Error::Format("no valid header"))?;
    if len > MAX_HEADER_SIZE as usize {
        return Err(Error::Format("header length out of range"));
    }
    let raw = d.read_data(HEADER_FILE, 0, len as u32, CommMode::Plain)?;
    Header::decode(&raw)
}

/// Body file size for a card with `free` bytes (backup files take twice the size).
pub fn body_size_for(free: u32) -> Option<u32> {
    let fixed = needed(Layout {
        header: HEADER_SIZE,
        body: 0,
    }) + RESERVE;
    let size = free.checked_sub(fixed)? / 2 / 32 * 32;
    (size >= MIN_BODY).then_some(size)
}

/// An unlocked vault. Dropping it wipes all keys and secrets.
pub struct Vault {
    header: Header,
    secret: Secret,
    /// Slot fingerprint -> KEK, for every slot whose KEK is known (stored in
    /// the body, or from the factors used in this session).
    keks: Vec<([u8; 32], Locked)>,
    /// Slot fingerprint -> user-given name.
    names: Vec<([u8; 32], String)>,
    /// Vault options (`entry::FLAG_*`), stored in the encrypted body.
    flags: u8,
    /// SSH key entries for the SSH agent (ids), stored in the body.
    agent: Vec<u32>,
    keys: VaultKeys,
    header_size: u32,
    body_size: u32,
    next_id: u32,
    meta: Vec<Meta>,
    /// Payloads, encrypted in RAM; index matches `meta`.
    store: SealedStore,
    handles: Vec<usize>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("entries", &self.meta.len())
            .finish_non_exhaustive()
    }
}

impl Vault {
    pub fn entries(&self) -> &[Meta] {
        &self.meta
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// How many unlock methods open the vault together: 1 or 2.
    pub fn threshold(&self) -> u8 {
        self.header.threshold
    }

    /// Body capacity and bytes in use (both in bytes).
    pub fn capacity(&self) -> (usize, usize) {
        (self.body_size as usize, self.sealed_size())
    }

    /// Decrypt one entry's payload. Drop the result as soon as possible.
    pub fn reveal(&self, id: u32) -> Option<Zeroizing<Vec<u8>>> {
        let i = self.meta.iter().position(|m| m.id == id)?;
        self.store.reveal(self.handles[i])
    }

    fn plain(&self) -> Plain {
        let mut p = Plain {
            next_id: self.next_id,
            entries: self
                .meta
                .iter()
                .zip(&self.handles)
                .map(|(m, h)| (m.clone(), self.store.reveal(*h).expect("sealed payload")))
                .collect(),
            keks: Vec::new(),
            names: self
                .names
                .iter()
                .filter(|(fp, _)| {
                    self.header
                        .slots
                        .iter()
                        .any(|s| fingerprint(&s.kind) == *fp)
                })
                .cloned()
                .collect(),
            flags: self.flags,
            agent: self
                .agent
                .iter()
                .copied()
                .filter(|id| self.meta.iter().any(|m| m.id == *id))
                .collect(),
        };
        // KEKs of the current slots, if they still fit into the body
        // (without them, switching two-factor asks for those methods).
        let keks: Vec<_> = self
            .header
            .slots
            .iter()
            .filter_map(|s| {
                let fp = fingerprint(&s.kind);
                self.keks.iter().find(|(f, _)| *f == fp).map(|(_, k)| {
                    let mut a = Zeroizing::new([0u8; 32]);
                    a.copy_from_slice(k.as_ref());
                    (fp, a)
                })
            })
            .collect();
        let without = 2 + 24 + p.encode().len() + 16;
        if without + keks.len() * 64 <= self.body_size as usize {
            p.keks = keks;
        }
        p
    }

    fn remember_kek(&mut self, kind: &SlotKind, kek: &Locked) {
        let fp = fingerprint(kind);
        self.keks.retain(|(f, _)| *f != fp);
        self.keks.push((fp, Locked::from_slice(kek.as_ref())));
    }

    /// The network should be down while this vault is open (an option of
    /// this vault, so it travels with the card). The app asks before it
    /// shows anything, see the `netguard` crate.
    pub fn offline(&self) -> bool {
        self.flags & entry::FLAG_OFFLINE != 0
    }

    /// Switch the offline option. Call [`Vault::save`].
    pub fn set_offline(&mut self, on: bool) -> Result<(), Error> {
        let old = self.flags;
        if on {
            self.flags |= entry::FLAG_OFFLINE;
        } else {
            self.flags &= !entry::FLAG_OFFLINE;
        }
        if self.sealed_size() > self.body_size as usize {
            self.flags = old;
            return Err(Error::Full);
        }
        Ok(())
    }

    /// SSH key entries the user wants in the SSH agent while the vault is
    /// open and the card is on the reader.
    pub fn agent_entries(&self) -> Vec<u32> {
        self.agent
            .iter()
            .copied()
            .filter(|id| {
                self.meta
                    .iter()
                    .any(|m| m.id == *id && m.kind == Kind::SshKey)
            })
            .collect()
    }

    /// Load entry `id` (an SSH key) into the SSH agent or not. Call
    /// [`Vault::save`].
    pub fn set_agent(&mut self, id: u32, on: bool) -> Result<(), Error> {
        if !self
            .meta
            .iter()
            .any(|m| m.id == id && m.kind == Kind::SshKey)
        {
            return Err(Error::Invalid("only SSH keys go into the SSH agent".into()));
        }
        let old = self.agent.clone();
        self.agent.retain(|x| *x != id);
        if on {
            self.agent.push(id);
        }
        if self.sealed_size() > self.body_size as usize {
            self.agent = old;
            return Err(Error::Full);
        }
        Ok(())
    }

    /// The name the user gave slot `index`, if any.
    pub fn slot_name(&self, index: usize) -> Option<&str> {
        self.name_for(&self.header.slots.get(index)?.kind)
    }

    /// The name the user gave the slot with these parameters, if any.
    pub fn name_for(&self, kind: &SlotKind) -> Option<&str> {
        let fp = fingerprint(kind);
        self.names
            .iter()
            .find(|(f, _)| *f == fp)
            .map(|(_, n)| n.as_str())
    }

    /// Name slot `index` (empty: remove the name). Call [`Vault::save`].
    pub fn set_slot_name(&mut self, index: usize, name: &str) -> Result<(), Error> {
        let name = name.trim();
        if name.len() > entry::MAX_SLOT_NAME {
            return Err(Error::Invalid(format!(
                "name must be at most {} bytes",
                entry::MAX_SLOT_NAME
            )));
        }
        let fp = fingerprint(
            &self
                .header
                .slots
                .get(index)
                .ok_or(Error::Invalid("no such key slot".into()))?
                .kind,
        );
        let old = self.names.clone();
        self.names.retain(|(f, _)| *f != fp);
        if !name.is_empty() {
            self.names.push((fp, name.to_string()));
        }
        if self.sealed_size() > self.body_size as usize {
            self.names = old;
            return Err(Error::Full);
        }
        Ok(())
    }

    /// Unlock methods whose KEK is not known yet (see [`Vault::set_threshold`]).
    pub fn slots_without_kek(&self) -> Vec<usize> {
        (0..self.header.slots.len())
            .filter(|i| {
                let fp = fingerprint(&self.header.slots[*i].kind);
                !self.keks.iter().any(|(f, _)| *f == fp)
            })
            .collect()
    }

    /// Add an entry in memory; call [`Vault::save`] to write it to the card.
    pub fn add(&mut self, kind: Kind, label: &str, payload: &[u8], now: u64) -> Result<u32, Error> {
        if label.is_empty() || label.len() > entry::MAX_LABEL {
            return Err(Error::Invalid(format!(
                "label must be 1..={} bytes",
                entry::MAX_LABEL
            )));
        }
        if payload.len() > u16::MAX as usize {
            return Err(Error::Invalid("secret too large".into()));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.meta.push(Meta {
            id,
            kind,
            label: label.to_string(),
            created: now,
        });
        self.handles.push(self.store.seal(payload));
        if self.sealed_size() > self.body_size as usize {
            self.meta.pop();
            self.handles.pop();
            self.next_id -= 1;
            return Err(Error::Full);
        }
        Ok(id)
    }

    /// Give entry `id` a new label (issue #23); call [`Vault::save`].
    pub fn rename(&mut self, id: u32, label: &str) -> Result<(), Error> {
        let label = label.trim();
        if label.is_empty() || label.len() > entry::MAX_LABEL {
            return Err(Error::Invalid(format!(
                "label must be 1..={} bytes",
                entry::MAX_LABEL
            )));
        }
        let i = self
            .meta
            .iter()
            .position(|m| m.id == id)
            .ok_or(Error::Invalid("no entry with this id".into()))?;
        let old = std::mem::replace(&mut self.meta[i].label, label.to_string());
        if self.sealed_size() > self.body_size as usize {
            self.meta[i].label = old;
            return Err(Error::Full);
        }
        Ok(())
    }

    /// Remove an entry in memory; call [`Vault::save`] afterwards.
    pub fn remove(&mut self, id: u32) -> bool {
        let Some(i) = self.meta.iter().position(|m| m.id == id) else {
            return false;
        };
        self.meta.remove(i);
        self.handles.remove(i);
        true
    }

    fn sealed_size(&self) -> usize {
        2 + 24 + self.plain().encode().len() + 16
    }

    /// Add a key slot (e.g. a recovery key or a second FIDO2 key).
    pub fn add_slot(&mut self, kind: SlotKind, factor: &Factor<'_>) -> Result<(), Error> {
        let kek = self.header.slot_kek(&kind, factor)?;
        let mut h = self.header.clone();
        h.add_slot_with_kek(kind.clone(), &kek, &self.secret)?;
        if h.encode().len() > self.header_size as usize {
            return Err(Error::Invalid("no room for another key slot".into()));
        }
        self.header = h;
        self.remember_kek(&kind, &kek);
        Ok(())
    }

    /// Replace slot `index` with a new one in a single step (e.g. a password
    /// change). Nothing changes on the card until [`Vault::save`].
    pub fn replace_slot(
        &mut self,
        index: usize,
        kind: SlotKind,
        factor: &Factor<'_>,
    ) -> Result<(), Error> {
        if index >= self.header.slots.len() {
            return Err(Error::Invalid("no such key slot".into()));
        }
        let kek = self.header.slot_kek(&kind, factor)?;
        // The user's name for it stays (it hangs on the slot's parameters).
        let name = self.slot_name(index).map(str::to_string);
        let mut h = self.header.clone();
        h.slots.remove(index);
        h.add_slot_with_kek(kind.clone(), &kek, &self.secret)?;
        // Keep the slot at its position.
        let new = h.slots.pop().expect("just added");
        h.slots.insert(index, new);
        if h.encode().len() > self.header_size as usize {
            return Err(Error::Invalid("no room for this key slot".into()));
        }
        self.header = h;
        self.remember_kek(&kind, &kek);
        if let Some(name) = name {
            let fp = fingerprint(&kind);
            self.names.retain(|(f, _)| *f != fp);
            self.names.push((fp, name));
        }
        Ok(())
    }

    /// Remove a key slot. The last remaining slot cannot be removed, and a
    /// two-factor vault always keeps two.
    pub fn remove_slot(&mut self, index: usize) -> Result<(), Error> {
        if self.header.slots.len() <= usize::from(self.header.threshold) {
            return Err(Error::Invalid(if self.header.threshold == 1 {
                "the last key slot cannot be removed".into()
            } else {
                "a two-factor vault needs at least two unlock methods; switch two-factor off first"
                    .into()
            }));
        }
        if index >= self.header.slots.len() {
            return Err(Error::Invalid("no such key slot".into()));
        }
        self.header.slots.remove(index);
        Ok(())
    }

    /// Switch between "each method alone" (threshold 1) and "two methods
    /// needed" (threshold 2). Every slot is kept and re-wrapped with its
    /// stored KEK; `confirm` are two different slots the user just opened
    /// again (password, key, recovery key) as consent. Slots whose KEK is
    /// not known (made by an older version and not used since) make it fail
    /// with [`Error::MethodsToConfirm`] - give them in `confirm` as well.
    /// The DEK stays, the entries need no re-encryption. Call
    /// [`Vault::save`] (or use [`Vault::change_slots`]) afterwards.
    pub fn set_threshold(&mut self, threshold: u8, confirm: &[Opened]) -> Result<(), Error> {
        if threshold != 1 && threshold != 2 {
            return Err(Error::Invalid("threshold must be 1 or 2".into()));
        }
        let mut distinct: Vec<usize> = confirm.iter().map(|o| o.index).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < 2 {
            return Err(Error::Invalid(
                "confirm with two different unlock methods".into(),
            ));
        }
        if self.header.slots.iter().any(|s| s.kind.is_retired()) {
            return Err(Error::Invalid(
                "this vault has a security key registered in advance, which is no longer supported; remove that unlock method to switch two-factor".into(),
            ));
        }
        if self
            .header
            .slots
            .iter()
            .any(|s| matches!(s.kind, SlotKind::Unknown { .. }))
        {
            return Err(Error::Invalid(
                "this vault has an unlock method from a newer DESFireVault; update it to switch two-factor".into(),
            ));
        }
        if threshold == 2 && self.header.slots.len() < 2 {
            return Err(Error::Invalid(
                "two-factor needs at least two unlock methods".into(),
            ));
        }
        for o in confirm {
            let kind = self
                .header
                .slots
                .get(o.index)
                .ok_or(Error::Invalid("no such key slot".into()))?
                .kind
                .clone();
            self.remember_kek(&kind, &o.kek);
        }
        let missing = self.slots_without_kek();
        if !missing.is_empty() {
            return Err(Error::MethodsToConfirm(
                missing
                    .iter()
                    .map(|i| self.header.slots[*i].kind.label())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
        let secret = if threshold == 2 {
            Secret::two_of_n(self.secret.dek())
        } else {
            Secret::single(self.secret.dek())
        };
        let mut h = self.header.empty_like(threshold);
        for slot in &self.header.slots {
            let fp = fingerprint(&slot.kind);
            let (_, kek) = self
                .keks
                .iter()
                .find(|(f, _)| *f == fp)
                .expect("checked above");
            h.add_slot_with_kek(slot.kind.clone(), kek, &secret)?;
        }
        if h.encode().len() > self.header_size as usize {
            return Err(Error::Invalid("no room for these key slots".into()));
        }
        self.header = h;
        self.secret = secret;
        Ok(())
    }

    /// Change the key slots with `f` and save. If `f` or the save fails, the
    /// vault in memory keeps its previous slots, so it always matches what
    /// the card holds (a failed save never commits on the card).
    pub fn change_slots<T: Transport>(
        &mut self,
        d: &mut Desfire<T>,
        f: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let old_header = self.header.clone();
        let old_secret = self.secret.duplicate();
        let r = f(self).and_then(|()| self.save(d));
        if r.is_err() {
            self.header = old_header;
            self.secret = old_secret;
        }
        r
    }

    /// Write header and body atomically, then read both back and compare.
    ///
    /// Safe against the card leaving the field: nothing changes on the card
    /// before `CommitTransaction`, and the whole sequence is retried after a
    /// reconnect.
    pub fn save<T: Transport>(&self, d: &mut Desfire<T>) -> Result<(), Error> {
        let header = self.header.encode();
        let body = entry::seal_body(
            &self.keys.body,
            &self.header.vault_id,
            &self.plain().encode(),
        );
        if body.len() > self.body_size as usize {
            return Err(Error::Full);
        }
        retrying(d, |d| {
            d.select_application(active_aid())?;
            d.authenticate(2, &self.keys.write)?;
            d.write_data(HEADER_FILE, 0, &header, CommMode::Mac)?;
            d.write_data(BODY_FILE, 0, &body, CommMode::Full)?;
            d.commit_transaction()?;
            Ok(())
        })?;
        retrying(d, |d| self.verify(d, &header, &body))
    }

    fn verify<T: Transport>(
        &self,
        d: &mut Desfire<T>,
        header: &[u8],
        body: &[u8],
    ) -> Result<(), Error> {
        d.select_application(active_aid())?;
        let h = read_header(d)?;
        d.authenticate(1, &self.keys.read)?;
        let b = d.read_data(BODY_FILE, 0, body.len() as u32, CommMode::Full)?;
        if h.encode() != header || b != body {
            return Err(Error::VerifyFailed);
        }
        Ok(())
    }

    /// Securely delete the vault: overwrite body and header twice with
    /// zeros (a backup file keeps two internal copies), then delete the
    /// application. The card's memory is only reclaimed by FormatPICC.
    ///
    /// Every step can be repeated, so an interrupted wipe is simply resumed
    /// after a reconnect. If the card goes away for good, call `wipe` again
    /// later with the same (still unlocked) vault.
    pub fn wipe<T: Transport>(&self, d: &mut Desfire<T>) -> Result<(), Error> {
        let zero_file =
            |d: &mut Desfire<T>, file: u8, size: u32, mode: CommMode| -> Result<(), Error> {
                let zeros = vec![0u8; size as usize];
                for _ in 0..2 {
                    d.select_application(active_aid())?;
                    d.authenticate(2, &self.keys.write)?;
                    d.write_data(file, 0, &zeros, mode)?;
                    d.commit_transaction()?;
                }
                Ok(())
            };
        if !retrying(d, app_exists)? {
            return Ok(()); // already deleted by an earlier, interrupted run
        }
        retrying(d, |d| {
            zero_file(d, BODY_FILE, self.body_size, CommMode::Full)
        })?;
        retrying(d, |d| {
            zero_file(d, HEADER_FILE, self.header_size, CommMode::Mac)
        })?;
        retrying(d, |d| {
            if !app_exists(d)? {
                return Ok(());
            }
            d.select_application(active_aid())?;
            d.authenticate(0, &self.keys.app)?;
            d.delete_application(active_aid())?;
            Ok(())
        })
    }
}

fn app_exists<T: Transport>(d: &mut Desfire<T>) -> Result<bool, Error> {
    match d.select_application(active_aid()) {
        Ok(()) => Ok(true),
        Err(DfError::Status { sw2: 0xA0, .. }) => Ok(false),
        Err(e) => Err(df(e)),
    }
}

impl From<DfError> for Error {
    fn from(e: DfError) -> Self {
        Error::Card(e)
    }
}

/// How often a card operation is attempted before giving up (with pauses
/// of 0.2, 0.4, 0.6, 0.8 s in between).
const ATTEMPTS: usize = 5;

/// Errors after which a reconnect and retry make sense: a radio glitch
/// (see [`desfire::Error::is_glitch`], e.g. ILLEGAL_COMMAND_CODE), or the
/// card lost its session (it then answers AUTHENTICATION_ERROR or
/// INTEGRITY_ERROR to secured commands - the vault's own keys are right,
/// so these are not wrong keys).
fn is_transient(e: &Error) -> bool {
    match e {
        Error::Card(DfError::BadMac) => true,
        Error::Card(e) if e.is_glitch() => true,
        Error::Card(DfError::Status { sw2, .. }) => matches!(sw2, 0xAE | 0x1E),
        _ => false,
    }
}

/// Run `op`; on a transient error reconnect and run it again.
fn retrying<T: Transport, R>(
    d: &mut Desfire<T>,
    mut op: impl FnMut(&mut Desfire<T>) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut last = None;
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200 * attempt as u64));
            if d.reconnect().is_err() {
                last.get_or_insert(Error::CardGone);
                continue;
            }
        }
        match op(d) {
            Ok(r) => return Ok(r),
            Err(e) if is_transient(&e) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(match last {
        Some(Error::Card(DfError::Transport(_))) => Error::CardGone,
        Some(e) => e,
        None => Error::CardGone,
    })
}

/// Create a new vault on an empty card.
///
/// `slots` are the key slots to set up (at least one). The DEK is random and
/// never leaves this process unwrapped. `layout` overrides the automatic file
/// sizes (header [`HEADER_SIZE`], body = all free memory); smaller sizes keep
/// test cards reusable.
///
/// Interruptions are handled: every setup step checks what is already done
/// and continues from there, and the first save is atomic. If the card is
/// removed for good during setup, [`probe`] later reports
/// [`CardState::Unfinished`] and [`cleanup_unfinished`] removes the remains
/// while they are still protected by the initial zero key.
pub fn create<T: Transport>(
    d: &mut Desfire<T>,
    slots: &[(SlotKind, Factor<'_>)],
    layout: Option<Layout>,
) -> Result<Vault, Error> {
    create_with_threshold(d, slots, layout, 1)
}

/// [`create`] for a vault that needs `threshold` (1 or 2) of its methods.
pub fn create_with_threshold<T: Transport>(
    d: &mut Desfire<T>,
    slots: &[(SlotKind, Factor<'_>)],
    layout: Option<Layout>,
    threshold: u8,
) -> Result<Vault, Error> {
    if slots.is_empty() {
        return Err(Error::Invalid("at least one key slot is required".into()));
    }
    if threshold != 1 && threshold != 2 {
        return Err(Error::Invalid("threshold must be 1 or 2".into()));
    }
    if slots.len() < usize::from(threshold) {
        return Err(Error::Invalid(
            "two-factor needs at least two unlock methods".into(),
        ));
    }
    let free = match probe(d)? {
        CardState::Empty { free } => free,
        CardState::Vault(_) => return Err(Error::Invalid("the card already holds a vault".into())),
        CardState::Unfinished => return Err(Error::Unfinished),
    };
    let Layout {
        header: header_size,
        body: body_size,
    } = match layout {
        None => Layout {
            header: HEADER_SIZE,
            body: body_size_for(free).ok_or(Error::Invalid(format!(
                "not enough free memory on the card ({free} bytes)"
            )))?,
        },
        Some(l) => {
            let l = Layout {
                header: l.header.div_ceil(32) * 32,
                body: l.body.div_ceil(32) * 32,
            };
            if l.body < MIN_BODY || l.header < 128 || l.header > MAX_HEADER_SIZE {
                return Err(Error::Invalid(format!(
                    "body must be at least {MIN_BODY} bytes, header 128..={MAX_HEADER_SIZE}"
                )));
            }
            if needed(l) > free {
                return Err(Error::Invalid(format!(
                    "not enough free memory on the card ({free} bytes)"
                )));
            }
            l
        }
    };

    let mut dek = Locked::new(32);
    getrandom_fill(dek.as_mut());
    let secret = if threshold == 2 {
        Secret::two_of_n(&dek)
    } else {
        Secret::single(&dek)
    };
    let mut header = Header::new().empty_like(threshold);
    let mut keks = Vec::new();
    for (kind, factor) in slots {
        let kek = header.slot_kek(kind, factor)?;
        header.add_slot_with_kek(kind.clone(), &kek, &secret)?;
        keks.push((fingerprint(kind), kek));
    }
    if header.encode().len() > header_size as usize {
        return Err(Error::Invalid("too many key slots".into()));
    }
    let keys = VaultKeys::derive(&dek, &header.vault_id);

    retrying(d, |d| {
        if !app_exists(d)? {
            d.select_application(Aid::PICC)?;
            d.create_application(active_aid(), KEY_SETTINGS, 3)?;
        }
        setup_app(d, &keys, header_size, body_size)
    })?;

    let vault = Vault {
        header,
        secret,
        keks,
        names: Vec::new(),
        flags: 0,
        agent: Vec::new(),
        keys,
        header_size,
        body_size,
        next_id: 1,
        meta: Vec::new(),
        store: SealedStore::new(),
        handles: Vec::new(),
    };
    if let Err(e) = vault.save(d) {
        // The application is set up with our keys, which exist only in this
        // process. Roll back while we still know them, or the card would keep
        // an application nobody can open or delete (short of FormatPICC).
        let _ = retrying(d, |d| {
            if !app_exists(d)? {
                return Ok(());
            }
            d.select_application(active_aid())?;
            d.authenticate(0, &vault.keys.app)?;
            d.delete_application(active_aid())?;
            Ok(())
        });
        return Err(e);
    }
    Ok(vault)
}

/// A card offered for a copy of the vault ([`Vault::clone_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneTarget {
    /// No application on it (factory new or formatted) and memory enough.
    Ready { free: u32 },
    /// It holds applications: wipe or format it first, or take a fresh card.
    NotEmpty { applications: usize },
    /// Its application directory can only be read with its PICC key, so
    /// what is on it is unknown.
    Hidden,
    /// Too little free memory for this vault.
    TooSmall { free: u32, needed: u32 },
}

impl Vault {
    /// Card memory a copy of this vault needs.
    pub fn clone_needs(&self) -> u32 {
        needed(Layout {
            header: self.header_size,
            body: self.body_size,
        })
    }

    /// Look at the card `d` as a target for a copy: only an empty card
    /// (no application at all) with enough memory is accepted, so nothing
    /// else can be overwritten by mistake.
    pub fn check_clone_target<T: Transport>(
        &self,
        d: &mut Desfire<T>,
    ) -> Result<CloneTarget, Error> {
        let needed = self.clone_needs();
        retrying(d, |d| {
            d.select_application(Aid::PICC)?;
            let apps = match d.get_application_ids() {
                Ok(a) => a,
                Err(e) if desfire::picc::needs_picc_key(&e) => return Ok(CloneTarget::Hidden),
                Err(e) => return Err(df(e)),
            };
            if !apps.is_empty() {
                return Ok(CloneTarget::NotEmpty {
                    applications: apps.len(),
                });
            }
            let free = d.free_memory()?;
            Ok(if free < needed {
                CloneTarget::TooSmall { free, needed }
            } else {
                CloneTarget::Ready { free }
            })
        })
    }

    /// Write an exact copy of this vault to the empty card `d`: same
    /// header (every unlock method, two-factor), same vault ID and keys,
    /// same entries, names and options. Every unlock method then opens both
    /// cards. Changes made later on one card do not reach the other.
    /// Refuses any card that is not [`CloneTarget::Ready`].
    pub fn clone_to<T: Transport>(&self, d: &mut Desfire<T>) -> Result<(), Error> {
        match self.check_clone_target(d)? {
            CloneTarget::Ready { .. } => {}
            CloneTarget::NotEmpty { .. } => {
                return Err(Error::Invalid(
                    "the new card is not empty - wipe it with DESFireVault first (or format it), or take a fresh card".into(),
                ));
            }
            CloneTarget::Hidden => {
                return Err(Error::Invalid(
                    "the new card hides its applications - format it with DESFireVault first, or take a fresh card".into(),
                ));
            }
            CloneTarget::TooSmall { free, needed } => {
                return Err(Error::Invalid(format!(
                    "the new card has {free} bytes free, the vault needs {needed}"
                )));
            }
        }
        let (header_size, body_size) = (self.header_size, self.body_size);
        retrying(d, |d| {
            if !app_exists(d)? {
                d.select_application(Aid::PICC)?;
                d.create_application(active_aid(), KEY_SETTINGS, 3)?;
            }
            setup_app(d, &self.keys, header_size, body_size)
        })?;
        if let Err(e) = self.save(d) {
            // Roll back as in create(): only we know the keys.
            let _ = retrying(d, |d| {
                if !app_exists(d)? {
                    return Ok(());
                }
                d.select_application(active_aid())?;
                d.authenticate(0, &self.keys.app)?;
                d.delete_application(active_aid())?;
                Ok(())
            });
            return Err(e);
        }
        Ok(())
    }
}

// ---- Backup file (issue #18) ----------------------------------------------

/// Start of a backup file; the last digit is the format version.
const BACKUP_MAGIC: &[u8; 8] = b"DFVBAK01";

/// A vault backup read from a file. Like the card it holds the header (the
/// unlock methods) and the body, encrypted exactly as on the card: the file
/// is worth as much as the card without its unlock methods. Open it with
/// [`Backup::open`], then write it to an empty card with
/// [`Vault::clone_to`].
pub struct Backup {
    pub header: Header,
    header_size: u32,
    body_size: u32,
    sealed: Vec<u8>,
}

impl Vault {
    /// This vault as a backup file: layout, header and body (sealed under
    /// the vault's body key, as on the card) and a SHA-256 checksum that
    /// catches a damaged or cut-off file (not a security feature: the
    /// header and the body carry their own authentication).
    pub fn backup(&self) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let header = self.header.encode();
        let sealed = entry::seal_body(
            &self.keys.body,
            &self.header.vault_id,
            &self.plain().encode(),
        );
        let mut o = BACKUP_MAGIC.to_vec();
        o.extend_from_slice(&self.header_size.to_le_bytes());
        o.extend_from_slice(&self.body_size.to_le_bytes());
        o.extend_from_slice(&(header.len() as u32).to_le_bytes());
        o.extend_from_slice(&header);
        o.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        o.extend_from_slice(&sealed);
        let sum = Sha256::digest(&o);
        o.extend_from_slice(&sum);
        o
    }
}

impl Backup {
    /// Read a backup file (checks format and checksum, not the secrets).
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        use sha2::{Digest, Sha256};
        if b.len() < BACKUP_MAGIC.len() + 16 + 32 || &b[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
            return Err(Error::Invalid("not a DESFireVault backup file".into()));
        }
        let (data, sum) = b.split_at(b.len() - 32);
        if Sha256::digest(data).as_slice() != sum {
            return Err(Error::Invalid(
                "the backup file is damaged (checksum)".into(),
            ));
        }
        let mut r = crate::header::Reader {
            b: &data[BACKUP_MAGIC.len()..],
        };
        let header_size = r.u32()?;
        let body_size = r.u32()?;
        let n = r.u32()? as usize;
        let header_bytes = r.take(n)?;
        let n = r.u32()? as usize;
        let sealed = r.take(n)?.to_vec();
        if !r.b.is_empty()
            || header_bytes.len() > header_size as usize
            || sealed.len() > body_size as usize
        {
            return Err(Error::Format("backup layout"));
        }
        Ok(Self {
            header: Header::decode(header_bytes)?,
            header_size,
            body_size,
            sealed,
        })
    }

    /// Open the backup with unlock methods, as for a card (two for a
    /// two-factor vault). The vault is not on any card yet.
    pub fn open(&self, opened: Vec<Opened>) -> Result<Vault, Error> {
        let secret = self.header.combine(&opened)?;
        let keys = VaultKeys::derive(secret.dek(), &self.header.vault_id);
        let mut v = vault_from_sealed(
            self.header.clone(),
            secret,
            keys,
            self.header_size,
            self.body_size,
            &self.sealed,
        )?;
        for o in &opened {
            if let Some(kind) = v.header.slots.get(o.index).map(|s| s.kind.clone()) {
                v.remember_kek(&kind, &o.kek);
            }
        }
        Ok(v)
    }
}

/// Card memory a vault with this layout needs (measured on EV3: application/// Card memory a vault with this layout needs (measured on EV3: application
/// with 3 AES keys 96–128 bytes, backup file 2 × size + 32).
fn needed(l: Layout) -> u32 {
    APP_OVERHEAD + 2 * l.header + 32 + 2 * l.body + 32
}

/// Files and keys of a freshly created application. Idempotent: works out
/// from the card's state which steps are already done.
fn setup_app<T: Transport>(
    d: &mut Desfire<T>,
    keys: &VaultKeys,
    header_size: u32,
    body_size: u32,
) -> Result<(), Error> {
    let zero = AesKey(APP_ZERO_KEY);
    d.select_application(active_aid())?;
    match d.authenticate(0, &zero) {
        Ok(_) => {}
        Err(DfError::Status { sw2: 0xAE, .. }) => {
            // Key 0 is no longer the zero key. It is changed last, so the
            // setup is complete if our key 0 works.
            d.select_application(active_aid())?;
            d.authenticate(0, &keys.app)?;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }
    let files = d.get_file_ids()?;
    let deny = AccessRights::DENY;
    if !files.contains(&HEADER_FILE) {
        d.create_backup_data_file(
            HEADER_FILE,
            CommMode::Mac,
            AccessRights {
                read: AccessRights::FREE,
                write: 2,
                read_write: deny,
                change: 0,
            },
            header_size,
        )?;
    }
    if !files.contains(&BODY_FILE) {
        d.create_backup_data_file(
            BODY_FILE,
            CommMode::Full,
            AccessRights {
                read: 1,
                write: 2,
                read_write: deny,
                change: 0,
            },
            body_size,
        )?;
    }
    // New keys get version 1; version 0 means still the zero key.
    for (no, key) in [(1u8, &keys.read), (2, &keys.write)] {
        if d.get_key_version(no)? == 0 {
            d.change_key(no, key, 1, Some(&zero))?;
        }
    }
    d.change_key(0, &keys.app, 1, None)?;
    Ok(())
}

/// Remove an interrupted setup ([`CardState::Unfinished`]). Only possible
/// while the application still has its initial zero key 0; after that the
/// keys are known only to the process that was setting it up.
pub fn cleanup_unfinished<T: Transport>(d: &mut Desfire<T>) -> Result<(), Error> {
    retrying(d, |d| {
        if !app_exists(d)? {
            return Ok(());
        }
        match d.authenticate(0, &AesKey(APP_ZERO_KEY)) {
            Ok(_) => {
                d.delete_application(active_aid())?;
                Ok(())
            }
            Err(DfError::Status { sw2: 0xAE, .. }) => Err(Error::Invalid(
                "the unfinished vault is already protected by its own keys; only FormatPICC (with your PICC master key) can remove it".into(),
            )),
            Err(e) => Err(e.into()),
        }
    })
}

/// Unlock with a factor: unwrap the DEK, authenticate, read and decrypt the
/// body. A two-factor vault needs [`unlock_factors`].
pub fn unlock<T: Transport>(
    d: &mut Desfire<T>,
    header: Header,
    factor: &Factor<'_>,
) -> Result<Vault, Error> {
    unlock_factors(d, header, std::slice::from_ref(factor))
}

/// Unlock with one or more factors (two for a two-factor vault).
pub fn unlock_factors<T: Transport>(
    d: &mut Desfire<T>,
    header: Header,
    factors: &[Factor<'_>],
) -> Result<Vault, Error> {
    let mut opened = Vec::new();
    for f in factors {
        opened.push(header.find_slot(f)?);
    }
    unlock_opened(d, header, opened)
}

/// Unlock with slots already opened elsewhere, e.g. a security key's slot
/// from [`crate::fido::open`] plus a password slot from [`Header::find_slot`].
pub fn unlock_opened<T: Transport>(
    d: &mut Desfire<T>,
    header: Header,
    opened: Vec<Opened>,
) -> Result<Vault, Error> {
    let secret = header.combine(&opened)?;
    let mut v = unlock_with_secret(d, header, secret)?;
    for o in &opened {
        if let Some(kind) = v.header.slots.get(o.index).map(|s| s.kind.clone()) {
            v.remember_kek(&kind, &o.kek);
        }
    }
    Ok(v)
}

/// Unlock with an already unwrapped DEK of a single-method vault.
pub fn unlock_with_dek<T: Transport>(
    d: &mut Desfire<T>,
    header: Header,
    dek: Locked,
) -> Result<Vault, Error> {
    if header.threshold != 1 {
        return Err(Error::NeedSecondMethod);
    }
    unlock_with_secret(d, header, Secret::single(&dek))
}

fn unlock_with_secret<T: Transport>(
    d: &mut Desfire<T>,
    header: Header,
    secret: Secret,
) -> Result<Vault, Error> {
    let keys = VaultKeys::derive(secret.dek(), &header.vault_id);
    let (header_size, body_size, sealed) = retrying(d, |d| {
        d.select_application(active_aid())?;
        let header_size = d.get_file_settings(HEADER_FILE)?.size;
        let body_size = d.get_file_settings(BODY_FILE)?.size;
        d.authenticate(1, &keys.read)?;
        let prefix = d.read_data(BODY_FILE, 0, 2, CommMode::Full)?;
        let len = entry::sealed_len(&prefix);
        if len > body_size as usize {
            return Err(Error::Corrupt);
        }
        let sealed = d.read_data(BODY_FILE, 0, len as u32, CommMode::Full)?;
        Ok((header_size, body_size, sealed))
    })?;
    vault_from_sealed(header, secret, keys, header_size, body_size, &sealed)
}

/// The open vault from its header, secret and sealed body (read from a card
/// or from a backup file).
fn vault_from_sealed(
    header: Header,
    secret: Secret,
    keys: VaultKeys,
    header_size: u32,
    body_size: u32,
    sealed: &[u8],
) -> Result<Vault, Error> {
    let plain = Plain::decode(&entry::open_body(&keys.body, &header.vault_id, sealed)?)?;

    let mut store = SealedStore::new();
    let mut meta = Vec::with_capacity(plain.entries.len());
    let mut handles = Vec::with_capacity(plain.entries.len());
    for (m, payload) in &plain.entries {
        meta.push(m.clone());
        handles.push(store.seal(payload));
    }
    let keks = plain
        .keks
        .iter()
        .map(|(fp, k)| (*fp, Locked::from_slice(&k[..])))
        .collect();
    Ok(Vault {
        header,
        secret,
        keks,
        names: plain.names.clone(),
        flags: plain.flags,
        agent: plain.agent.clone(),
        keys,
        header_size,
        body_size,
        next_id: plain.next_id,
        meta,
        store,
        handles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::KIND_RETIRED_REGISTERED;
    use crate::kdf::Argon2Params;
    use desfire::mock::MockCard;

    fn pw(salt: u8) -> SlotKind {
        SlotKind::Password {
            salt: [salt; 16],
            params: Argon2Params::MINIMUM,
        }
    }

    /// A slot of the retired kind 4 as 1.2.5 to 1.2.11 wrote it:
    /// credential ID, salt, flags, two compressed P-256 points, then nonce
    /// and wrapped key. Taken out of a header so the test needs no access
    /// to the slot's private fields.
    fn retired_slot() -> crate::header::Slot {
        let mut raw = Header::new().encode();
        let mut p = vec![16u8];
        p.extend_from_slice(&[0x11; 16]); // credential ID
        p.extend_from_slice(&[0x22; 32]); // hmac salt
        p.push(0); // no PIN
        p.extend_from_slice(&[0x02; 33]); // registered public key
        p.extend_from_slice(&[0x03; 33]); // ephemeral public key
        p.extend_from_slice(&[0xAB; 24 + 48]); // nonce, wrapped DEK
        raw.push(KIND_RETIRED_REGISTERED);
        raw.extend_from_slice(&(p.len() as u16).to_le_bytes());
        raw.extend_from_slice(&p);
        raw[PREFIX_LEN + 1 + 16] += 1; // one slot more
        let len = (raw.len() - PREFIX_LEN) as u16;
        raw[4..6].copy_from_slice(&len.to_le_bytes());
        Header::decode(&raw).unwrap().slots.remove(0)
    }

    #[test]
    fn retired_registered_slot_is_kept_until_removed() {
        // A vault from 1.2.5 to 1.2.11 with a key registered in advance
        // (#30, retired in #35): it opens with its other methods, shows the
        // slot as retired, refuses to switch two-factor until it is removed.
        let mut card = MockCard::new(8192);
        let layout = Some(Layout {
            header: 768,
            body: 512,
        });
        let mut v = create(
            &mut Desfire::new(&mut card),
            &[
                (pw(1), Factor::Password(b"pw")),
                (pw(2), Factor::Password(b"other")),
            ],
            layout,
        )
        .unwrap();
        v.header.slots.push(retired_slot());
        v.save(&mut Desfire::new(&mut card)).unwrap();
        drop(v);

        let header = |card: &mut MockCard| match probe(&mut Desfire::new(card)).unwrap() {
            CardState::Vault(h) => h,
            _ => panic!("no vault"),
        };
        let h = header(&mut card);
        assert_eq!(h.slots.len(), 3);
        assert!(h.slots[2].kind.is_retired());
        assert_eq!(
            h.slots[2].kind.label(),
            "security key registered in advance (no longer supported)"
        );

        let mut v = unlock(
            &mut Desfire::new(&mut card),
            h.clone(),
            &Factor::Password(b"pw"),
        )
        .unwrap();
        let a = h.find_slot(&Factor::Password(b"pw")).unwrap();
        let b = h.find_slot(&Factor::Password(b"other")).unwrap();
        let Err(Error::Invalid(msg)) = v.set_threshold(2, &[a, b]) else {
            panic!("two-factor must be refused with a retired slot");
        };
        assert!(msg.contains("no longer supported"), "{msg}");

        // Removing it is the way out; afterwards two-factor works.
        v.change_slots(&mut Desfire::new(&mut card), |v| v.remove_slot(2))
            .unwrap();
        let h = header(&mut card);
        assert_eq!(h.slots.len(), 2);
        assert!(h.slots.iter().all(|s| !s.kind.is_retired()));
        let a = h.find_slot(&Factor::Password(b"pw")).unwrap();
        let b = h.find_slot(&Factor::Password(b"other")).unwrap();
        v.change_slots(&mut Desfire::new(&mut card), |v| {
            v.set_threshold(2, &[a, b])
        })
        .unwrap();
        assert_eq!(header(&mut card).threshold, 2);
    }
}
