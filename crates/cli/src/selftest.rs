//! Hardware self-test for the DESFire layer (developer use only).
//!
//! Works exclusively inside a temporary application `TEST_AID`. The PICC
//! master key and the card configuration are never touched. Test keys are
//! random per run and printed, so a run that dies half-way can be cleaned up
//! with `--cleanup <key0>`.

use anyhow::{Context, Result, bail, ensure};
use desfire::crypto::{self, AesKey};
use desfire::{AccessRights, Aid, CommMode, Desfire, Error};
use pm3::Proxmark3;

/// Temporary application used only by this test.
pub const TEST_AID: Aid = Aid(0xF0DF7E);
const FILE: u8 = 0x01;
const FILE_SIZE: u32 = 64;

/// Refuse to write unless the card's UID is listed in `dev-cards.local`
/// (repository root or current directory). Protects implants and cards with
/// real data from developer tests.
pub fn ensure_dev_card(uid: &[u8]) -> Result<()> {
    let uid = hex::encode_upper(uid);
    let list = ["dev-cards.local", "../dev-cards.local"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let allowed = list
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter_map(|l| l.split_whitespace().next())
        .any(|u| u.eq_ignore_ascii_case(&uid));
    if !allowed {
        bail!(
            "card {uid} is not listed in dev-cards.local; developer tests only write to\n\
             cards listed there (never an implant or a card with real data)"
        );
    }
    Ok(())
}

fn step(n: &str, what: &str) {
    println!("  [{n}] {what}");
}

fn hexkey(k: &AesKey) -> String {
    hex::encode_upper(k.0)
}

fn parse_key(s: &str) -> Result<AesKey> {
    let b = hex::decode(s).context("key must be hex")?;
    let a: [u8; 16] = b
        .try_into()
        .map_err(|_| anyhow::anyhow!("key must be 16 bytes"))?;
    Ok(AesKey(a))
}

pub fn run(port: &str, stages: u8, cleanup: Option<&str>) -> Result<()> {
    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    let card = pm3.connect().context("selecting card")?;
    println!("Card UID {}", hex::encode_upper(&card.uid));
    ensure_dev_card(&card.uid)?;
    let mut d = Desfire::new(pm3);

    if let Some(k0) = cleanup {
        let k0 = parse_key(k0)?;
        d.select_application(TEST_AID)?;
        d.authenticate(0, &k0).context("auth with given key 0")?;
        d.delete_application(TEST_AID)?;
        println!("Test application {TEST_AID} deleted.");
        return Ok(());
    }

    // ---- Stage 0: baseline --------------------------------------------------
    println!("\nStage 0: baseline (PICC level, read-only)");
    d.select_application(Aid::PICC)?;
    let apps_before = d.get_application_ids().context("GetApplicationIDs")?;
    let free_before = d.free_memory().context("GetFreeMemory")?;
    step(
        "ok",
        &format!(
            "{} application(s) on card, {free_before} bytes free",
            apps_before.len()
        ),
    );
    if apps_before.contains(&TEST_AID) {
        bail!(
            "test application {TEST_AID} already exists (left over from an earlier run).\n\
             Remove it with --cleanup <key0 printed by that run>"
        );
    }

    // ---- Stage 1: application, file, encrypted read/write ---------------------
    println!("\nStage 1: test application + encrypted backup file");
    let zero = AesKey([0u8; 16]); // initial key of every new application (NXP spec)
    d.create_application(TEST_AID, 0x0B, 3)
        .context("CreateApplication")?;
    step(
        "ok",
        &format!("created application {TEST_AID} (3 AES keys)"),
    );

    d.select_application(TEST_AID)?;
    d.authenticate(0, &zero)
        .context("AuthenticateEV2First key 0 (initial zero key)")?;
    step(
        "ok",
        &format!(
            "authenticated with key 0 -> {:?} secure messaging active",
            d.secure_channel().unwrap()
        ),
    );

    let (ks, nk) = d.get_key_settings().context("GetKeySettings (MACed)")?;
    ensure!(nk == 0x83, "unexpected key count/type {nk:02X}");
    step(
        "ok",
        &format!(
            "GetKeySettings (MAC verified): settings {ks:02X}, {} AES keys",
            nk & 0x0F
        ),
    );

    let access = AccessRights {
        read: 1,
        write: 2,
        read_write: 0,
        change: 0,
    };
    d.create_backup_data_file(FILE, CommMode::Full, access, FILE_SIZE)
        .context("CreateBackupDataFile")?;
    let fs = d.get_file_settings(FILE)?;
    ensure!(
        fs.comm == 0x03 && fs.access == access,
        "file settings mismatch: {fs:?}"
    );
    step(
        "ok",
        &format!(
            "backup data file {FILE:02X}: full encryption, {} bytes",
            fs.size
        ),
    );

    let first: [u8; 40] = crypto::random();
    d.write_data(FILE, 0, &first, CommMode::Full)
        .context("WriteData")?;
    d.commit_transaction().context("CommitTransaction")?;
    let back = d
        .read_data(FILE, 0, first.len() as u32, CommMode::Full)
        .context("ReadData")?;
    ensure!(back == first, "read back differs from written data");
    step(
        "ok",
        "WriteData + CommitTransaction + ReadData (encrypted, 40 bytes) match",
    );

    let second: [u8; 40] = crypto::random();
    d.write_data(FILE, 0, &second, CommMode::Full)?;
    d.abort_transaction().context("AbortTransaction")?;
    let back = d.read_data(FILE, 0, first.len() as u32, CommMode::Full)?;
    ensure!(back == first, "uncommitted write became visible");
    step(
        "ok",
        "write without commit is discarded (torn-write protection works)",
    );

    if stages < 2 {
        return finish_with_key(&mut d, &zero, &apps_before, free_before);
    }

    // ---- Stage 2: change keys 1 and 2, check access rights --------------------------
    println!("\nStage 2: change keys 1 and 2, check access rights");
    let k1 = AesKey(crypto::random());
    let k2 = AesKey(crypto::random());
    println!("      test key 1: {}", hexkey(&k1));
    println!("      test key 2: {}", hexkey(&k2));
    d.change_key(1, &k1, 1, Some(&zero))
        .context("ChangeKey 1")?;
    d.change_key(2, &k2, 1, Some(&zero))
        .context("ChangeKey 2")?;
    ensure!(
        d.get_key_version(1)? == 1 && d.get_key_version(2)? == 1,
        "key versions not updated"
    );
    step(
        "ok",
        "ChangeKey 1 and 2 (encrypted, CRC32 + XOR form), key versions = 1",
    );

    d.authenticate(1, &k1).context("auth key 1")?;
    let back = d.read_data(FILE, 0, first.len() as u32, CommMode::Full)?;
    ensure!(back == first, "key 1 read mismatch");
    match d.write_data(FILE, 0, &second, CommMode::Full) {
        // The card answers AUTHENTICATION_ERROR (AE) when the current
        // authentication does not grant the right, PERMISSION_DENIED (9D)
        // when the settings forbid it altogether. Both mean "denied".
        Err(Error::Status {
            sw2: 0xAE | 0x9D, ..
        }) => {}
        other => bail!("key 1 must not be allowed to write, got {other:?}"),
    }
    step("ok", "key 1: read allowed, write denied by the card");

    d.select_application(TEST_AID)?;
    d.authenticate(2, &k2).context("auth key 2")?;
    d.write_data(FILE, 0, &second, CommMode::Full)?;
    d.commit_transaction()?;
    match d.read_data(FILE, 0, 1, CommMode::Full) {
        // The card answers AUTHENTICATION_ERROR (AE) when the current
        // authentication does not grant the right, PERMISSION_DENIED (9D)
        // when the settings forbid it altogether. Both mean "denied".
        Err(Error::Status {
            sw2: 0xAE | 0x9D, ..
        }) => {}
        other => bail!("key 2 must not be allowed to read, got {other:?}"),
    }
    step("ok", "key 2: write allowed, read denied by the card");

    d.select_application(TEST_AID)?;
    match d.authenticate(1, &zero) {
        Err(Error::Status { sw2: 0xAE, .. }) => {}
        other => bail!("old zero key 1 must be rejected, got {other:?}"),
    }
    step("ok", "old key 1 is rejected (AUTHENTICATION_ERROR)");

    d.select_application(TEST_AID)?;
    d.authenticate(1, &k1)?;
    let back = d.read_data(FILE, 0, second.len() as u32, CommMode::Full)?;
    ensure!(
        back == second,
        "data written with key 2 not readable with key 1"
    );
    step("ok", "data written with key 2 is read back with key 1");

    if stages < 3 {
        d.select_application(TEST_AID)?;
        d.authenticate(0, &zero)?;
        return finish_with_key(&mut d, &zero, &apps_before, free_before);
    }

    // ---- Stage 3: change key 0, delete with it ----------------------------------------
    println!("\nStage 3: change application master key, delete application");
    let k0 = AesKey(crypto::random());
    println!(
        "      test key 0: {}  (for --cleanup if this stage fails)",
        hexkey(&k0)
    );
    d.select_application(TEST_AID)?;
    d.authenticate(0, &zero)?;
    d.change_key(0, &k0, 1, None)
        .context("ChangeKey 0 (authenticated key)")?;
    ensure!(
        d.authenticated_key().is_none(),
        "session must end after changing the auth key"
    );
    step("ok", "ChangeKey 0 (session ends as specified)");

    d.select_application(TEST_AID)?;
    match d.authenticate(0, &zero) {
        Err(Error::Status { sw2: 0xAE, .. }) => {}
        other => bail!("old zero key 0 must be rejected, got {other:?}"),
    }
    d.select_application(TEST_AID)?;
    d.authenticate(0, &k0).context("auth with new key 0")?;
    step("ok", "new key 0 works, old key 0 rejected");

    finish_with_key(&mut d, &k0, &apps_before, free_before)
}

/// Delete the test application (authenticated with its key 0) and check that
/// the card is back to its original state.
fn finish_with_key(
    d: &mut Desfire<Proxmark3>,
    _k0: &AesKey,
    apps_before: &[Aid],
    free_before: u32,
) -> Result<()> {
    println!("\nCleanup");
    d.delete_application(TEST_AID)
        .context("DeleteApplication")?;
    d.select_application(Aid::PICC)?;
    let apps_after = d.get_application_ids()?;
    let free_after = d.free_memory()?;
    ensure!(
        apps_after == apps_before,
        "application list differs after cleanup"
    );
    step(
        "ok",
        &format!("test application deleted, {free_after} bytes free (before: {free_before})"),
    );
    if free_after != free_before {
        println!("      note: DESFire only reclaims deleted application memory on FormatPICC;");
        println!("            this is a card property, not a leak in the tool.");
    }
    println!("\nSelf-test passed.");
    Ok(())
}

/// End-to-end vault test on a real card, without user input: random test
/// password, small files (about 1.3 KB of card memory, only reclaimed by
/// FormatPICC). Creates a vault, adds entries, re-presents the card, unlocks
/// with password and recovery key, changes the password, wipes the vault.
fn run_vault_inner(port: &str, creds: &TestCreds) -> Result<()> {
    use std::time::Instant;
    use vault::entry::{self, Kind};
    use vault::{Argon2Params, CardState, Factor, Layout, RecoveryKey, SlotKind};

    fn rand16() -> [u8; 16] {
        crypto::random()
    }
    fn reconnect(d: Desfire<Proxmark3>) -> Result<Desfire<Proxmark3>> {
        let mut pm3 = d.into_inner();
        pm3.drop_field();
        std::thread::sleep(std::time::Duration::from_millis(200));
        pm3.connect().context("card gone?")?;
        Ok(Desfire::new(pm3))
    }

    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    let card = pm3.connect().context("selecting card")?;
    println!("Card UID {}", hex::encode_upper(&card.uid));
    ensure_dev_card(&card.uid)?;
    let mut d = Desfire::new(pm3);

    // Use the first test AID not occupied by an earlier (failed) run.
    let mut chosen = None;
    for a in 0xF0DF57u32..=0xF0DF5F {
        match d.select_application(Aid(a)) {
            Err(desfire::Error::Status { sw2: 0xA0, .. }) => {
                chosen = Some(Aid(a));
                break;
            }
            Ok(()) => println!(
                "  test AID {} is occupied by an earlier run, skipping",
                Aid(a)
            ),
            Err(e) => return Err(e.into()),
        }
    }
    let aid = chosen.context("all test AIDs F0DF57..F0DF5F are occupied")?;
    vault::card::use_test_application_aid(aid);
    println!("  using test AID {aid}");

    let free = match vault::probe(&mut d)? {
        CardState::Empty { free } => free,
        CardState::Vault(_) | CardState::Unfinished => {
            bail!("the card already holds a vault; this test needs a card without one")
        }
    };
    step("ok", &format!("no vault on the card, {free} bytes free"));

    let (pw1, pw2, rk) = (&creds.pw1, &creds.pw2, &creds.rk);
    let t = Instant::now();
    let mut v = vault::create(
        &mut d,
        &[
            (
                SlotKind::Password {
                    salt: rand16(),
                    params: Argon2Params::DEFAULT,
                },
                Factor::Password(pw1.as_bytes()),
            ),
            (SlotKind::Recovery { salt: rand16() }, Factor::Recovery(rk)),
        ],
        Some(Layout {
            header: 256,
            body: 256,
        }),
    )
    .context("create vault")?;
    step(
        "ok",
        &format!(
            "vault created (password + recovery key) and verified in {:.1?}",
            t.elapsed()
        ),
    );

    let seed = entry::bip39_parse(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let seed_id = v.add(Kind::Bip39, "test seed", &seed, 1)?;
    let note_id = v.add(Kind::Text, "test note", b"correct horse battery staple", 2)?;
    let t = Instant::now();
    v.save(&mut d).context("save")?;
    let (cap, used) = v.capacity();
    step(
        "ok",
        &format!(
            "2 entries written, committed, read back ({used}/{cap} bytes) in {:.1?}",
            t.elapsed()
        ),
    );
    drop(v);

    // Card "presented again".
    d = reconnect(d)?;
    let CardState::Vault(h) = vault::probe(&mut d)? else {
        bail!("vault not found after reconnect")
    };
    match vault::unlock(&mut d, h.clone(), &Factor::Password(b"wrong password")) {
        Err(vault::Error::WrongFactor) => {}
        other => bail!(
            "wrong password must be rejected, got {:?}",
            other.map(|_| ())
        ),
    }
    let t = Instant::now();
    let mut v = vault::unlock(&mut d, h, &Factor::Password(pw1.as_bytes())).context("unlock")?;
    ensure!(v.entries().len() == 2, "expected 2 entries");
    ensure!(
        v.reveal(seed_id).unwrap().as_slice() == seed.as_slice(),
        "seed mismatch"
    );
    ensure!(
        v.reveal(note_id).unwrap().as_slice() == b"correct horse battery staple",
        "note mismatch"
    );
    step(
        "ok",
        &format!(
            "re-presented card unlocked with password in {:.1?}, wrong password rejected",
            t.elapsed()
        ),
    );

    // Change password, remove an entry.
    let old = v
        .header()
        .slots
        .iter()
        .position(|s| matches!(s.kind, SlotKind::Password { .. }))
        .unwrap();
    v.replace_slot(
        old,
        SlotKind::Password {
            salt: rand16(),
            params: Argon2Params::DEFAULT,
        },
        &Factor::Password(pw2.as_bytes()),
    )?;
    v.remove(note_id);
    v.save(&mut d)?;
    drop(v);
    step("ok", "password changed, entry removed, saved");

    d = reconnect(d)?;
    let CardState::Vault(h) = vault::probe(&mut d)? else {
        bail!("vault lost")
    };
    ensure!(
        vault::unlock(&mut d, h.clone(), &Factor::Password(pw1.as_bytes())).is_err(),
        "old password still works"
    );
    let v = vault::unlock(&mut d, h.clone(), &Factor::Password(pw2.as_bytes()))?;
    ensure!(v.entries().len() == 1, "expected 1 entry");
    drop(v);
    let rk2 = RecoveryKey::parse(&rk.display())?;
    let mut v = vault::unlock(&mut d, h.clone(), &Factor::Recovery(&rk2))
        .context("unlock with recovery key")?;
    step(
        "ok",
        "old password rejected, new password and recovery key work",
    );

    // Two-factor on, confirmed with both methods; both slots stay.
    let t = Instant::now();
    let confirm = [
        h.find_slot(&Factor::Password(pw2.as_bytes()))?,
        h.find_slot(&Factor::Recovery(&rk2))?,
    ];
    v.change_slots(&mut d, |v| v.set_threshold(2, &confirm))
        .context("two-factor on")?;
    drop(v);
    d = reconnect(d)?;
    let CardState::Vault(h) = vault::probe(&mut d)? else {
        bail!("vault lost")
    };
    ensure!(
        h.threshold == 2 && h.slots.len() == 2,
        "two-factor header wrong"
    );
    match vault::unlock(&mut d, h.clone(), &Factor::Password(pw2.as_bytes())) {
        Err(vault::Error::NeedSecondMethod) => {}
        other => bail!(
            "one method alone must not open a two-factor vault, got {:?}",
            other.map(|_| ())
        ),
    }
    let mut v = vault::unlock_factors(
        &mut d,
        h.clone(),
        &[Factor::Recovery(&rk2), Factor::Password(pw2.as_bytes())],
    )
    .context("unlock two-factor")?;
    ensure!(v.entries().len() == 1, "expected 1 entry after two-factor");
    step(
        "ok",
        &format!(
            "two-factor on: one method refused, password + recovery key open ({:.1?})",
            t.elapsed()
        ),
    );

    // And off again: each method alone opens.
    let confirm = [
        h.find_slot(&Factor::Password(pw2.as_bytes()))?,
        h.find_slot(&Factor::Recovery(&rk2))?,
    ];
    v.change_slots(&mut d, |v| v.set_threshold(1, &confirm))
        .context("two-factor off")?;
    drop(v);
    d = reconnect(d)?;
    let CardState::Vault(h) = vault::probe(&mut d)? else {
        bail!("vault lost")
    };
    ensure!(
        h.threshold == 1 && h.slots.len() == 2,
        "header after two-factor off wrong"
    );
    let mut v = vault::unlock(&mut d, h, &Factor::Password(pw2.as_bytes()))
        .context("unlock after two-factor off")?;
    step(
        "ok",
        "two-factor off: password alone opens again, both methods kept",
    );

    // Option "network off while open" (only the stored flag; the network
    // itself is not touched here).
    ensure!(!v.offline(), "offline option on in a new vault");
    v.set_offline(true)?;
    v.save(&mut d)?;
    drop(v);
    d = reconnect(d)?;
    let CardState::Vault(h) = vault::probe(&mut d)? else {
        bail!("vault lost")
    };
    let v = vault::unlock(&mut d, h, &Factor::Password(pw2.as_bytes()))
        .context("unlock after the offline option")?;
    ensure!(v.offline(), "offline option not stored");
    ensure!(
        v.entries().len() == 1,
        "expected 1 entry after the offline option"
    );
    step("ok", "offline option stored in the vault and read back");

    let t = Instant::now();
    v.wipe(&mut d).context("wipe")?;
    ensure!(
        matches!(vault::probe(&mut d)?, CardState::Empty { .. }),
        "vault still there"
    );
    d.select_application(Aid::PICC)?;
    let free_after = d.free_memory()?;
    step(
        "ok",
        &format!(
            "vault wiped (2x zeros, deleted) in {:.1?}; {free_after} bytes free",
            t.elapsed()
        ),
    );
    println!("\nVault self-test passed.");
    Ok(())
}

/// Random credentials of one vault self-test run.
struct TestCreds {
    pw1: String,
    pw2: String,
    rk: vault::RecoveryKey,
}

/// End-to-end vault test on a real card, without user input. Runs against
/// the separate test application, prints its random test credentials (they
/// protect nothing but test data) and wipes the test vault if anything fails.
pub fn run_vault(port: &str) -> Result<()> {
    use vault::{CardState, Factor};
    vault::card::use_test_application();
    println!("Using a test application from F0DF57..F0DF5F (never the real vault application).");
    let r16 = || hex::encode(crypto::random::<16>());
    let creds = TestCreds {
        pw1: r16(),
        pw2: r16(),
        rk: vault::RecoveryKey::generate(),
    };
    println!(
        "Test credentials: password 1 {}  password 2 {}  recovery key {}",
        creds.pw1,
        creds.pw2,
        creds.rk.display().as_str()
    );
    let result = run_vault_inner(port, &creds);
    if let Err(e) = &result {
        println!("\nTest failed ({e:#}); trying to wipe the test vault ...");
        let cleanup = || -> Result<()> {
            let mut pm3 = Proxmark3::open(port)?;
            pm3.connect()?;
            let mut d = Desfire::new(pm3);
            match vault::probe(&mut d)? {
                CardState::Empty { .. } => Ok(()),
                CardState::Unfinished => Ok(vault::cleanup_unfinished(&mut d)?),
                CardState::Vault(h) if h.threshold == 2 => {
                    let v = vault::unlock_factors(
                        &mut d,
                        h,
                        &[
                            Factor::Password(creds.pw2.as_bytes()),
                            Factor::Recovery(&creds.rk),
                        ],
                    )?;
                    Ok(v.wipe(&mut d)?)
                }
                CardState::Vault(h) => {
                    for f in [
                        Factor::Password(creds.pw1.as_bytes()),
                        Factor::Password(creds.pw2.as_bytes()),
                        Factor::Recovery(&creds.rk),
                    ] {
                        if let Ok(v) = vault::unlock(&mut d, h.clone(), &f) {
                            return Ok(v.wipe(&mut d)?);
                        }
                    }
                    bail!("none of this run's test credentials opens the vault on the card")
                }
            }
        };
        match cleanup() {
            Ok(()) => println!("Test vault removed."),
            Err(e) => println!("Cleanup failed: {e:#}"),
        }
    }
    result
}

/// Wait (up to `secs`) until a card other than `not` - or exactly `want` -
/// is on the reader; returns its UID. The field is off between tries.
fn wait_for_card(
    pm3: &mut Proxmark3,
    not: Option<&[u8]>,
    want: Option<&[u8]>,
    secs: u64,
) -> Result<Vec<u8>> {
    let start = std::time::Instant::now();
    loop {
        if let Ok(c) = pm3.connect() {
            let ok = match (not, want) {
                (_, Some(w)) => c.uid == w,
                (Some(n), None) => c.uid != n,
                (None, None) => true,
            };
            if ok {
                return Ok(c.uid);
            }
        }
        pm3.drop_field();
        ensure!(
            start.elapsed().as_secs() < secs,
            "no matching card within {secs} s"
        );
        std::thread::sleep(std::time::Duration::from_millis(700));
    }
}

/// Developer test of cloning (issue #15) on two real cards: a test vault
/// on the first card, copied to the second (it must hold no application at
/// all), unlocked there and compared, then both test vaults are wiped. Both
/// cards must be listed in dev-cards.local. Needs the user to swap cards.
pub fn run_clone(port: &str) -> Result<()> {
    use std::time::Instant;
    use vault::{Argon2Params, CardState, Factor, Kind, Layout, SlotKind};
    let rand16 = crypto::random::<16>;
    vault::card::use_test_application();
    let pw = hex::encode(crypto::random::<16>());
    println!("Clone self-test (test application F0DF57, test password {pw}).");

    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening {port}"))?;
    println!("Put the FIRST card (the original) on the reader ...");
    let src = wait_for_card(&mut pm3, None, None, 600)?;
    ensure_dev_card(&src)?;
    println!("  original: {}", hex::encode_upper(&src));
    let mut d = Desfire::new(pm3);
    ensure!(
        matches!(vault::probe(&mut d)?, CardState::Empty { .. }),
        "the first card already holds a vault in the test application"
    );
    let mut v = vault::create(
        &mut d,
        &[(
            SlotKind::Password {
                salt: rand16(),
                params: Argon2Params::DEFAULT,
            },
            Factor::Password(pw.as_bytes()),
        )],
        Some(Layout {
            header: 256,
            body: 256,
        }),
    )
    .context("create the test vault")?;
    let id = v.add(Kind::Text, "clone test", b"same on both cards", 1)?;
    v.set_slot_name(0, "test password")?;
    v.set_offline(true)?;
    v.save(&mut d)?;
    step(
        "ok",
        "test vault on the original (password, entry, name, option)",
    );

    let mut pm3 = d.into_inner();
    pm3.drop_field();
    let r = (|| -> Result<()> {
        println!("Now take it away and put the SECOND card (empty) on the reader ...");
        let dst = wait_for_card(&mut pm3, Some(&src), None, 600)?;
        ensure_dev_card(&dst)?;
        println!("  new card: {}", hex::encode_upper(&dst));
        let mut d = Desfire::new(pm3);
        let target = v.check_clone_target(&mut d)?;
        step("ok", &format!("target check: {target:?}"));
        ensure!(
            matches!(target, vault::CloneTarget::Ready { .. }),
            "the second card is not an empty card"
        );
        let t = Instant::now();
        v.clone_to(&mut d).context("clone")?;
        step("ok", &format!("vault copied in {:.1?}", t.elapsed()));
        let CardState::Vault(h) = vault::probe(&mut d)? else {
            bail!("no vault on the copy")
        };
        ensure!(
            h.vault_id == v.header().vault_id,
            "different vault ID on the copy"
        );
        let c = vault::unlock(&mut d, h, &Factor::Password(pw.as_bytes()))
            .context("unlock the copy")?;
        ensure!(
            c.reveal(id).as_deref().map(|s| s.as_slice()) == Some(&b"same on both cards"[..]),
            "entry differs on the copy"
        );
        ensure!(
            c.slot_name(0) == Some("test password") && c.offline(),
            "name or option lost"
        );
        step(
            "ok",
            "copy unlocked with the same password: entry, name and option match",
        );
        c.wipe(&mut d).context("wipe the copy")?;
        step("ok", "test vault wiped on the copy");

        let mut pm3 = d.into_inner();
        pm3.drop_field();
        println!("Put the ORIGINAL back on the reader (to wipe its test vault) ...");
        wait_for_card(&mut pm3, None, Some(&src), 600)?;
        let mut d = Desfire::new(pm3);
        v.wipe(&mut d).context("wipe the original")?;
        step("ok", "test vault wiped on the original");
        Ok(())
    })();
    if let Err(e) = r {
        println!(
            "\nTest failed ({e:#}). Put the ORIGINAL back on the reader to wipe its test vault ..."
        );
        let mut pm3 = Proxmark3::open(port)?;
        wait_for_card(&mut pm3, None, Some(&src), 600)?;
        let mut d = Desfire::new(pm3);
        v.wipe(&mut d).context("wipe the original")?;
        println!("Test vault on the original wiped.");
        return Err(e);
    }
    println!("\nClone self-test passed.");
    Ok(())
}
