//! Vault commands for the command line.
//!
//! Secrets are read without echo (rpassword) and kept in zeroizing buffers.
//! Nothing secret is ever accepted as a command-line argument.

use std::io::{BufRead, Write};

use anyhow::{Context, Result, bail};
use desfire::Desfire;
use pm3::Proxmark3;
use vault::entry::{self, Kind};
use vault::{Argon2Params, CardState, Factor, RecoveryKey, SlotKind, Vault};
use zeroize::Zeroizing;

pub const MIN_PASSWORD: usize = 8;
/// Below this length the password is accepted with a warning.
pub const GOOD_PASSWORD: usize = 12;

pub fn connect(port: &str) -> Result<Desfire<Proxmark3>> {
    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    if pm3.capabilities_version()? < pm3::CAPABILITIES_VERSION {
        bail!("Proxmark3 firmware too old; run scripts/firmware_updater");
    }
    let card = pm3.connect().context("no card on the reader")?;
    let mut d = Desfire::new(pm3);
    let v = d.card_version().context("not a DESFire card")?;
    eprintln!(
        "Card {}  (MIFARE DESFire {})",
        hex::encode_upper(&card.uid),
        v.generation()
    );
    print_security_notes(&v);
    Ok(d)
}

/// Show the security caveats of the card generation (EV1 fallback etc.).
pub fn print_security_notes(v: &desfire::CardVersion) {
    let notes = v.security_notes();
    if notes.is_empty() {
        return;
    }
    eprintln!();
    eprintln!("  NOTE - security of this card:");
    for n in notes {
        let mut line = String::from("   -");
        for w in n.split_whitespace() {
            if line.len() + w.len() > 76 {
                eprintln!("{line}");
                line = String::from("    ");
            }
            line.push(' ');
            line.push_str(w);
        }
        eprintln!("{line}");
    }
    eprintln!();
}

pub(crate) fn secret_prompt(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

pub(crate) fn line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

pub(crate) fn confirm(prompt: &str, word: &str) -> Result<bool> {
    Ok(line(&format!("{prompt} Type {word} to continue: "))?.eq_ignore_ascii_case(word))
}

fn new_password() -> Result<Zeroizing<String>> {
    loop {
        let a = secret_prompt("New password: ")?;
        if a.chars().count() < MIN_PASSWORD {
            eprintln!(
                "  Too short: use at least {MIN_PASSWORD} characters (a passphrase of 4+ random words is best)."
            );
            continue;
        }
        let b = secret_prompt("Repeat password: ")?;
        if a != b {
            eprintln!("  The passwords do not match, try again.");
            continue;
        }
        if a.chars().count() < GOOD_PASSWORD {
            eprintln!(
                "  WEAK: short passwords can be guessed by someone who has the card. Use {GOOD_PASSWORD}+"
            );
            eprintln!("  characters, or combine the password with a second method (two-factor).");
            if !confirm("Use this weak password anyway?", "YES")? {
                continue;
            }
        }
        return Ok(a);
    }
}

fn password_slot() -> SlotKind {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("OS RNG");
    SlotKind::Password {
        salt,
        params: Argon2Params::DEFAULT,
    }
}

fn recovery_slot() -> SlotKind {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("OS RNG");
    SlotKind::Recovery { salt }
}

/// Show a new recovery key and make the user prove they wrote it down.
fn present_recovery_key(rk: &RecoveryKey) -> Result<()> {
    eprintln!();
    eprintln!("  RECOVERY KEY (shown only now - write it down on paper):");
    eprintln!();
    eprintln!("      {}", rk.display().as_str());
    eprintln!();
    eprintln!("  Whoever has this key can open the vault. Keep it apart from the card.");
    let mut b = [0u8; 1];
    getrandom::fill(&mut b).expect("OS RNG");
    let n = usize::from(b[0] % 9) + 1;
    loop {
        let g = line(&format!("  Check: type group {n} of the recovery key: "))?;
        if g.eq_ignore_ascii_case(&rk.group(n).unwrap()) {
            break;
        }
        eprintln!("  That is not group {n}. Look again.");
    }
    // Scroll the key off the screen.
    eprint!("\x1b[2J\x1b[H");
    Ok(())
}

/// Which unlock methods `init` sets up.
pub struct InitOpts {
    pub password: bool,
    pub fido2: bool,
    pub fido2_pin_on_unlock: bool,
    /// Any two of the methods are needed to open the vault.
    pub two_factor: bool,
    pub recovery: bool,
    pub body_size: Option<u32>,
}

/// Open the FIDO2 key on USB and show what it is.
fn usb_key() -> Result<fido2::Client<fido2::hid::Hid>> {
    let keys = fido2::hid::list();
    match keys.len() {
        0 => bail!("no FIDO2 security key on USB - plug it in"),
        1 => {}
        _ => bail!(
            "{} security keys are plugged in; leave only the one to use",
            keys.len()
        ),
    }
    let mut c = fido2::Client::usb().context("opening the security key")?;
    if !c.info().supports_hmac_secret() {
        bail!("this security key does not support hmac-secret");
    }
    c.on_touch_needed(|| eprintln!("  >>> Touch your security key now <<<"));
    eprintln!("Security key: {}", keys[0].name);
    Ok(c)
}

/// Ask for the key's PIN and exchange it for a token (one try).
fn ask_pin(c: &mut fido2::Client<fido2::hid::Hid>) -> Result<fido2::PinToken> {
    let left = c.pin_retries()?;
    eprintln!("  The security key has {left} PIN tries left (it locks after 8 wrong PINs).");
    let pin = secret_prompt("Security key PIN: ")?;
    match c.pin_token(&pin) {
        Ok(t) => Ok(t),
        Err(fido2::Error::WrongPin(n)) => {
            bail!("wrong PIN - {n} tries left on the key; nothing else was tried")
        }
        Err(e) => Err(e.into()),
    }
}

/// Register a FIDO2 slot on the plugged-in key.
fn fido2_slot(pin_on_unlock: bool, password: Option<&[u8]>) -> Result<vault::fido::Fido2Slot> {
    let mut c = usb_key()?;
    let need_pin = pin_on_unlock || c.info().make_credential_needs_pin();
    let token = if need_pin {
        if !pin_on_unlock {
            eprintln!(
                "  This key needs its PIN once to register. Unlocking later only needs a touch."
            );
        }
        Some(ask_pin(&mut c)?)
    } else {
        None
    };
    eprintln!("Registering with the security key (touch it twice when it blinks) ...");
    let slot = vault::fido::new_slot(
        &mut c,
        token.as_ref(),
        &vault::fido::NewSlot {
            pin_on_unlock,
            password,
            label: "DESFireVault",
        },
    )?;
    eprintln!("  Security key registered (nothing is stored on the key itself).");
    Ok(slot)
}

pub fn init(port: &str, o: InitOpts) -> Result<()> {
    let mut d = connect(port)?;
    let free = match vault::probe(&mut d)? {
        CardState::Vault(_) => bail!("this card already holds a vault"),
        CardState::Empty { free } => free,
        CardState::Unfinished => {
            eprintln!(
                "This card holds an unfinished vault setup (interrupted before the first save)."
            );
            if !confirm("Remove it?", "YES")? {
                bail!("aborted");
            }
            vault::cleanup_unfinished(&mut d)?;
            match vault::probe(&mut d)? {
                CardState::Empty { free } => free,
                _ => bail!("cleanup did not leave an empty card"),
            }
        }
    };
    let v = d.card_version()?;
    if !v.security_notes().is_empty()
        && !confirm(
            "Create a vault on this older card despite the points above?",
            "YES",
        )?
    {
        bail!("aborted, nothing written");
    }
    let use_password = o.password || !o.fido2;
    let n_methods = usize::from(use_password) + usize::from(o.fido2) + usize::from(o.recovery);
    if o.two_factor && n_methods < 2 {
        bail!(
            "--two-factor needs at least two methods (e.g. --password --fido2, or --recovery-key)"
        );
    }
    eprintln!("The card has {free} bytes free.");
    if o.two_factor {
        eprintln!();
        eprintln!("  Two-factor: any TWO of the chosen methods will be needed to open the vault.");
        eprintln!("  One alone - not even the recovery key - is enough.");
    }
    if o.fido2 && !use_password && !o.recovery {
        eprintln!();
        eprintln!("  WARNING: with only a security key, losing or resetting it loses the vault.");
        eprintln!("  Add a recovery key (--recovery-key) or a second key later (add-fido2).");
        if !confirm("Continue with the security key as the only way in?", "YES")? {
            bail!("aborted, nothing written");
        }
    }
    let pw = if use_password {
        eprintln!("Choose a password for the vault. There is no way to recover it");
        eprintln!("unless you also create a recovery key.");
        Some(new_password()?)
    } else {
        None
    };
    let fido = if o.fido2 {
        Some(fido2_slot(o.fido2_pin_on_unlock, None)?)
    } else {
        None
    };
    let rk = o.recovery.then(RecoveryKey::generate);
    if let Some(rk) = &rk {
        present_recovery_key(rk)?;
    }
    if !confirm("Create the vault on this card now?", "YES")? {
        bail!("aborted, nothing written");
    }
    let mut slots = Vec::new();
    if use_password {
        slots.push((
            password_slot(),
            Factor::Password(pw.as_ref().expect("password asked").as_bytes()),
        ));
    }
    if let Some(f) = &fido {
        slots.push((f.kind.clone(), f.factor()));
    }
    if let Some(rk) = &rk {
        slots.push((recovery_slot(), Factor::Recovery(rk)));
    }
    eprintln!("Writing ...");
    let layout = o.body_size.map(|b| vault::Layout {
        header: vault::card::HEADER_SIZE,
        body: b,
    });
    let v = vault::create_with_threshold(&mut d, &slots, layout, if o.two_factor { 2 } else { 1 })?;
    let (cap, used) = v.capacity();
    let methods: Vec<_> = v.header().slots.iter().map(|s| s.kind.label()).collect();
    eprintln!(
        "Vault created and verified. {used} of {cap} bytes used. Unlock with{}: {}",
        if o.two_factor { " any two of" } else { "" },
        methods.join(", ")
    );
    Ok(())
}

/// The plugged-in security key's slot, if it is registered for this vault.
fn key_proof(header: &vault::Header) -> Result<Option<vault::Opened>> {
    let (n_fido, _, _) = vault::fido::slots_overview(header);
    if n_fido == 0 || fido2::hid::list().is_empty() {
        return Ok(None);
    }
    let mut c = usb_key()?;
    eprintln!("Using the security key (touch it when it blinks) ...");
    let mut token = None;
    loop {
        match vault::fido::find_key(&mut c, header, token.as_ref()) {
            Ok((i, secret)) => {
                let pw = if matches!(
                    header.slots[i].kind,
                    SlotKind::Fido2 {
                        password: Some(_),
                        ..
                    }
                ) {
                    Some(secret_prompt(
                        "Vault password (registered with this key): ",
                    )?)
                } else {
                    None
                };
                let o = header.open_slot_full(
                    i,
                    &Factor::Fido2 {
                        hmac_secret: &secret[..],
                        password: pw.as_ref().map(|p| p.as_bytes()),
                    },
                )?;
                return Ok(Some(o));
            }
            Err(vault::Error::Fido(fido2::Error::PinRequired)) if token.is_none() => {
                token = Some(ask_pin(&mut c)?)
            }
            Err(vault::Error::Fido(fido2::Error::NoCredential)) => {
                eprintln!("  This security key is not registered for this vault.");
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn has_kind(header: &vault::Header, f: impl Fn(&SlotKind) -> bool) -> bool {
    header.slots.iter().any(|s| f(&s.kind))
}

/// Ask for the password and open its slot.
fn password_proof(header: &vault::Header, prompt: &str) -> Result<vault::Opened> {
    let pw = secret_prompt(prompt)?;
    Ok(header.find_slot(&Factor::Password(pw.as_bytes()))?)
}

/// Ask for the recovery key and open its slot.
fn recovery_proof(header: &vault::Header, prompt: &str) -> Result<vault::Opened> {
    let rk = RecoveryKey::parse(&secret_prompt(prompt)?)?;
    Ok(header.find_slot(&Factor::Recovery(&rk))?)
}

/// Collect `need` different methods: the recovery key first if asked for,
/// then a plugged-in key, the password, the recovery key.
fn gather(header: &vault::Header, need: usize, recovery_first: bool) -> Result<Vec<vault::Opened>> {
    let has_password = has_kind(header, |k| matches!(k, SlotKind::Password { .. }));
    let has_recovery = has_kind(header, |k| matches!(k, SlotKind::Recovery { .. }));
    let mut opened: Vec<vault::Opened> = Vec::new();
    if recovery_first {
        opened.push(recovery_proof(header, "Recovery key: ")?);
    }
    if opened.len() < need
        && let Some(o) = key_proof(header)?
    {
        opened.push(o);
    }
    if opened.len() < need && has_password {
        opened.push(password_proof(header, "Password: ")?);
    }
    if opened.len() < need && has_recovery && !recovery_first {
        opened.push(recovery_proof(header, "Recovery key: ")?);
    }
    Ok(opened)
}

/// Unlock the vault on the card: recovery key if asked for, else the FIDO2
/// key if one is plugged in and registered, else the password.
pub fn unlock(d: &mut Desfire<Proxmark3>, recovery: bool) -> Result<Vault> {
    let header = match vault::probe(d)? {
        CardState::Empty { .. } => {
            bail!("no vault on this card (create one with: desfirevault init)")
        }
        CardState::Unfinished => {
            bail!("this card holds an unfinished vault setup; run: desfirevault init")
        }
        CardState::Vault(h) => h,
    };
    let need = usize::from(header.threshold);
    if need == 2 {
        eprintln!("Two-factor vault: give two of your unlock methods.");
    }
    let opened = gather(&header, need, recovery)?;
    if opened.is_empty() {
        bail!("this vault opens with a security key: plug it in (or use --recovery)");
    }
    eprintln!("Unlocking ...");
    Ok(vault::unlock_opened(d, header, opened)?)
}

/// Switch two-factor on or off, confirmed with two methods. Every unlock
/// method stays.
pub fn two_factor(port: &str, on: bool, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    let h = v.header().clone();
    if (h.threshold == 2) == on {
        eprintln!("Two-factor is already {}.", if on { "on" } else { "off" });
        return Ok(());
    }
    if on && h.slots.len() < 2 {
        bail!("two-factor needs at least two unlock methods; add one first");
    }
    eprintln!();
    if on {
        eprintln!(
            "With two-factor on, any TWO of your {} unlock methods open the vault;",
            h.slots.len()
        );
        eprintln!("one alone - not even the recovery key - no longer does.");
    } else {
        eprintln!(
            "With two-factor off, each of your {} unlock methods opens the vault alone.",
            h.slots.len()
        );
    }
    eprintln!("Confirm with two of them. All methods stay.");
    let mut opened = gather(&h, 2, false)?;
    let mut distinct: Vec<usize> = opened.iter().map(|o| o.index).collect();
    distinct.dedup();
    if distinct.len() < 2 {
        bail!("two different unlock methods are needed to confirm; nothing changed");
    }
    if !confirm(
        &format!("Switch two-factor {}?", if on { "on" } else { "off" }),
        "YES",
    )? {
        bail!("aborted, nothing changed");
    }
    let t = if on { 2 } else { 1 };
    let r = v.change_slots(&mut d, |v| v.set_threshold(t, &opened));
    if let Err(vault::Error::MethodsToConfirm(which)) = &r {
        eprintln!("  Not known yet: {which}. Enter it once:");
        let missing = v.slots_without_kek();
        for i in missing {
            match &h.slots[i].kind {
                SlotKind::Password { .. } => opened.push(password_proof(&h, "Password: ")?),
                SlotKind::Recovery { .. } => opened.push(recovery_proof(&h, "Recovery key: ")?),
                SlotKind::Fido2 { .. } | SlotKind::Fido2Registered { .. } => {
                    line("Plug in that security key (only it), then press Enter ... ")?;
                    if let Some(o) = key_proof(&h)? {
                        opened.push(o);
                    }
                }
                SlotKind::Unknown { .. } => bail!(
                    "this vault has an unlock method from a newer DESFireVault; update to switch two-factor"
                ),
            }
        }
        v.change_slots(&mut d, |v| v.set_threshold(t, &opened))?;
    } else {
        r?;
    }
    eprintln!(
        "Two-factor is {}. Unlock methods: {}",
        if on { "on" } else { "off" },
        v.header()
            .slots
            .iter()
            .map(|s| s.kind.label())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Register an additional (e.g. backup) security key.
pub fn add_fido2(
    port: &str,
    pin_on_unlock: bool,
    name: Option<&str>,
    recovery: bool,
) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    eprintln!();
    eprintln!("Now plug in the security key to ADD (remove any other one).");
    line("Press Enter when only the new key is plugged in ... ")?;
    let slot = fido2_slot(pin_on_unlock, None)?;
    v.change_slots(&mut d, |v| {
        v.add_slot(slot.kind.clone(), &slot.factor())?;
        let i = v.header().slots.len() - 1;
        v.set_slot_name(i, name.unwrap_or(""))
    })?;
    eprintln!(
        "Security key added. Unlock methods: {}",
        (0..v.header().slots.len())
            .map(|i| match v.slot_name(i) {
                Some(n) => format!("{} \"{n}\"", v.header().slots[i].kind.label()),
                None => v.header().slots[i].kind.label().to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Register the plugged-in security key in advance (issue #30).
pub fn register_key(name: &str, pin_on_unlock: bool) -> Result<()> {
    eprintln!("Registering a security key in advance: it can be added to vaults later");
    eprintln!("without being plugged in. Only public data is saved, no secret.");
    eprintln!();
    eprintln!("Note: all vaults with this registered key share one secret of the key.");
    eprintln!("Whoever captures it once (malware while unlocking) could open all of");
    eprintln!("them. The key itself is still needed to get that secret.");
    eprintln!();
    let mut c = usb_key()?;
    let need_pin = pin_on_unlock || c.info().make_credential_needs_pin();
    let token = if need_pin {
        Some(ask_pin(&mut c)?)
    } else {
        None
    };
    eprintln!("Registering (touch the key three times when it blinks) ...");
    let key = vault::fido::register(&mut c, token.as_ref(), name, pin_on_unlock)?;
    let path = vault::fido::save_registered(&key)?;
    eprintln!(
        "Registered \"{}\"{} and checked: {}",
        key.name,
        if key.pin_required {
            " (PIN on every unlock)"
        } else {
            ""
        },
        path.display()
    );
    eprintln!(
        "Add it to a vault with: desfirevault add-fido2 --registered \"{}\"",
        key.name
    );
    Ok(())
}

pub fn registered_keys() -> Result<()> {
    let keys = vault::fido::list_registered();
    if keys.is_empty() {
        println!("No security keys registered in advance (desfirevault register-key <name>).");
    }
    for k in keys {
        println!(
            "{}{}",
            k.name,
            if k.pin_required {
                "  (PIN on every unlock)"
            } else {
                ""
            }
        );
    }
    if let Some(d) = vault::fido::registered_dir() {
        println!("\nFiles: {}", d.display());
    }
    Ok(())
}

/// Add a security key registered in advance - without the key.
pub fn add_registered(
    port: &str,
    registered: &str,
    name: Option<&str>,
    recovery: bool,
) -> Result<()> {
    let key = vault::fido::list_registered()
        .into_iter()
        .find(|k| k.name.eq_ignore_ascii_case(registered.trim()))
        .with_context(|| {
            format!("no registered key named \"{registered}\" (desfirevault registered-keys)")
        })?;
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    let (kind, kek) = key.slot()?;
    v.change_slots(&mut d, |v| {
        v.add_slot(kind.clone(), &vault::Factor::Kek(&kek))?;
        let i = v.header().slots.len() - 1;
        v.set_slot_name(i, name.unwrap_or(&key.name))
    })?;
    eprintln!(
        "\"{}\" added without the key. Try it at the vault once when you have it at hand.",
        key.name
    );
    eprintln!("Vaults with it need DESFireVault 1.2.5 or newer to open.");
    Ok(())
}

fn date(unix: u64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn list(port: &str, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let v = unlock(&mut d, recovery)?;
    print_list(&v);
    Ok(())
}

fn print_list(v: &Vault) {
    let (cap, used) = v.capacity();
    if v.entries().is_empty() {
        println!("The vault is empty. Add a secret with: desfirevault add");
    } else {
        println!("{:>4}  {:<17} {:<10}  label", "id", "type", "created");
        for m in v.entries() {
            println!(
                "{:>4}  {:<17} {:<10}  {}",
                m.id,
                m.kind.label(),
                date(m.created),
                m.label
            );
        }
    }
    let slots: Vec<_> = v.header().slots.iter().map(|s| s.kind.label()).collect();
    println!(
        "\n{used} of {cap} bytes used. Unlock methods: {}",
        slots.join(", ")
    );
    if v.offline() {
        println!("The network is switched off while a secret is shown (desfirevault offline off).");
    }
}

/// Write a backup file of the vault (issue #18): header and body, encrypted
/// as on the card. Never overwrites an existing file.
pub fn backup(port: &str, file: &str, recovery: bool) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut d = connect(port)?;
    let v = unlock(&mut d, recovery)?;
    let data = v.backup();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .with_context(|| format!("creating {file} (an existing file is never overwritten)"))?;
    f.write_all(&data)?;
    f.sync_all()?;
    eprintln!(
        "Backup written to {file} ({} bytes, {} entries).",
        data.len(),
        v.entries().len()
    );
    eprintln!(
        "It is encrypted like the card: it opens only with the vault's unlock methods.\n\
         Keep it apart from the card - whoever has it can try to guess the password."
    );
    Ok(())
}

/// Put a backup file onto an empty card (factory new or wiped).
pub fn restore(port: &str, file: &str, recovery: bool) -> Result<()> {
    let data = std::fs::read(file).with_context(|| format!("reading {file}"))?;
    let b = vault::Backup::parse(&data)?;
    let slots: Vec<_> = b.header.slots.iter().map(|s| s.kind.label()).collect();
    eprintln!(
        "Backup of a vault with these unlock methods: {}{}",
        slots.join(", "),
        if b.header.threshold == 2 {
            " (any two are needed)"
        } else {
            ""
        }
    );
    let opened = gather(&b.header, usize::from(b.header.threshold), recovery)?;
    if opened.is_empty() {
        bail!("this vault opens with a security key: plug it in (or use --recovery)");
    }
    let v = b.open(opened)?;
    eprintln!("Backup opened: {} entries.", v.entries().len());
    let mut d = connect(port)?;
    match v.check_clone_target(&mut d)? {
        vault::CloneTarget::Ready { free } => {
            eprintln!("The card on the reader is empty ({free} bytes free).")
        }
        vault::CloneTarget::NotEmpty { applications } => bail!(
            "the card holds {applications} application(s); only an empty card is taken \
             (wipe or format it with desfirevault first, or take a fresh card)"
        ),
        vault::CloneTarget::Hidden => bail!(
            "the card hides its applications; format it with desfirevault first, or take a fresh card"
        ),
        vault::CloneTarget::TooSmall { free, needed } => {
            bail!("the card has {free} bytes free, the vault needs {needed}")
        }
    }
    if !confirm("Write the vault from the backup to this card?", "RESTORE")? {
        bail!("aborted");
    }
    v.clone_to(&mut d)?;
    eprintln!("Vault restored and verified by reading it back.");
    Ok(())
}

/// The vault option "network off while open".
pub fn set_offline(port: &str, on: bool, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    if v.offline() == on {
        eprintln!("Already {}.", if on { "on" } else { "off" });
        return Ok(());
    }
    v.set_offline(on)?;
    v.save(&mut d)?;
    eprintln!(
        "{}",
        if on {
            "Saved. The app switches the network off while this vault is open, \
             `desfirevault show` while it shows a secret."
        } else {
            "Saved. The network stays on when this vault is open."
        }
    );
    Ok(())
}

/// For a vault with the offline option: ask, then switch the network off
/// and check that nothing routes to the internet any more.
fn go_offline() -> Result<netguard::Offline> {
    eprintln!();
    eprintln!("  This vault keeps the computer offline while a secret is shown.");
    eprintln!("  Networking is switched off now (Wi-Fi, Ethernet, VPN, mobile) and");
    eprintln!("  comes back on when you press Enter after reading the secret.");
    let a = line("  Continue? [Y/n] ")?;
    if a.trim().eq_ignore_ascii_case("n") {
        bail!("not shown");
    }
    let net = netguard::disconnect().context("switching the network off")?;
    if let Err(left) = netguard::wait_offline(std::time::Duration::from_secs(10)) {
        eprintln!(
            "  Still connected to the internet through: {}",
            left.join(", ")
        );
        if !confirm("Show the secret anyway?", "SHOW")? {
            bail!("not shown");
        }
    } else if !net.switched_off() {
        eprintln!("  The network was already off; it stays off.");
    }
    Ok(net)
}

pub fn show(port: &str, id: u32, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let v = unlock(&mut d, recovery)?;
    let m = v
        .entries()
        .iter()
        .find(|m| m.id == id)
        .context("no entry with this id")?
        .clone();
    // The network goes down first; `net` brings it back when dropped.
    let net = if v.offline() {
        Some(go_offline()?)
    } else {
        None
    };
    // Someone may be watching (screen sharing, recorders, keyloggers)?
    let found = observers::scan();
    if observers::worst(&found) >= 2 {
        eprintln!();
        eprintln!("  WARNING - someone may be watching:");
        for f in found
            .iter()
            .filter(|f| f.level >= observers::Level::Caution)
        {
            eprintln!("    * {}", f.text);
        }
        eprintln!();
        if !confirm("Show the secret anyway?", "SHOW")? {
            bail!("not shown");
        }
    }
    let secret = v.reveal(id).context("entry unreadable")?;
    eprintln!(
        "{} \"{}\" - make sure nobody is watching your screen.",
        m.kind.label(),
        m.label
    );
    match m.kind {
        Kind::Bip39 => {
            let words = entry::bip39_words_of(&secret)?;
            for (i, w) in words.iter().enumerate() {
                print!("{:>2}. {:<10}", i + 1, w);
                if (i + 1) % 4 == 0 {
                    println!();
                }
            }
            println!();
        }
        _ => println!("{}", String::from_utf8_lossy(&secret)),
    }
    drop(secret);
    if let Some(net) = net {
        drop(v);
        if net.switched_off() {
            line("\nPress Enter when done - the network then comes back on. ")?;
            net.reconnect()
                .context("switching the network back on (try: nmcli networking on)")?;
            eprintln!("The network is on again.");
        }
    }
    Ok(())
}

fn ask_choice(q: &vault::Question) -> Result<bool> {
    eprintln!("  Which word is at position {}?", q.position);
    for (i, o) in q.options.iter().enumerate() {
        eprintln!("    {}) {o}", i + 1);
    }
    let a = line("  Answer (number): ")?;
    Ok(a.parse::<usize>().ok() == Some(q.answer + 1))
}

pub fn add(
    port: &str,
    kind: &str,
    label: &str,
    from_file: Option<&str>,
    recovery: bool,
) -> Result<()> {
    let kind = match kind {
        "bip39" => Kind::Bip39,
        "bip39-passphrase" => Kind::Bip39Passphrase,
        "text" => Kind::Text,
        "ssh" => Kind::SshKey,
        other => bail!("unknown type {other:?} (bip39, bip39-passphrase, text, ssh)"),
    };
    // Collect and check the secret before touching the card.
    let payload: Zeroizing<Vec<u8>> = match kind {
        Kind::Bip39 => loop {
            let words = secret_prompt("BIP39 words (separated by spaces, hidden): ")?;
            match entry::bip39_parse(&words) {
                Ok(e) => {
                    let w = entry::bip39_words_of(&e)?;
                    eprintln!("  {} words, checksum OK. Three control questions:", w.len());
                    let mut ok = true;
                    for q in entry::bip39_quiz(&w, 3, 4) {
                        if !ask_choice(&q)? {
                            ok = false;
                            eprintln!(
                                "  Wrong. Compare the seed with your paper backup and start over."
                            );
                            break;
                        }
                    }
                    if ok {
                        break e;
                    }
                }
                Err(e) => eprintln!("  {e}"),
            }
        },
        Kind::SshKey => {
            let path = from_file.context("SSH keys are read from a file: --from-file <path>")?;
            let text = Zeroizing::new(
                std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?,
            );
            entry::ssh_key_check(&text)?;
            Zeroizing::new(text.as_bytes().to_vec())
        }
        _ => loop {
            let a = secret_prompt("Secret (hidden): ")?;
            if a.is_empty() {
                continue;
            }
            let b = secret_prompt("Repeat: ")?;
            if a == b {
                break Zeroizing::new(a.as_bytes().to_vec());
            }
            eprintln!("  Not the same, try again.");
        },
    };

    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    let id = v.add(kind, label, &payload, now())?;
    eprintln!("Writing ...");
    v.save(&mut d)?;
    eprintln!("Saved as entry {id} and verified by reading it back.");
    Ok(())
}

pub fn remove(port: &str, id: u32, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    let label = v
        .entries()
        .iter()
        .find(|m| m.id == id)
        .context("no entry with this id")?
        .label
        .clone();
    if !confirm(
        &format!("Remove entry {id} \"{label}\" from the card?"),
        "REMOVE",
    )? {
        bail!("aborted");
    }
    v.remove(id);
    v.save(&mut d)?;
    eprintln!("Removed.");
    Ok(())
}

/// Give an entry a new label.
pub fn rename(port: &str, id: u32, label: &str, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    v.rename(id, label)?;
    v.save(&mut d)?;
    eprintln!("Entry {id} renamed.");
    Ok(())
}

pub fn passwd(port: &str, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, recovery)?;
    let pw = new_password()?;
    let mut pw_slots = v
        .header()
        .slots
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s.kind, SlotKind::Password { .. }))
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    match pw_slots.first().copied() {
        // Replace the password slot in place; remove any further ones.
        Some(first) => {
            v.replace_slot(first, password_slot(), &Factor::Password(pw.as_bytes()))?;
            pw_slots.remove(0);
            for i in pw_slots.into_iter().rev() {
                v.remove_slot(i)?;
            }
        }
        None => v.add_slot(password_slot(), &Factor::Password(pw.as_bytes()))?,
    }
    v.save(&mut d)?;
    eprintln!("Password changed. The old password no longer opens the vault.");
    Ok(())
}

pub fn add_recovery(port: &str) -> Result<()> {
    let mut d = connect(port)?;
    let mut v = unlock(&mut d, false)?;
    if v.header()
        .slots
        .iter()
        .any(|s| matches!(s.kind, SlotKind::Recovery { .. }))
    {
        bail!("this vault already has a recovery key");
    }
    let rk = RecoveryKey::generate();
    present_recovery_key(&rk)?;
    v.add_slot(recovery_slot(), &Factor::Recovery(&rk))?;
    v.save(&mut d)?;
    eprintln!("Recovery key added.");
    Ok(())
}

pub fn wipe(port: &str, recovery: bool) -> Result<()> {
    let mut d = connect(port)?;
    let v = unlock(&mut d, recovery)?;
    eprintln!("This overwrites the vault twice with zeros, destroys its keys and deletes it.");
    eprintln!(
        "All {} entries are lost for good. The card memory is only freed by a",
        v.entries().len()
    );
    eprintln!("FormatPICC with your PICC master key (not done by this tool).");
    if !confirm("Wipe the vault?", "WIPE")? {
        bail!("aborted");
    }
    eprintln!("Wiping ...");
    v.wipe(&mut d)?;
    eprintln!("Vault wiped and deleted.");
    Ok(())
}
