//! `desfirevault picc ...`: card-level information and opt-in settings.
//!
//! Every change here affects the whole card, not only the vault. Each
//! command explains advantages, disadvantages and consequences first and
//! asks for an explicit confirmation word. The current PICC master key is
//! always typed by the user; the tool never tries a default key on its own.

use anyhow::{Context, Result, bail};
use desfire::picc::{KeySettings, Originality, PiccKey, PiccKeyType};
use desfire::{AesKey, Desfire};
use pm3::Proxmark3;
use zeroize::Zeroizing;

use crate::vaultcmd::{confirm, line, secret_prompt};

fn open(port: &str) -> Result<(Desfire<Proxmark3>, Vec<u8>)> {
    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    let card = pm3.connect().context("no card on the reader")?;
    Ok((Desfire::new(pm3), card.uid))
}

fn wrap(text: &str) {
    let mut line = String::from("  ");
    for w in text.split_whitespace() {
        if line.len() + w.len() > 78 {
            eprintln!("{line}");
            line = String::from("  ");
        }
        line.push(' ');
        line.push_str(w);
    }
    if !line.trim().is_empty() {
        eprintln!("{line}");
    }
}

fn section(title: &str, paragraphs: &[&str]) {
    eprintln!();
    eprintln!("{title}");
    for p in paragraphs {
        wrap(p);
    }
}

/// The card's PICC key settings and key type; `None` if it hides them
/// (directory listing off - only the PICC master key reads them).
fn settings_or_hidden(d: &mut Desfire<Proxmark3>) -> Result<Option<(KeySettings, PiccKeyType)>> {
    d.select_application(desfire::Aid::PICC)?;
    match d.picc_key_settings() {
        Ok(x) => Ok(Some(x)),
        Err(e) if desfire::picc::needs_picc_key(&e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Ask for the current PICC master key: the keys it can stand for (one,
/// or for hex on a card hiding its key type, AES and Triple DES).
fn ask_current_key(d: &mut Desfire<Proxmark3>) -> Result<Vec<PiccKey>> {
    let kt = settings_or_hidden(d)?.map(|(_, t)| t);
    let aes = kt == Some(PiccKeyType::Aes);
    eprintln!();
    match kt {
        Some(t) => eprintln!("The card's PICC master key is a {} key.", t.label()),
        None => wrap(
            "The card hides its settings, so it does not tell the type of its PICC master key.",
        ),
    }
    if !aes {
        wrap(
            "A card in factory state has a DES key of 16 zero bytes (NXP data sheet). \
             The card is only asked once you confirm.",
        );
        let a = line("Current key: the (f)actory key, a (p)assword or a (h)ex key? [F/p/h] ")?;
        match a.to_lowercase().as_str() {
            "" | "f" => {
                return Ok(vec![
                    PiccKey::from_hex(&"00".repeat(16), false).expect("factory key"),
                ]);
            }
            "p" => {
                let pw = secret_prompt("Current PICC password (hidden): ")?;
                return Ok(vec![PiccKey::Aes(AesKey(derive(&pw)?))]);
            }
            _ => {}
        }
    } else {
        let a = line("Current key: a (p)assword or a (h)ex key? [P/h] ")?;
        if !a.eq_ignore_ascii_case("h") {
            let pw = secret_prompt("Current PICC password (hidden): ")?;
            return Ok(vec![PiccKey::Aes(AesKey(derive(&pw)?))]);
        }
    }
    let s = secret_prompt(&format!(
        "Current PICC master key ({} hex digits, hidden): ",
        if aes { "32" } else { "16 or 32" }
    ))?;
    let keys = PiccKey::candidates(&s, kt);
    if keys.is_empty() {
        bail!("not a valid key in hex");
    }
    Ok(keys)
}

/// AES PICC key from a password (Argon2id, see DESIGN.md).
fn derive(password: &str) -> Result<[u8; 16]> {
    eprintln!("  Deriving the key from the password (about a second) ...");
    let k = vault::kdf::picc_key_from_password(password)?;
    Ok(*k)
}

/// Authenticate with the first of `keys` the card accepts; returns it.
fn auth_any(d: &mut Desfire<Proxmark3>, keys: Vec<PiccKey>) -> Result<PiccKey> {
    match d.picc_authenticate_any(keys) {
        Ok(k) => Ok(k),
        Err(desfire::Error::Status { sw2: 0xAE, .. }) => bail!("wrong PICC master key"),
        Err(e) => Err(e.into()),
    }
}

fn auth(d: &mut Desfire<Proxmark3>, key: &PiccKey) -> Result<()> {
    match d.picc_authenticate(key) {
        Ok(_) => Ok(()),
        Err(desfire::Error::Status { sw2: 0xAE, .. }) => bail!("wrong PICC master key"),
        Err(e) => Err(e.into()),
    }
}

pub fn info(port: &str) -> Result<()> {
    let (mut d, uid) = open(port)?;
    let r = d.card_report(&uid)?;
    let v = &r.version;
    println!("Card            : MIFARE DESFire {}", v.generation());
    println!(
        "UID             : {}{}",
        hex::encode_upper(&uid),
        if uid.len() == 4 && uid[0] == 0x08 {
            "  (random UID)"
        } else {
            ""
        }
    );
    println!(
        "HW / SW version : {:02X}.{:02X} / {:02X}.{:02X}",
        v.hw.major, v.hw.minor, v.sw.major, v.sw.minor
    );
    if let Some(b) = v.storage_bytes() {
        println!(
            "Memory          : {} KiB{}",
            b / 1024,
            r.free_memory
                .map(|f| format!(", {f} bytes free"))
                .unwrap_or_default()
        );
    }
    println!(
        "Production      : week {:02x} / 20{:02x}, batch {}",
        v.production_week,
        v.production_year,
        hex::encode_upper(v.batch)
    );
    if let Some(c) = v.certification() {
        println!("Certification   : {c}");
    }
    println!(
        "Originality     : {}",
        match &r.originality {
            Originality::Genuine(n) => format!("genuine NXP chip ({n} key)"),
            Originality::Unverified => "signature does NOT match any known NXP key".into(),
            Originality::NotAvailable => "no NXP signature available".into(),
        }
    );
    match r.key_settings {
        Some((ks, kt)) => {
            println!(
                "PICC master key : {}{}",
                kt.label(),
                if kt == PiccKeyType::Tdes {
                    " (factory type)"
                } else {
                    ""
                }
            );
            println!("PICC settings   : {:02X}", ks.0);
            println!(
                "  key changeable         : {}",
                yes(ks.master_key_changeable())
            );
            println!(
                "  free directory listing : {}",
                yes(ks.free_directory_list())
            );
            println!("  free app creation      : {}", yes(ks.free_create()));
            println!("  settings changeable    : {}", yes(ks.changeable()));
        }
        None => println!("PICC settings   : hidden (needs the PICC master key)"),
    }
    match &r.applications {
        Some(a) if a.is_empty() => println!("Applications    : none"),
        Some(a) => println!(
            "Applications    : {}",
            a.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => println!("Applications    : hidden"),
    }
    println!();
    println!("Features of this generation ([x] available, * used by DESFireVault):");
    let random = uid.len() == 4 && uid[0] == 0x08;
    for f in v.features() {
        // A card switched to random UIDs uses that feature.
        let on = random && f.name == "Random UID";
        println!(
            "  [{}]{} {:<55} {}",
            if f.available { "x" } else { " " },
            if f.used || on { "*" } else { " " },
            f.name,
            if on {
                "switched on for this card"
            } else {
                f.note
            }
        );
    }
    crate::vaultcmd::print_security_notes(v);
    Ok(())
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn change_key(port: &str) -> Result<()> {
    let (mut d, uid) = open(port)?;
    section(
        "Change the PICC master key",
        &[
            "The PICC master key controls the whole card: whoever has it can format the card and \
             delete every application - including your vault. It cannot read your vault; that \
             still needs your vault password or key.",
            "ADVANTAGE: nobody without your new key can format the card or delete applications \
             through the card level. Cards in factory state use a publicly known key.",
            "DISADVANTAGE: if you lose this key, the card can never be formatted or reset again. \
             On a card that is annoying; on an IMPLANT it is permanent.",
            "CONSEQUENCES: you alone are responsible for the key. DESFireVault does not store it \
             and cannot recover it. It is not derived from your vault password, so a forgotten \
             password does not also lock the card. Write it down and keep it apart from the card.",
        ],
    );
    eprintln!();
    eprintln!("Card {}", hex::encode_upper(&uid));
    let keys = ask_current_key(&mut d)?;
    let current = auth_any(&mut d, keys)?;
    eprintln!("  Current key accepted.");

    let new = loop {
        let a = line(
            "New AES key: derive it from a (p)assword, (g)enerate a random one, or (e)nter your own in hex? [P/g/e] ",
        )?;
        match a.to_lowercase().as_str() {
            "g" => {
                let k: [u8; 16] = desfire::crypto::random();
                let hexk = Zeroizing::new(hex::encode_upper(k));
                eprintln!();
                eprintln!("  NEW PICC MASTER KEY (shown only now - write it down):");
                eprintln!();
                eprintln!(
                    "      {}",
                    hexk.as_bytes()
                        .chunks(4)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                eprintln!();
                let back = secret_prompt("  Type it back to confirm (hidden): ")?;
                let back: String = back.chars().filter(|c| !c.is_whitespace()).collect();
                if !back.eq_ignore_ascii_case(&hexk) {
                    eprintln!("  That does not match. Try again.");
                    continue;
                }
                break AesKey(k);
            }
            "p" | "" => {
                wrap(
                    "The key is derived from the password with Argon2id (DESIGN.md describes how, so \
                     other tools can do the same). Easier to remember than hex - but someone who \
                     records a card authentication can try passwords offline, so use a long \
                     passphrase (at least 12 characters, better 4 or more random words).",
                );
                let a = secret_prompt("  New PICC password (hidden): ")?;
                let b = secret_prompt("  Repeat: ")?;
                if a != b {
                    eprintln!("  Not the same.");
                    continue;
                }
                match derive(&a) {
                    Ok(k) => break AesKey(k),
                    Err(e) => eprintln!("  {e}"),
                }
            }
            "e" => {
                let a = secret_prompt("  New AES key (32 hex digits, hidden): ")?;
                let b = secret_prompt("  Repeat: ")?;
                if a != b {
                    eprintln!("  Not the same.");
                    continue;
                }
                match PiccKey::from_hex(&a, true) {
                    Some(PiccKey::Aes(k)) => break k,
                    _ => eprintln!("  Not 32 hex digits."),
                }
            }
            _ => {}
        }
    };
    if !confirm("Change the PICC master key of this card now?", "CHANGE")? {
        bail!("aborted, nothing changed");
    }
    // The session may have timed out while typing: authenticate again.
    auth(&mut d, &current)?;
    d.picc_change_master_key(&new, 1)?;
    // Verify with the new key.
    auth(&mut d, &PiccKey::Aes(new)).context("the card does not accept the new key")?;
    eprintln!("PICC master key changed to AES-128 and verified.");
    Ok(())
}

pub fn settings(port: &str, hide_directory: Option<bool>, free_create: Option<bool>) -> Result<()> {
    if hide_directory.is_none() && free_create.is_none() {
        bail!("nothing to change: use --hide-directory on|off and/or --free-create on|off");
    }
    let (mut d, _uid) = open(port)?;
    if hide_directory.is_some() {
        section(
            "Directory listing",
            &[
                "Hidden: without the PICC master key nobody can list the applications on the card \
                 (and see that a vault exists). Visible: anyone with a reader can list them.",
                "Consequence of hiding: other tools that list applications need your PICC key.",
            ],
        );
    }
    if free_create.is_some() {
        section(
            "Free application creation",
            &[
                "On: other programs can create their own applications on the card without your \
                 PICC key (deleting one still needs its own key or yours). Off: only with your \
                 PICC key.",
                "Consequence of switching it off: setting up a new vault on this card also needs \
                 the PICC key.",
            ],
        );
    }
    let apply = |ks: KeySettings| {
        let mut new = ks;
        if let Some(h) = hide_directory {
            new = new.with(0x02, !h);
        }
        if let Some(f) = free_create {
            new = new.with(0x04, f);
        }
        new
    };
    // A card hiding its settings shows them only after the PICC master key:
    // they are read then, never assumed (issue #28).
    let known = settings_or_hidden(&mut d)?.map(|(ks, _)| ks);
    if let Some(ks) = known {
        if apply(ks) == ks {
            eprintln!("The card already has these settings.");
            return Ok(());
        }
        if !ks.changeable() {
            bail!("the card's settings are frozen and cannot be changed");
        }
    }
    let keys = ask_current_key(&mut d)?;
    auth_any(&mut d, keys)?;
    let ks = match known {
        Some(ks) => ks,
        None => d.picc_key_settings()?.0,
    };
    let new = apply(ks);
    if new == ks {
        eprintln!("The card already has these settings.");
        return Ok(());
    }
    if !ks.changeable() {
        bail!("the card's settings are frozen and cannot be changed");
    }
    if !confirm(
        &format!(
            "Change the card settings from {:02X} to {:02X}?",
            ks.0, new.0
        ),
        "CHANGE",
    )? {
        bail!("aborted, nothing changed");
    }
    d.picc_change_key_settings(new)?;
    eprintln!("Card settings changed.");
    Ok(())
}

pub fn random_uid(port: &str) -> Result<()> {
    let (mut d, uid) = open(port)?;
    section(
        "Random UID - CANNOT BE UNDONE",
        &[
            "With a random UID the card answers every reader with a new, random ID, so it can no \
             longer be recognised or tracked by its UID.",
            "DISADVANTAGE: systems that identify you by the UID (many door locks, time clocks, \
             some phones' NFC shortcuts) will no longer recognise the card or implant.",
            "CONSEQUENCE: this is permanent. Not even the PICC master key or formatting can \
             switch it back. DESFireVault reads the real UID after authentication when needed.",
        ],
    );
    eprintln!();
    eprintln!("Card {}", hex::encode_upper(&uid));
    let keys = ask_current_key(&mut d)?;
    auth_any(&mut d, keys)?;
    if !confirm(
        "Permanently switch this card to random UIDs?",
        "RANDOM-UID-FOREVER",
    )? {
        bail!("aborted, nothing changed");
    }
    d.picc_enable_random_uid()?;
    eprintln!("Random UID enabled. The card will show a new UID from the next tap on.");
    Ok(())
}

pub fn format(port: &str) -> Result<()> {
    let (mut d, uid) = open(port)?;
    section(
        "Format the card",
        &[
            "Deletes ALL applications on the card - including any vault - and frees the whole \
             memory. The PICC master key and its settings stay as they are.",
            "Secrets in a vault are lost for good unless you have them elsewhere.",
        ],
    );
    eprintln!();
    eprintln!("Card {}", hex::encode_upper(&uid));
    let keys = ask_current_key(&mut d)?;
    auth_any(&mut d, keys)?;
    if !confirm("Delete everything on this card?", "FORMAT")? {
        bail!("aborted, nothing changed");
    }
    d.format_picc()?;
    eprintln!("Card formatted.");
    Ok(())
}
