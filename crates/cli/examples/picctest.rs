//! Dev-only hardware test of the card-level opt-ins on a dev card.
//! Changes the PICC master key from the factory DES key to a random AES key.
use desfire::picc::{KeySettings, PiccKey, PiccKeyType};
use desfire::{AesKey, Aid, Desfire};
use pm3::Proxmark3;

fn main() -> anyhow::Result<()> {
    let allowed = std::fs::read_to_string("dev-cards.local")?;
    let mut pm3 = Proxmark3::open("/dev/ttyACM0")?;
    let card = pm3.connect()?;
    let uid = hex::encode_upper(&card.uid);
    anyhow::ensure!(
        allowed
            .lines()
            .any(|l| l.split_whitespace().next() == Some(&uid)),
        "{uid} is not a dev card"
    );
    println!("card {uid} (dev card)");
    let mut d = Desfire::new(pm3);
    let factory = PiccKey::from_hex(&"00".repeat(16), false).unwrap();

    // 1. factory key -> random AES
    d.picc_authenticate(&factory)?;
    println!("  [ok] authenticated with the factory PICC key (AuthenticateISO, 3DES)");
    let new: [u8; 16] = desfire::crypto::random();
    println!("  NEW PICC MASTER KEY (AES): {}", hex::encode_upper(new));
    d.picc_change_master_key(&AesKey(new), 1)?;
    println!("  [ok] ChangeKey PICC -> AES-128");

    // 2. new works, old does not
    let aes = PiccKey::Aes(AesKey(new));
    let ch = d.picc_authenticate(&aes)?;
    println!("  [ok] new AES key works ({ch:?} secure messaging)");
    assert_eq!(d.picc_key_settings()?.1, PiccKeyType::Aes);
    match d.picc_authenticate(&factory) {
        Err(_) => println!("  [ok] factory key rejected"),
        Ok(_) => anyhow::bail!("factory key still works!"),
    }

    // 3. hide directory
    d.picc_authenticate(&aes)?;
    d.picc_change_key_settings(KeySettings::FACTORY.with(0x02, false))?;
    d.select_application(Aid::PICC)?;
    match d.get_application_ids() {
        Err(_) => println!("  [ok] directory hidden: listing without key refused"),
        Ok(a) => anyhow::bail!("listing still possible: {a:?}"),
    }
    d.picc_authenticate(&aes)?;
    println!(
        "  [ok] with the PICC key: applications {:?}",
        d.get_application_ids()?
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
    );

    // 4. back to visible
    d.picc_authenticate(&aes)?;
    d.picc_change_key_settings(KeySettings::FACTORY)?;
    d.select_application(Aid::PICC)?;
    println!(
        "  [ok] directory visible again: {:?}",
        d.get_application_ids()?
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
    );
    let (ks, kt) = d.picc_key_settings()?;
    println!(
        "  [ok] final: PICC key {}, settings {:02X}",
        kt.label(),
        ks.0
    );

    if std::env::args().any(|a| a == "--format") {
        // 5b. format: everything gone, memory back
        d.select_application(Aid::PICC)?;
        let before = d.free_memory()?;
        d.picc_authenticate(&aes)?;
        d.format_picc()?;
        d.select_application(Aid::PICC)?;
        let after = d.free_memory()?;
        let apps = d.get_application_ids()?;
        anyhow::ensure!(apps.is_empty(), "applications left after format: {apps:?}");
        println!("  [ok] FormatPICC: no applications, free memory {before} -> {after} bytes");
        let (_, kt) = d.picc_key_settings()?;
        println!("  [ok] PICC key after format still {}", kt.label());
    } else {
        // 5. vault untouched
        match vault::probe(&mut d)? {
            vault::CardState::Vault(h) => println!(
                "  [ok] test vault still there ({} key slots)",
                h.slots.len()
            ),
            _ => anyhow::bail!("vault gone?"),
        }
    }
    println!("PICC test passed.");
    Ok(())
}
