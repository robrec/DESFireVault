//! Writes the test vectors of docs/CRYPTO.md: backup files of two vaults
//! with published credentials (never use them for anything real).
//!
//!   cargo run -p vault --example test_vectors -- docs/vectors

use desfire::Desfire;
use desfire::mock::MockCard;
use vault::{Argon2Params, Factor, Kind, RecoveryKey, SlotKind, create, create_with_threshold};

const PASSWORD: &[u8] = b"correct horse battery staple";

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "docs/vectors".into());
    std::fs::create_dir_all(&dir).unwrap();
    let rk = RecoveryKey::generate();
    let pw = SlotKind::Password {
        salt: *b"DFV test salt 01",
        params: Argon2Params::DEFAULT,
    };
    let rec = SlotKind::Recovery {
        salt: *b"DFV test salt 02",
    };

    // 1: each method alone; one entry of every type.
    let mut card = MockCard::new(8192);
    let mut d = Desfire::new(&mut card);
    let mut v = create(
        &mut d,
        &[
            (pw.clone(), Factor::Password(PASSWORD)),
            (rec.clone(), Factor::Recovery(&rk)),
        ],
        None,
    )
    .unwrap();
    let seed = vault::entry::bip39_parse(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .unwrap();
    v.add(Kind::Bip39, "test seed", &seed, 1_700_000_000)
        .unwrap();
    v.add(
        Kind::Bip39Passphrase,
        "test passphrase",
        b"TREZOR",
        1_700_000_001,
    )
    .unwrap();
    v.add(
        Kind::Text,
        "test note",
        "Grüße – ünïcödé".as_bytes(),
        1_700_000_002,
    )
    .unwrap();
    v.set_slot_name(1, "paper in the drawer").unwrap();
    v.save(&mut d).unwrap();
    std::fs::write(format!("{dir}/single.dfvbak"), v.backup()).unwrap();

    // 2: two-factor (any two of password and recovery key).
    let mut card = MockCard::new(8192);
    let mut d = Desfire::new(&mut card);
    let mut v = create_with_threshold(
        &mut d,
        &[
            (pw, Factor::Password(PASSWORD)),
            (rec, Factor::Recovery(&rk)),
        ],
        None,
        2,
    )
    .unwrap();
    v.add(Kind::Text, "two-factor note", b"needs both", 1_700_000_003)
        .unwrap();
    v.save(&mut d).unwrap();
    std::fs::write(format!("{dir}/two-factor.dfvbak"), v.backup()).unwrap();

    println!("password:     {}", String::from_utf8_lossy(PASSWORD));
    println!("recovery key: {}", rk.display().as_str());
}
