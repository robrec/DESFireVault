//! Measures what a vault occupies on the card (README table, issue #19):
//! the card application, the header per unlock method, the body per entry.
//!
//!   cargo run -p vault --example sizes

use desfire::Desfire;
use desfire::mock::MockCard;
use vault::{Argon2Params, Factor, Kind, RecoveryKey, SlotKind, create};

fn main() {
    let mut card = MockCard::new(8192);
    let free_before = Desfire::new(&mut card).free_memory().unwrap();
    let mut d = Desfire::new(&mut card);
    let pw = || SlotKind::Password {
        salt: [1; 16],
        params: Argon2Params::MINIMUM,
    };
    let mut v = create(&mut d, &[(pw(), Factor::Password(b"pw"))], None).unwrap();
    let free_after = d.free_memory().unwrap();
    let (cap, used0) = v.capacity();
    println!("card 8 KiB: {free_before} B free before, {free_after} B after creating the vault");
    println!(
        "application takes {} B (header file 768 B, body file {cap} B, both as backup files = twice)",
        free_before - free_after
    );
    println!("body capacity {cap} B; empty body uses {used0} B");

    let h0 = v.header().encode().len();
    let rk = RecoveryKey::generate();
    v.add_slot(SlotKind::Recovery { salt: [2; 16] }, &Factor::Recovery(&rk))
        .unwrap();
    let h1 = v.header().encode().len();
    let used_rk = v.capacity().1;
    println!(
        "header: with a password {h0} B; a recovery key adds {} B (header) and {} B (KEK table in the body)",
        h1 - h0,
        used_rk - used0
    );

    let used = |v: &vault::Vault| v.capacity().1;
    let mut last = used(&v);
    let mut measure =
        |v: &mut vault::Vault, what: &str, kind: Kind, label: &str, payload: &[u8]| {
            let id = v.add(kind, label, payload, 1).unwrap();
            let now = used(v);
            println!(
                "{what:<40} label {:>2} B, payload {:>4} B -> body +{:>4} B",
                label.len(),
                payload.len(),
                now - last
            );
            v.remove(id);
            last = used(v);
        };
    measure(&mut v, "BIP39, 12 words", Kind::Bip39, "Ledger", &[0u8; 16]);
    measure(&mut v, "BIP39, 24 words", Kind::Bip39, "Ledger", &[0u8; 32]);
    measure(
        &mut v,
        "BIP39 passphrase (20 chars)",
        Kind::Bip39Passphrase,
        "Ledger 25th",
        &[b'x'; 20],
    );
    measure(
        &mut v,
        "password (16 chars)",
        Kind::Text,
        "mail",
        &[b'x'; 16],
    );
    for (name, n) in [
        ("SSH ed25519", 399),
        ("SSH ECDSA P-256", 505),
        ("SSH RSA 2048", 1811),
    ] {
        measure(&mut v, name, Kind::SshKey, "github", &vec![b'x'; n]);
    }
    v.set_slot_name(0, "home").unwrap();
    println!(
        "a name for an unlock method: body +{} B (33 + length of the name)",
        used(&v) - last
    );
}
