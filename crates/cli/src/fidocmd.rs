//! FIDO2 security key commands.

use anyhow::{Context, Result};
use fido2::{Client, Info};
use pm3::Proxmark3;

fn print_info(info: &Info, retries: Option<u32>) {
    let aaguid = info
        .aaguid
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    println!("Versions          : {}", info.versions.join(", "));
    println!("Extensions        : {}", info.extensions.join(", "));
    println!(
        "hmac-secret       : {}",
        if info.supports_hmac_secret() {
            "yes"
        } else {
            "NO - cannot be used"
        }
    );
    println!("AAGUID            : {aaguid}");
    println!(
        "PIN               : {}",
        match info.client_pin_set {
            Some(true) => "set",
            Some(false) => "supported, not set",
            None => "not supported",
        }
    );
    if let Some(r) = retries {
        println!("PIN tries left    : {r}");
    }
    println!("PIN protocols     : {:?}", info.pin_protocols);
    println!(
        "Register w/o PIN  : {}",
        if info.make_credential_needs_pin() {
            "no (PIN needed once when setting up)"
        } else {
            "yes"
        }
    );
    if let Some(n) = info.max_credential_id_len {
        println!("Max credential ID : {n} bytes");
    }
}

pub fn info(port: &str, nfc: bool) -> Result<()> {
    if nfc {
        let mut pm3 =
            Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
        pm3.connect().context("no security key on the reader")?;
        let mut c = Client::connect(pm3).context("reading the security key over NFC")?;
        let retries = if c.info().client_pin_set == Some(true) {
            c.pin_retries().ok()
        } else {
            None
        };
        println!("Security key via NFC ({port})");
        print_info(c.info(), retries);
    } else {
        let keys = fido2::hid::list();
        if keys.is_empty() {
            anyhow::bail!("no FIDO security key found on USB (plug it in; check `lsusb`)");
        }
        for k in &keys {
            println!("Security key via USB: {} ({})", k.name, k.path.display());
        }
        let mut c = Client::usb().context("reading the security key over USB")?;
        let retries = if c.info().client_pin_set == Some(true) {
            c.pin_retries().ok()
        } else {
            None
        };
        print_info(c.info(), retries);
    }
    Ok(())
}
