//! `desfirevault watch`: live contact indicator for positioning cards and
//! implants. Read-only (the optional AES check starts an authentication and
//! abandons it, which changes nothing on the card).

use std::collections::VecDeque;
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use desfire::{Aid, Desfire};
use pm3::Proxmark3;

const WINDOW: usize = 10;

enum Poll {
    None,
    Contact {
        uid: String,
        kind: String,
        aes: Option<bool>,
    },
}

fn poll(pm3: &mut Proxmark3, aes_aid: Option<Aid>) -> Poll {
    // One attempt only: the field is on for a few ms per poll, then off.
    let Ok(card) = pm3.connect_attempts(1) else {
        pm3.drop_field();
        return Poll::None;
    };
    let uid = hex::encode_upper(&card.uid);
    let mut d = Desfire::new(&mut *pm3);
    let kind = match d.get_version() {
        Ok(v) => format!("DESFire {}", v.generation()),
        Err(_) => {
            drop(d);
            // Not a DESFire: is it a FIDO security key? (SELECT FIDO applet)
            let select = [
                0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01, 0x00,
            ];
            let kind = match desfire::Transport::transceive(&mut *pm3, &select) {
                Ok(r) if r.ends_with(&[0x90, 0x00]) => {
                    format!(
                        "FIDO security key ({})",
                        String::from_utf8_lossy(&r[..r.len() - 2])
                    )
                }
                _ => "ISO 14443-4 chip (neither DESFire nor FIDO)".to_string(),
            };
            pm3.drop_field();
            return Poll::Contact {
                uid,
                kind,
                aes: None,
            };
        }
    };
    let aes = aes_aid.map(|aid| {
        d.select_application(aid).is_ok()
            && matches!(d.exchange(0xAA, &[0x00]), Ok((0xAF, r)) if r.len() == 16)
    });
    drop(d);
    pm3.drop_field();
    Poll::Contact { uid, kind, aes }
}

/// Desktop feedback (KDE/freedesktop notification + sound), replacing one
/// notification instead of stacking new ones.
struct Notifier {
    id: Option<String>,
}

impl Notifier {
    fn show(&mut self, title: &str, body: &str, sound: &str) {
        let mut c = std::process::Command::new("notify-send");
        c.args(["-a", "DESFireVault", "-p", "-t", "0"]);
        if let Some(id) = &self.id {
            c.args(["-r", id]);
        }
        c.args([title, body]);
        if let Ok(out) = c.output() {
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !id.is_empty() {
                self.id = Some(id);
            }
        }
        let _ = std::process::Command::new("paplay")
            .arg(format!("/usr/share/sounds/freedesktop/stereo/{sound}.oga"))
            .spawn();
    }
}

pub fn run(port: &str, aes_check: Option<&str>, notify: bool) -> Result<()> {
    let aes_aid = aes_check
        .map(|s| {
            u32::from_str_radix(s, 16)
                .map(Aid)
                .context("AID must be hex, e.g. F0DF7E")
        })
        .transpose()?;
    let mut pm3 = Proxmark3::open(port).with_context(|| format!("opening Proxmark3 on {port}"))?;
    println!("Watching {port} - move the card / implant over the HF antenna. Ctrl+C to stop.");
    if aes_aid.is_some() {
        println!("AES check: the chip must also compute an AES challenge (needs more power).");
    }
    println!();

    let mut notifier = notify.then_some(Notifier { id: None });
    let mut shown: Option<bool> = None;
    let mut last_ok: Option<bool> = None;
    if let Some(n) = notifier.as_mut() {
        n.show(
            "DESFireVault: watching",
            "No contact yet - move the chip over the HF antenna.",
            "message-new-instant",
        );
    }
    let mut hist: VecDeque<bool> = VecDeque::with_capacity(WINDOW);
    let mut had_contact = false;
    let mut streak = 0usize;
    let start = Instant::now();
    loop {
        let r = poll(&mut pm3, aes_aid);
        let ok = matches!(
            &r,
            Poll::Contact {
                aes: None | Some(true),
                ..
            }
        );
        if hist.len() == WINDOW {
            hist.pop_front();
        }
        hist.push_back(ok);
        streak = if ok { streak + 1 } else { 0 };
        let bar: String = hist.iter().map(|&b| if b { '█' } else { '·' }).collect();
        let rate = hist.iter().filter(|&&b| b).count() * 100 / hist.len();
        let t = start.elapsed().as_secs();
        let line = match &r {
            Poll::None => format!("{t:>4}s  [{bar:<WINDOW$}] {rate:>3}%  no contact"),
            Poll::Contact { uid, kind, aes } => {
                let aes = match aes {
                    None => String::new(),
                    Some(true) => "  AES ok".into(),
                    Some(false) => "  AES FAILED (too little power?)".into(),
                };
                format!(
                    "{t:>4}s  [{bar:<WINDOW$}] {rate:>3}%  CONTACT {uid}  {kind}{aes}  (streak {streak})"
                )
            }
        };
        if ok && !had_contact {
            print!("\x07"); // bell on first contact
        }
        // Desktop notification on stable changes (same state twice in a row).
        if let Some(n) = notifier.as_mut() {
            // Contact is reported at once (it may last a single poll);
            // only the loss of contact must be seen twice, against flicker.
            let report = if ok {
                shown != Some(true)
            } else {
                last_ok == Some(false) && shown != Some(false)
            };
            if report {
                match &r {
                    Poll::Contact { uid, kind, .. } => n.show(
                        "DESFireVault: CONTACT",
                        &format!("{kind}\nUID {uid}"),
                        "complete",
                    ),
                    Poll::None => n.show(
                        "DESFireVault: no contact",
                        "Contact lost - keep moving the chip.",
                        "bell",
                    ),
                }
                shown = Some(ok);
            }
            last_ok = Some(ok);
        }
        had_contact = ok;
        print!("\r\x1b[2K{line}");
        std::io::stdout().flush()?;
        // ~2 polls per second keeps the reader mostly idle (less current
        // draw on the USB port during long sessions).
        std::thread::sleep(Duration::from_millis(450));
    }
}
