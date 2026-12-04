//! What the panel shows for what the worker sees: rows, soft keys and which body.
//! Plain data, no Slint, so it is tested without a window.
//!
//! The panel fonts are printable ASCII only: every text here stays English and
//! without typographic characters, and text from elsewhere (entry names, errors)
//! goes through [`ascii`].

use flipctl_app::{pair, rule, text, Row};

use crate::worker::{Card, Contents, Entry, Reader, Seen, Session};

/// Which body is on the panel.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Body {
    Rows,
    Entries,
    Keyboard,
}

/// Whether the vault on the card can be unlocked here: one factor, and a
/// password among the methods. Two-factor needs FIDO2, which comes later.
pub fn can_unlock(seen: &Seen) -> bool {
    matches!(
        (&seen.reader, seen.card.as_ref().map(|c| &c.contents), &seen.session),
        (Reader::Ready, Some(Contents::Vault { methods, needed }), Session::Locked)
            if *needed <= 1 && methods.contains(&"password")
    )
}

/// The soft keys, left to right.
pub fn buttons(seen: &Seen, keyboard: bool) -> [&'static str; 5] {
    if keyboard {
        return ["Cancel", "", "", "", "Unlock"];
    }
    match &seen.session {
        Session::Locked if can_unlock(seen) => ["Close", "", "", "", "Unlock"],
        Session::Locked => ["Close", "", "", "", ""],
        Session::Unlocking | Session::GoingOffline => ["", "", "", "", ""],
        Session::ConfirmOffline => ["Lock", "", "", "", "Continue"],
        Session::OfflineFailed(_) | Session::Open { .. } => ["Lock", "", "", "", ""],
    }
}

pub fn body(seen: &Seen, keyboard: bool) -> Body {
    if keyboard {
        Body::Keyboard
    } else if matches!(seen.session, Session::Open { .. }) {
        Body::Entries
    } else {
        Body::Rows
    }
}

/// The keyboard's title line: what is typed, as stars only.
pub fn password_title(typed: usize) -> String {
    // The line is narrow: past this many the stars stop growing.
    const MAX_STARS: usize = 24;
    if typed == 0 {
        "Password".to_string()
    } else {
        format!("Password {}", "*".repeat(typed.min(MAX_STARS)))
    }
}

/// The rows of every screen but the list and the keyboard.
pub fn rows(seen: &Seen) -> Vec<Row> {
    let mut rows = vec![text("DESFireVault"), rule()];
    match &seen.session {
        Session::Locked => {}
        Session::Unlocking => {
            rows.push(text("Unlocking..."));
            rows.push(text("This takes a few seconds."));
            return rows;
        }
        Session::ConfirmOffline => {
            rows.push(text("This vault keeps the network"));
            rows.push(text("off while it is open."));
            rows.push(text("Continue switches it off."));
            return rows;
        }
        Session::GoingOffline => {
            rows.push(text("Switching the network off..."));
            return rows;
        }
        Session::OfflineFailed(why) => {
            rows.push(text("The network could not be"));
            rows.push(text("switched off. Lock the vault."));
            rows.push(text(ascii(why, 34)));
            return rows;
        }
        Session::Open { .. } => {}
    }
    let (message, reader) = match (&seen.reader, &seen.card) {
        (Reader::Searching, _) => ("Looking for the reader.", "-"),
        (Reader::Missing, _) => ("Connect the Proxmark3.", "not found"),
        (Reader::TooOld, _) => ("Update the Proxmark3 firmware.", "too old"),
        (Reader::Ready, None) => ("Place the card on the reader.", "Proxmark3"),
        (Reader::Ready, Some(card)) => (message(card), "Proxmark3"),
    };
    // The outcome of the last attempt ("Wrong password.") goes first.
    rows.push(text(seen.note.as_deref().map_or_else(|| message.to_string(), |n| ascii(n, 34))));
    rows.push(pair("Reader", reader));
    match &seen.card {
        None => rows.push(pair("Card", "-")),
        Some(card) => {
            let kind = if card.kind.is_empty() { "other" } else { card.kind.as_str() };
            rows.push(pair("Card", kind));
            rows.push(pair("UID", card.uid.as_str()));
            match &card.contents {
                Contents::Empty { free } => rows.push(pair("Free", format!("{free} bytes"))),
                Contents::Vault { methods, needed } => {
                    rows.push(pair("Unlock", methods.join(", ")));
                    // Always said, so one factor and two-factor are told apart at
                    // a glance.
                    rows.push(pair("Needs", factors(*needed)));
                }
                Contents::Unreadable(why) => rows.push(text(ascii(why, 34))),
                Contents::NotDesfire | Contents::Unfinished => {}
            }
        }
    }
    rows
}

/// The entry list: name and kind of each entry.
pub fn entries(seen: &Seen) -> Vec<(String, &'static str)> {
    match &seen.session {
        Session::Open { entries } => entries
            .iter()
            .map(|Entry { label, kind }| (ascii(label, 24), *kind))
            .collect(),
        _ => Vec::new(),
    }
}

/// How many unlock methods a vault needs, as the screen says it.
pub fn factors(needed: u8) -> String {
    match needed {
        0 | 1 => "1 factor".to_string(),
        2 => "2 factors (2FA)".to_string(),
        n => format!("{n} factors"),
    }
}

fn message(card: &Card) -> &'static str {
    match &card.contents {
        Contents::NotDesfire => "Not a DESFire card.",
        Contents::Empty { .. } => "No vault on this card.",
        Contents::Vault { needed, .. } if *needed > 1 => "Vault found. 2FA: not here yet.",
        Contents::Vault { methods, .. } if !methods.contains(&"password") => {
            "Vault found. No password set."
        }
        Contents::Vault { .. } => "Vault found.",
        Contents::Unfinished => "Vault setup was not finished.",
        Contents::Unreadable(_) => "Could not read the card.",
    }
}

/// Text for the panel fonts: printable ASCII only (anything else would be drawn
/// as `?`), German letters written out, at most `max` characters, cut with `..`
/// as the fonts have no ellipsis.
pub fn ascii(s: &str, max: usize) -> String {
    let mut clean = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            ' '..='~' => clean.push(c),
            'ä' => clean.push_str("ae"),
            'ö' => clean.push_str("oe"),
            'ü' => clean.push_str("ue"),
            'Ä' => clean.push_str("Ae"),
            'Ö' => clean.push_str("Oe"),
            'Ü' => clean.push_str("Ue"),
            'ß' => clean.push_str("ss"),
            _ => clean.push(' '),
        }
    }
    if clean.chars().count() <= max {
        clean
    } else {
        let cut: String = clean.chars().take(max.saturating_sub(2)).collect();
        format!("{cut}..")
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn card(contents: Contents) -> Seen {
        Seen {
            reader: Reader::Ready,
            card: Some(Card {
                id: "04A1B2C3D4E5F6".into(),
                uid: "04A1B2C3D4E5F6".into(),
                kind: "DESFire EV3".into(),
                contents,
            }),
            ..Seen::default()
        }
    }

    pub fn vault(needed: u8) -> Seen {
        card(Contents::Vault { methods: vec!["password", "FIDO2"], needed })
    }

    pub fn open() -> Seen {
        Seen {
            session: Session::Open {
                entries: vec![
                    Entry { label: "Bitcoin wallet".into(), kind: "BIP39" },
                    Entry { label: "Schlüssel Büro".into(), kind: "text" },
                    Entry { label: "server-1".into(), kind: "SSH key" },
                ],
            },
            ..vault(1)
        }
    }

    /// Every state the screens have, for the render and the ASCII tests.
    pub fn states() -> Vec<(&'static str, Seen)> {
        vec![
            ("no-reader", Seen { reader: Reader::Missing, ..Seen::default() }),
            ("no-card", Seen { reader: Reader::Ready, ..Seen::default() }),
            ("empty", card(Contents::Empty { free: 7_456 })),
            ("vault", vault(1)),
            ("vault-2fa", vault(2)),
            ("unreadable", card(Contents::Unreadable("card: authentication error \u{2013} retry".into()))),
            ("wrong-password", Seen { note: Some("Wrong password.".into()), ..vault(1) }),
            ("unlocking", Seen { session: Session::Unlocking, ..vault(1) }),
            ("confirm-offline", Seen { session: Session::ConfirmOffline, ..vault(1) }),
            ("offline-failed", Seen { session: Session::OfflineFailed("Still online: wlan0".into()), ..vault(1) }),
            ("open", open()),
        ]
    }

    #[test]
    fn every_text_is_ascii() {
        for (name, seen) in states() {
            let mut texts: Vec<String> = rows(&seen).into_iter().flat_map(|r| [r.label, r.value]).collect();
            texts.extend(entries(&seen).into_iter().flat_map(|(l, k)| [l, k.to_string()]));
            texts.extend(buttons(&seen, false).iter().map(|s| s.to_string()));
            for s in texts {
                assert!(s.chars().all(|c| (' '..='~').contains(&c)), "{name}: {s:?}");
            }
        }
    }

    #[test]
    fn one_factor_and_two_factor_are_told_apart() {
        let needs = |seen: Seen| rows(&seen).into_iter().find(|r| r.label == "Needs").map(|r| r.value);
        assert_eq!(needs(vault(1)).as_deref(), Some("1 factor"));
        assert_eq!(needs(vault(2)).as_deref(), Some("2 factors (2FA)"));
    }

    #[test]
    fn unlock_is_offered_only_where_it_can_work() {
        assert!(can_unlock(&vault(1)));
        assert!(!can_unlock(&vault(2)), "two-factor needs FIDO2");
        assert!(!can_unlock(&card(Contents::Vault { methods: vec!["FIDO2"], needed: 1 })));
        assert!(!can_unlock(&card(Contents::Empty { free: 1 })));
        assert!(!can_unlock(&Seen { session: Session::Unlocking, ..vault(1) }));
        assert_eq!(buttons(&vault(1), false)[4], "Unlock");
        assert_eq!(buttons(&vault(2), false)[4], "");
    }

    #[test]
    fn nothing_of_the_vault_shows_before_the_network_is_off() {
        for s in ["confirm-offline", "offline-failed"] {
            let seen = states().into_iter().find(|(n, _)| *n == s).unwrap().1;
            assert_eq!(body(&seen, false), Body::Rows);
            assert!(entries(&seen).is_empty());
        }
    }

    #[test]
    fn the_password_shows_as_stars_only() {
        assert_eq!(password_title(0), "Password");
        assert_eq!(password_title(3), "Password ***");
        assert_eq!(password_title(100).matches('*').count(), 24);
    }

    #[test]
    fn ascii_replaces_and_cuts() {
        assert_eq!(ascii("a\u{2013}b", 10), "a b");
        assert_eq!(ascii("Schlüssel", 20), "Schluessel");
        assert_eq!(ascii("abcdefghij", 6), "abcd..");
        assert_eq!(ascii("abc", 3), "abc");
    }
}
