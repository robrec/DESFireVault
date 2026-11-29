//! Translation without extra tools: one catalogue (`i18n/de.txt`) for the
//! QML texts (looked up by a `QTranslator` in `cpp/app.cpp`) and for the
//! messages the worker sends.
//!
//! The language follows `DESFIREVAULT_LANG`, then `LANGUAGE`, `LC_ALL`,
//! `LC_MESSAGES`, `LANG` (first one set wins). Anything starting with `de`
//! gives German, everything else English (the source texts).
//!
//! Messages with values use `{}` in the catalogue: `"{} of {} bytes used"`
//! matches `"144 of 256 bytes used"`; the values are put into the German
//! text in the same order, and are themselves translated when the
//! catalogue knows them (e.g. an error inside "security key: {}").

use std::collections::HashMap;
use std::sync::OnceLock;

const GERMAN: &str = include_str!("../i18n/de.txt");

struct Catalogue {
    exact: HashMap<String, String>,
    /// (literal parts of the English text around each `{}`, German text),
    /// longest literal text first.
    templates: Vec<(Vec<String>, String)>,
}

fn unescape(s: &str) -> String {
    s.replace("\\n", "\n")
}

/// The pairs of a catalogue file.
pub(crate) fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    let mut en: Option<String> = None;
    for (n, line) in text.lines().enumerate() {
        if let Some(s) = line.strip_prefix("en: ") {
            if en.is_some() {
                return Err(format!("line {}: \"en:\" without \"de:\"", n + 1));
            }
            en = Some(unescape(s));
        } else if let Some(s) = line.strip_prefix("de: ") {
            let e = en
                .take()
                .ok_or(format!("line {}: \"de:\" without \"en:\"", n + 1))?;
            pairs.push((e, unescape(s)));
        } else if !(line.trim().is_empty() || line.starts_with('#')) {
            return Err(format!("line {}: not en:/de:/#: {line}", n + 1));
        }
    }
    if en.is_some() {
        return Err("last \"en:\" without \"de:\"".into());
    }
    Ok(pairs)
}

impl Catalogue {
    fn new(text: &str) -> Self {
        let mut exact = HashMap::new();
        let mut templates = Vec::new();
        for (en, de) in parse(text).expect("valid catalogue (checked by tests)") {
            if en.contains("{}") {
                let parts: Vec<String> = en.split("{}").map(str::to_string).collect();
                templates.push((parts, de));
            } else {
                exact.insert(en, de);
            }
        }
        templates.sort_by_key(|(parts, _): &(Vec<String>, String)| {
            std::cmp::Reverse(parts.iter().map(String::len).sum::<usize>())
        });
        Self { exact, templates }
    }

    fn lookup(&self, s: &str, depth: u8) -> Option<String> {
        if let Some(t) = self.exact.get(s) {
            return Some(t.clone());
        }
        if depth > 2 {
            return None;
        }
        for (parts, de) in &self.templates {
            if let Some(args) = match_template(parts, s) {
                let mut out = String::new();
                let mut rest = de.as_str();
                for a in &args {
                    let Some(i) = rest.find("{}") else { break };
                    out.push_str(&rest[..i]);
                    out.push_str(&self.lookup(a, depth + 1).unwrap_or_else(|| a.clone()));
                    rest = &rest[i + 2..];
                }
                out.push_str(rest);
                return Some(out);
            }
        }
        None
    }
}

/// Values of `s` for a template split at its `{}` into `parts`.
fn match_template(parts: &[String], s: &str) -> Option<Vec<String>> {
    let (first, last) = (parts.first()?, parts.last()?);
    if parts.len() < 2 || !s.starts_with(first.as_str()) || s.len() < first.len() + last.len() {
        return None;
    }
    let body = &s[first.len()..];
    if !body.ends_with(last.as_str()) {
        return None;
    }
    let mut body = &body[..body.len() - last.len()];
    let mut args = Vec::new();
    for mid in &parts[1..parts.len() - 1] {
        let i = body.find(mid.as_str())?;
        args.push(body[..i].to_string());
        body = &body[i + mid.len()..];
    }
    args.push(body.to_string());
    if args.iter().any(|a| a.is_empty()) {
        return None;
    }
    Some(args)
}

fn wants_german() -> bool {
    for var in [
        "DESFIREVAULT_LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_MESSAGES",
        "LANG",
    ] {
        if let Ok(v) = std::env::var(var)
            && !v.is_empty()
        {
            let first = v.split(':').next().unwrap_or("");
            return first.starts_with("de");
        }
    }
    false
}

fn catalogue() -> Option<&'static Catalogue> {
    static CAT: OnceLock<Option<Catalogue>> = OnceLock::new();
    CAT.get_or_init(|| wants_german().then(|| Catalogue::new(GERMAN)))
        .as_ref()
}

/// The translation of `s`, or `None` (then the English text is shown).
pub fn lookup(s: &str) -> Option<String> {
    catalogue()?.lookup(s, 0)
}

/// `s` in the user's language.
pub fn tr(s: &str) -> String {
    lookup(s).unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placeholders(s: &str) -> Vec<String> {
        let mut v: Vec<String> = (1..=9)
            .map(|i| format!("%{i}"))
            .filter(|p| s.contains(p.as_str()))
            .collect();
        v.push(format!("{{}}x{}", s.matches("{}").count()));
        v
    }

    /// Texts inside qsTr("...") of all QML files (string literals only).
    fn qml_texts() -> Vec<String> {
        let mut out = Vec::new();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/qml");
        for e in std::fs::read_dir(dir).unwrap() {
            let src = std::fs::read_to_string(e.unwrap().path()).unwrap();
            let mut rest = src.as_str();
            while let Some(i) = rest.find("qsTr(\"") {
                rest = &rest[i + 6..];
                let mut s = String::new();
                let mut chars = rest.char_indices();
                let mut end = 0;
                while let Some((j, c)) = chars.next() {
                    match c {
                        '\\' => match chars.next() {
                            Some((_, 'n')) => s.push('\n'),
                            Some((_, x)) => s.push(x),
                            None => {}
                        },
                        '"' => {
                            end = j;
                            break;
                        }
                        c => s.push(c),
                    }
                }
                rest = &rest[end..];
                out.push(s);
            }
        }
        out
    }

    #[test]
    fn catalogue_is_complete_and_consistent() {
        let pairs = parse(GERMAN).unwrap();
        let mut seen = std::collections::HashSet::new();
        for (en, de) in &pairs {
            assert!(seen.insert(en.clone()), "twice in the catalogue: {en}");
            assert_eq!(
                placeholders(en),
                placeholders(de),
                "placeholders differ: {en}"
            );
        }
        let missing: Vec<String> = qml_texts()
            .into_iter()
            .filter(|t| !seen.contains(t))
            .collect();
        assert!(missing.is_empty(), "QML texts without German: {missing:#?}");
    }

    #[test]
    fn card_texts_are_translated() {
        let cat = Catalogue::new(GERMAN);
        let mut raw = vec![0u8; 28];
        raw[0] = 0x04;
        raw[1] = 0x01;
        for major in [0x01u8, 0x33] {
            raw[3] = major;
            let v = desfire::CardVersion::parse(&raw).unwrap();
            for f in v.features() {
                assert!(cat.lookup(f.name, 0).is_some(), "feature {}", f.name);
                assert!(cat.lookup(f.note, 0).is_some(), "note {}", f.note);
                assert!(!f.detail.is_empty(), "no explanation for {}", f.name);
                assert!(cat.lookup(f.detail, 0).is_some(), "detail {}", f.detail);
            }
            for n in v.security_notes() {
                assert!(cat.lookup(n, 0).is_some(), "security note {n}");
            }
        }
    }

    #[test]
    fn templates_fill_and_translate_values() {
        let cat = Catalogue::new(GERMAN);
        assert_eq!(
            cat.lookup("112 of 256 bytes free", 0).unwrap(),
            "112 von 256 Bytes frei"
        );
        assert_eq!(
            cat.lookup(
                "security key: the user did not confirm on the security key",
                0
            )
            .unwrap(),
            "Security-Key: auf dem Security-Key wurde nicht bestätigt"
        );
        assert_eq!(
            cat.lookup("Removed the recovery key. It no longer opens the vault.", 0)
                .unwrap(),
            "Recovery-Key entfernt. Sie öffnet den Tresor nicht mehr."
        );
        assert!(cat.lookup("something unknown", 0).is_none());
        // Every kind of observer finding has a German text.
        let mut texts: Vec<String> = observers::process_findings(&[
            observers::Proc {
                name: "krfb".into(),
                input_devices: true,
            },
            observers::Proc {
                name: "obs".into(),
                input_devices: false,
            },
            observers::Proc {
                name: "zoom".into(),
                input_devices: false,
            },
        ])
        .into_iter()
        .map(|f| f.text)
        .collect();
        texts.extend(
            observers::session_findings(Some("x11"), None, Some(":0"), None)
                .into_iter()
                .map(|f| f.text),
        );
        texts.extend(
            observers::session_findings(Some("wayland"), Some("w"), None, Some("xcb"))
                .into_iter()
                .map(|f| f.text),
        );
        for t in [
            "Your screen is being shared or recorded.",
            "Your screen is being shared or recorded by Firefox.",
            "The camera is in use (video call?).",
            "The camera is in use by Zoom (video call?).",
            "The microphone is in use by Zoom (call?).",
            "A library is injected into DESFireVault (LD_PRELOAD=/tmp/x.so).",
            "Your user is in the group \"input\": every program you run can read the keyboard directly.",
        ] {
            texts.push(t.into());
        }
        for t in texts {
            assert!(cat.lookup(&t, 0).is_some(), "no German for: {t}");
        }
    }

    #[test]
    fn network_texts_are_translated() {
        let cat = Catalogue::new(GERMAN);
        for e in [
            netguard::Error::NoNetworkManager("nmcli: not found".into()),
            netguard::Error::Nmcli("Not authorized to control networking.".into()),
            netguard::Error::Marker(std::io::Error::other("read-only")),
        ] {
            let t = e.to_string();
            assert!(cat.lookup(&t, 0).is_some(), "no German for: {t}");
        }
        for e in [
            sshagent::Error::NoAgent("SSH_AUTH_SOCK is not set".into()),
            sshagent::Error::Add("the key was not added (passphrase cancelled?)".into()),
            sshagent::Error::Protocol("the agent did not remove the key"),
            sshagent::Error::Marker("read-only".into()),
        ] {
            let t = e.to_string();
            assert!(cat.lookup(&t, 0).is_some(), "no German for: {t}");
        }
        assert_eq!(
            cat.lookup(
                "SSH key \"github\" not in the agent: ssh-add: the key was not added (passphrase cancelled?)",
                0
            )
            .unwrap(),
            "SSH-Key „github“ nicht im Agent: ssh-add: der Key wurde nicht hinzugefügt (Passphrase abgebrochen?)"
        );
        assert_eq!(
            cat.lookup("Still connected to the internet through: wg0", 0)
                .unwrap(),
            "Noch mit dem Internet verbunden über: wg0"
        );
    }
}
