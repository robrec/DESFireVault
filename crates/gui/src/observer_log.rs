// SPDX-License-Identifier: GPL-3.0-or-later
//! Log of possible onlookers (screen sharing, recorders, remote access,
//! keystroke readers ...): when each finding appeared and went away, so the
//! user can look up afterwards which program was recording.
//!
//! Only findings of level "caution" and "danger" are logged (the ones the
//! window warns about). A new event counts as unseen until the user marks
//! it; the window shows the number. The log is kept in
//! `$XDG_STATE_HOME/desfirevault/observers.log` (default
//! `~/.local/state/...`, mode 0600), at most [`MAX`] events, one per line:
//! `start<TAB>end<TAB>level<TAB>seen<TAB>text` (times in Unix seconds, end
//! `-` while it lasts). It holds program names and times, no secrets.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

use observers::{Finding, Level};

/// Events kept; older ones are dropped.
pub const MAX: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub start: u64,
    /// `None` while the finding is still there.
    pub end: Option<u64>,
    /// 2 = caution, 3 = danger.
    pub level: u8,
    pub seen: bool,
    /// English, as the observers crate wrote it (translated for display).
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Log {
    events: Vec<Event>,
    path: Option<PathBuf>,
}

impl Log {
    /// The log of this user (empty if there is none yet).
    pub fn open() -> Self {
        let path = std::env::var_os("XDG_STATE_HOME")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .map(|p| p.join("desfirevault").join("observers.log"));
        let events = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| parse(&s))
            .unwrap_or_default();
        Log { events, path }
    }

    /// A log that is not saved anywhere (tests).
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Log::default()
    }

    /// Take the findings of one scan at time `now`: a finding not already
    /// open starts an event, an open event no longer found ends. Returns
    /// whether anything changed (and then saves).
    pub fn update(&mut self, found: &[Finding], now: u64) -> bool {
        let relevant: Vec<&Finding> = found.iter().filter(|f| f.level >= Level::Caution).collect();
        let mut changed = false;
        for e in self.events.iter_mut().filter(|e| e.end.is_none()) {
            if !relevant.iter().any(|f| f.text == e.text) {
                e.end = Some(now);
                changed = true;
            }
        }
        for f in relevant {
            let open = self
                .events
                .iter()
                .any(|e| e.end.is_none() && e.text == f.text);
            if !open {
                self.events.push(Event {
                    start: now,
                    end: None,
                    level: f.level as u8,
                    seen: false,
                    text: f.text.clone(),
                });
                changed = true;
            }
        }
        if self.events.len() > MAX {
            let drop = self.events.len() - MAX;
            self.events.drain(..drop);
        }
        if changed {
            self.save();
        }
        changed
    }

    /// Events not looked at yet.
    pub fn unseen(&self) -> usize {
        self.events.iter().filter(|e| !e.seen).count()
    }

    /// Mark event `index` (as numbered in [`Log::json`]) as seen, or all
    /// with `None`.
    pub fn mark_seen(&mut self, index: Option<usize>) {
        match index {
            Some(i) => {
                if let Some(e) = self.events.get_mut(i) {
                    e.seen = true;
                }
            }
            None => self.events.iter_mut().for_each(|e| e.seen = true),
        }
        self.save();
    }

    /// Forget all ended events (the ones still going on stay).
    pub fn clear(&mut self) {
        self.events.retain(|e| e.end.is_none());
        self.save();
    }

    /// The events for the UI, newest first, texts translated with `tr`.
    pub fn json(&self, tr: impl Fn(&str) -> String) -> String {
        let items: Vec<String> = self
            .events
            .iter()
            .enumerate()
            .rev()
            .map(|(i, e)| {
                format!(
                    "{{\"index\":{i},\"start\":{},\"end\":{},\"level\":{},\"seen\":{},\"text\":{}}}",
                    e.start,
                    e.end.map_or("null".into(), |t| t.to_string()),
                    e.level,
                    e.seen,
                    json_str(&tr(&e.text))
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        if let Some(dir) = path.parent() {
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir);
        }
        let mut text = String::new();
        for e in &self.events {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                e.start,
                e.end.map_or("-".into(), |t| t.to_string()),
                e.level,
                u8::from(e.seen),
                e.text.replace(['\t', '\n', '\r'], " ")
            ));
        }
        // Write a new file and rename it over the old one: never half a log.
        let tmp = path.with_extension("log.tmp");
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        if written.is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn parse(s: &str) -> Vec<Event> {
    let mut v: Vec<Event> = s
        .lines()
        .filter_map(|l| {
            let mut p = l.splitn(5, '\t');
            let start = p.next()?.parse().ok()?;
            let end = match p.next()? {
                "-" => None,
                t => Some(t.parse().ok()?),
            };
            let level = p.next()?.parse().ok()?;
            let seen = p.next()? == "1";
            let text = p.next()?.to_string();
            Some(Event {
                start,
                end,
                level,
                seen,
                text,
            })
        })
        .collect();
    if v.len() > MAX {
        v.drain(..v.len() - MAX);
    }
    v
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(level: Level, text: &str) -> Finding {
        Finding {
            level,
            text: text.into(),
        }
    }

    #[test]
    fn events_start_end_and_count_as_unseen() {
        let mut log = Log::in_memory();
        let rec = find(Level::Caution, "A screen recorder is running (OBS Studio).");
        let mic = find(Level::Info, "The microphone is in use.");
        assert!(log.update(&[rec.clone(), mic], 100));
        assert_eq!(log.unseen(), 1, "info findings are not logged");
        assert!(
            !log.update(std::slice::from_ref(&rec), 102),
            "still the same event"
        );
        assert!(log.update(&[], 110));
        assert_eq!(log.events[0].end, Some(110));
        // Appears again: a new event.
        assert!(log.update(std::slice::from_ref(&rec), 120));
        assert_eq!(log.unseen(), 2);
        log.mark_seen(Some(0));
        assert_eq!(log.unseen(), 1);
        log.mark_seen(None);
        assert_eq!(log.unseen(), 0);
        log.clear();
        assert_eq!(log.events.len(), 1, "the running one stays");
        let j = log.json(|s| s.to_string());
        assert!(j.contains("\"end\":null") && j.contains("OBS Studio"));
    }

    #[test]
    fn file_format_round_trip() {
        let e = vec![
            Event {
                start: 1,
                end: Some(5),
                level: 3,
                seen: true,
                text: "Screen shared by \"Zoom\".".into(),
            },
            Event {
                start: 7,
                end: None,
                level: 2,
                seen: false,
                text: "x".into(),
            },
        ];
        let text: String = e
            .iter()
            .map(|e| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    e.start,
                    e.end.map_or("-".into(), |t| t.to_string()),
                    e.level,
                    u8::from(e.seen),
                    e.text
                )
            })
            .collect();
        assert_eq!(parse(&text), e);
        assert!(parse("garbage\n1\tx\n").is_empty());
    }
}
