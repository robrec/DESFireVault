//! DESFireVault on the Flipper One's built-in display.
//!
//! Third step: the reader and the card are watched, and a vault with a password
//! is unlocked to its entry list (names and kinds; no secret is shown yet). The
//! flows follow DESIGN.md, "User interface (Flipper One)".
//!
//! - `worker.rs` owns the Proxmark3 and the open vault, in a thread of its own.
//! - `screen.rs` turns what it sees into rows, keys and the body to show.
//! - This file is the window: flipctl's keyboard, the keys, the clock.
//!
//! The password never reaches flipctl: the keyboard is drawn by this app in
//! keys-only mode, the typed text is kept here in a buffer that is zeroed, and
//! the panel shows stars.

mod screen;
mod worker;

slint::include_modules!();

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flipctl_app::keyboard::{Exit, TextInput, Typed};
use flipctl_app::{Key, StatusSource};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use screen::Body;
use worker::{Cmd, Seen, Session};

/// How often the window looks at the worker and lets the keyboard animate.
const TICK: Duration = Duration::from_millis(100);
/// Lock an open vault after this long without a key, as the KDE app does.
const INACTIVITY: Duration = Duration::from_secs(5 * 60);
/// Entry rows the list shows at once (panel minus status bar and soft keys).
const LIST_ROWS: usize = 5;

struct App {
    seen: Arc<Mutex<Seen>>,
    /// What was last drawn, to redraw only on a change.
    shown: Seen,
    cmd: Sender<Cmd>,
    /// The keyboard, while the password is being typed.
    kb: Option<TextInput>,
    /// What has been typed: kept here, zeroed when dropped, never in the model.
    password: Zeroizing<String>,
    selected: usize,
    scroll: usize,
    last_key: Instant,
}

impl App {
    fn new(seen: Arc<Mutex<Seen>>, cmd: Sender<Cmd>) -> Self {
        Self {
            seen,
            shown: Seen::default(),
            cmd,
            kb: None,
            password: Zeroizing::new(String::new()),
            selected: 0,
            scroll: 0,
            last_key: Instant::now(),
        }
    }

    /// Take what the worker sees now; true when it changed.
    fn refresh(&mut self) -> bool {
        let now = self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if now == self.shown {
            return false;
        }
        if !matches!(now.session, Session::Open { .. }) {
            self.selected = 0;
            self.scroll = 0;
        }
        // A keyboard left open over a card that went away has nothing to unlock.
        if self.kb.is_some() && !screen::can_unlock(&now) {
            self.close_keyboard();
        }
        self.shown = now;
        true
    }

    fn close_keyboard(&mut self) {
        self.kb = None;
        self.password = Zeroizing::new(String::new());
    }

    fn send(&self, cmd: Cmd) {
        // The worker only stops with the app.
        let _ = self.cmd.send(cmd);
    }

    /// One key going down. Returns false for one left to flipctl's default
    /// (Close closes the app, Back sends it to the background).
    fn key(&mut self, key: Key) -> bool {
        self.last_key = Instant::now();
        if let Some(kb) = self.kb.as_mut() {
            let exit = kb.key(key.flipper(), true);
            for typed in kb.take_typed() {
                match typed {
                    Typed::Text(s) => self.password.push_str(&Zeroizing::new(s)),
                    Typed::Backspace => {
                        self.password.pop();
                    }
                    Typed::Up | Typed::Down => {}
                }
            }
            match exit {
                Some(Exit::Save(_)) if !self.password.is_empty() => {
                    let password = std::mem::replace(&mut self.password, Zeroizing::new(String::new()));
                    self.kb = None;
                    self.send(Cmd::Unlock(password));
                }
                Some(Exit::Save(_)) => {}
                Some(Exit::Cancel) => self.close_keyboard(),
                None => {}
            }
            return true;
        }
        let seen = &self.shown;
        match (&seen.session, key) {
            (Session::Locked, Key::Ok | Key::Run) if screen::can_unlock(seen) => {
                self.kb = Some(TextInput::keys("Password"));
                true
            }
            // Busy: no key may close the app or start something else.
            (Session::Unlocking | Session::GoingOffline, _) => true,
            (Session::ConfirmOffline, Key::Run) => {
                self.send(Cmd::Continue);
                true
            }
            (Session::ConfirmOffline | Session::OfflineFailed(_) | Session::Open { .. }, Key::Escape) => {
                self.send(Cmd::Lock);
                true
            }
            (Session::Open { .. }, Key::Up | Key::Down) => {
                let n = screen::entries(seen).len();
                if n > 0 {
                    self.selected = if key == Key::Up {
                        self.selected.saturating_sub(1)
                    } else {
                        (self.selected + 1).min(n - 1)
                    };
                    if self.selected < self.scroll {
                        self.scroll = self.selected;
                    } else if self.selected >= self.scroll + LIST_ROWS {
                        self.scroll = self.selected + 1 - LIST_ROWS;
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn release(&mut self, key: Key) {
        if let Some(kb) = self.kb.as_mut() {
            kb.release(key.flipper());
        }
    }

    /// The clock: inactivity lock and the keyboard's press flash. True when the
    /// keyboard needs drawing again.
    fn tick(&mut self) -> bool {
        let open = !matches!(self.shown.session, Session::Locked);
        if open && self.last_key.elapsed() >= INACTIVITY {
            self.last_key = Instant::now();
            self.send(Cmd::Lock);
        }
        self.kb.as_mut().is_some_and(|kb| kb.animating())
    }
}

/// Put the state on the window.
fn apply(ui: &AppWindow, app: &App) {
    let seen = &app.shown;
    let keyboard = app.kb.is_some();
    ui.set_buttons(strings(&screen::buttons(seen, keyboard)));
    match screen::body(seen, keyboard) {
        Body::Rows => {
            ui.set_mode(0);
            let rows: Vec<DetailRow> = screen::rows(seen)
                .iter()
                .map(|r| DetailRow {
                    kind: r.kind,
                    label: r.label.as_str().into(),
                    value: r.value.as_str().into(),
                    percent: r.percent,
                    dim: r.dim,
                })
                .collect();
            ui.set_rows(ModelRc::new(VecModel::from(rows)));
        }
        Body::Entries => {
            ui.set_mode(1);
            let items: Vec<ListItem> = screen::entries(seen)
                .into_iter()
                .map(|(label, kind)| ListItem { label: label.into(), status: kind.into(), frames: 1, ..ListItem::default() })
                .collect();
            ui.set_items(ModelRc::new(VecModel::from(items)));
            ui.set_selected(app.selected as i32);
            ui.set_scroll(app.scroll as i32);
        }
        Body::Keyboard => {
            ui.set_mode(2);
            apply_keyboard(ui, app);
        }
    }
}

/// The keyboard, as speedtest puts it up, with the title line ours: stars only.
fn apply_keyboard(ui: &AppWindow, app: &App) {
    let Some(kb) = app.kb.as_ref() else { return };
    let v = kb.view("", false);
    ui.set_kb_title(screen::password_title(app.password.chars().count()).into());
    let cells: Vec<KbCell> = v
        .cells
        .iter()
        .map(|c| KbCell {
            x: c.x as f32,
            y: c.y as f32,
            w: c.w as f32,
            text: c.text.as_str().into(),
            icon: c.icon,
            icon_w: c.icon_w as f32,
            icon_h: c.icon_h as f32,
            selected: c.selected,
            pressed: c.pressed,
            clip_h: c.clip_h as f32,
        })
        .collect();
    ui.set_kb_cells(ModelRc::new(VecModel::from(cells)));
    ui.set_kb_chrome_x(v.chrome.0);
    ui.set_kb_chrome_y(v.chrome.1);
    ui.set_kb_chrome_w(v.chrome.2);
    ui.set_kb_chrome_h(v.chrome.3);
    ui.set_kb_lang_label(v.lang_label.into());
    ui.set_kb_tab_label(v.tab_label.into());
    ui.set_kb_tab_focus(v.tab_focus);
    ui.set_kb_tab_pressed(v.tab_pressed);
}

fn strings(labels: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(labels.iter().map(|s| SharedString::from(*s)).collect::<Vec<_>>()))
}

fn main() -> Result<(), slint::PlatformError> {
    // Before any thread: SIGTERM and the like bring the network back first.
    netguard::release_on_termination(|| {});
    // A network left off by an earlier run that did not end cleanly.
    let _ = netguard::restore_stale();

    let ui = AppWindow::new()?;
    let (seen, cmd) = worker::start(worker::port());
    let state = Rc::new(RefCell::new(App::new(seen, cmd)));
    apply(&ui, &state.borrow());

    let mut status = StatusSource::new(Duration::from_secs(2));
    flipctl_app::apply_status!(&ui, PanelStatus, status.current());

    let clock = slint::Timer::default();
    let (weak, ticked) = (ui.as_weak(), Rc::clone(&state));
    clock.start(slint::TimerMode::Repeated, TICK, move || {
        let Some(ui) = weak.upgrade() else { return };
        let mut app = ticked.borrow_mut();
        let animating = app.tick();
        if app.refresh() || animating {
            apply(&ui, &app);
        }
        if let Some(now) = status.poll() {
            flipctl_app::apply_status!(&ui, PanelStatus, now);
        }
    });

    let (weak, pressed) = (ui.as_weak(), Rc::clone(&state));
    let (weak_up, released) = (ui.as_weak(), Rc::clone(&state));
    let _keys = flipctl_app::attach!(
        &ui,
        PanelStatus,
        AppKeys,
        move |key| {
            let mut app = pressed.borrow_mut();
            let used = app.key(key);
            if let Some(ui) = weak.upgrade() {
                apply(&ui, &app);
            }
            used
        },
        move |key| {
            let mut app = released.borrow_mut();
            app.release(key);
            if let Some(ui) = weak_up.upgrade() {
                apply(&ui, &app);
            }
        }
    );
    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flipctl_app::theme;
    use screen::tests::{states, vault};

    /// The window showing a fixed state, as the panel gets it. With
    /// `DESFIREVAULT_RENDER=1` the frame is left in target/render/<name>.png.
    fn shot(name: &str, app: &App) -> Vec<u8> {
        let window = flipctl_app::render::panel();
        let ui = AppWindow::new().expect("window");
        apply(&ui, app);
        ui.show().expect("show");
        let frame = flipctl_app::render::frame(&window);
        ui.hide().expect("hide");
        if std::env::var_os("DESFIREVAULT_RENDER").is_some() {
            let path = std::path::Path::new("target/render").join(format!("{name}.png"));
            flipctl_app::render::save(&path, &frame);
        }
        frame
    }

    fn app(seen: Seen) -> App {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut app = App::new(Arc::new(Mutex::new(seen)), tx);
        app.refresh();
        app
    }

    fn only_tokens(name: &str, frame: &[u8]) {
        let allowed: Vec<u8> = theme::ALL_COLORS.iter().map(|(_, _, r, ..)| *r).collect();
        let stride = usize::from(theme::PANEL_W);
        assert_eq!(frame.len(), stride * usize::from(theme::PANEL_H));
        // The status bar's icons and the keyboard's glyph sprites have edges of
        // their own greys: checked below the bar, and not on the keyboard.
        let below_bar = stride * usize::try_from(theme::metric::STATUS_BAR_H).unwrap();
        let offenders: Vec<String> = frame
            .iter()
            .enumerate()
            .skip(below_bar)
            .filter(|(_, px)| !allowed.contains(px))
            .take(8)
            .map(|(i, px)| format!("({}, {}) = {px}", i % stride, i / stride))
            .collect();
        assert!(offenders.is_empty(), "{name}: off-palette pixels: {offenders:?}");
    }

    #[test]
    fn every_screen_is_drawn_only_in_tokens() {
        for (name, seen) in states() {
            only_tokens(name, &shot(name, &app(seen)));
        }
    }

    #[test]
    fn the_keyboard_shows_stars_and_keeps_nothing_in_its_model() {
        let mut a = app(vault(1));
        assert!(a.key(Key::Run), "Unlock opens the keyboard");
        assert!(a.kb.is_some());
        // OK types the key under the cursor, Edit is backspace.
        a.key(Key::Ok);
        a.key(Key::Ok);
        assert_eq!(a.password.chars().count(), 2);
        a.key(Key::Edit);
        assert_eq!(a.password.chars().count(), 1);
        assert!(a.kb.as_ref().unwrap().text.is_empty(), "the keyboard's own field stays empty");
        shot("keyboard", &a);
        // Cancel drops what was typed.
        a.key(Key::Escape);
        assert!(a.kb.is_none());
        assert!(a.password.is_empty());
    }

    #[test]
    fn no_key_closes_the_app_while_it_is_busy() {
        let mut a = app(Seen { session: Session::Unlocking, ..vault(1) });
        assert!(a.key(Key::Escape));
        assert!(a.key(Key::Back));
    }
}
