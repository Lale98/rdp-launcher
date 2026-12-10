// egui front end. All real work happens in the worker thread: the UI sends `Cmd`s and polls `Event`s every frame.
// Secret fields are emptied (`take`) the moment they are sent and never logged.
mod list;
pub mod theme;

use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, Frame, Key, Margin, RichText};

use self::list::{FolderDialog, SortCol, View};
use self::theme::{card, keycap, primary_button, text_edit, tok};

use crate::config::Protection;
use crate::connection::Connection;
use crate::local::validate;
use crate::lock::is_session_locked;
use crate::worker::{spawn, Cmd, Event};

/// Case-insensitive substring match on name, address and username; an empty query matches everything.
pub fn filter<'a>(conns: &'a [Connection], query: &str) -> Vec<&'a Connection> {
    let q = query.trim().to_lowercase();
    conns
        .iter()
        .filter(|c| [&c.name, &c.address, &c.username].iter().any(|f| f.to_lowercase().contains(&q)))
        .collect()
}

#[derive(PartialEq, Clone, Copy)]
enum Screen {
    Loading,
    Welcome,
    Unlock,
    Mfa,
    List,
    Editor,
    Settings,
}

/// Empty secret fields travel as `None`, never as `Some("")`. The field is cleared either way.
fn take_opt(s: &mut String) -> Option<String> {
    let s = std::mem::take(s);
    (!s.is_empty()).then_some(s)
}

/// A 12 px secondary caption, 4 px above its control.
fn caption(ui: &mut egui::Ui, text: &str) {
    let color = tok(ui).secondary;
    ui.label(RichText::new(text).size(12.0).color(color));
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, secret: bool) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        caption(ui, label);
        ui.add(text_edit(value).password(secret).desired_width(f32::INFINITY))
    })
    .inner
}

pub struct App {
    tx: Sender<Cmd>,
    rx: Receiver<Event>,
    screen: Screen,
    focus_field: bool,
    conns: Vec<Connection>,
    folders: Vec<String>,
    passbolt_url: Option<String>,
    /// (master password needed, Passbolt passphrase needed)
    unlock: (bool, bool),
    status: Option<(String, bool)>,
    working: bool,
    last_lock_check: Instant,
    was_locked: bool,
    // Welcome
    protection: Protection,
    master: String,
    confirm: String,
    // Unlock / Mfa
    unlock_master: String,
    unlock_passphrase: String,
    mfa_code: String,
    // List
    search: String,
    view: View,
    /// False until the first listing or a user pick decides the view.
    view_chosen: bool,
    sort: Option<(SortCol, bool)>,
    folder_dialog: Option<FolderDialog>,
    /// Rows shown by the current view or search.
    shown: usize,
    selected_key: Option<String>,
    scroll_to_selected: bool,
    confirm_delete: Option<(String, String)>,
    // Editor
    editing: Option<String>,
    name: String,
    address: String,
    username: String,
    password: String,
    folder: String,
    clear_password: bool,
    editor_error: Option<String>,
    // Settings
    url: String,
    key_path: String,
    pb_passphrase: String,
    confirm_disconnect: bool,
}

impl App {
    pub fn new() -> App {
        let (tx, rx) = spawn();
        App {
            tx,
            rx,
            screen: Screen::Loading,
            focus_field: false,
            conns: vec![],
            folders: vec![],
            passbolt_url: None,
            unlock: (false, false),
            status: None,
            working: true, // the worker's first event may take a moment: show a busy state until it arrives
            last_lock_check: Instant::now(),
            was_locked: false,
            protection: Protection::Dpapi,
            master: String::new(),
            confirm: String::new(),
            unlock_master: String::new(),
            unlock_passphrase: String::new(),
            mfa_code: String::new(),
            search: String::new(),
            view: View::All,
            view_chosen: false,
            sort: None,
            folder_dialog: None,
            shown: 0,
            selected_key: None,
            scroll_to_selected: false,
            confirm_delete: None,
            editing: None,
            name: String::new(),
            address: String::new(),
            username: String::new(),
            password: String::new(),
            folder: String::new(),
            clear_password: false,
            editor_error: None,
            url: String::new(),
            key_path: String::new(),
            pb_passphrase: String::new(),
            confirm_disconnect: false,
        }
    }

    fn go(&mut self, screen: Screen) {
        self.screen = screen;
        self.focus_field = true;
        self.confirm_delete = None;
        self.confirm_disconnect = false;
    }

    fn send(&mut self, cmd: Cmd) {
        self.working = true;
        self.status = None;
        let _ = self.tx.send(cmd); // a dead worker already reported "Internal error"
    }

    fn clear_secrets(&mut self) {
        for s in [&mut self.master, &mut self.confirm, &mut self.unlock_master, &mut self.unlock_passphrase, &mut self.mfa_code, &mut self.password, &mut self.pb_passphrase] {
            s.clear();
        }
    }

    fn on_event(&mut self, event: Event) {
        self.working = false;
        match event {
            Event::NeedSetup => self.go(Screen::Welcome),
            Event::NeedUnlock { master, passbolt } => {
                self.unlock = (master, passbolt);
                if master {
                    self.conns.clear();
                    self.folders.clear();
                    self.folder_dialog = None;
                    self.clear_secrets();
                    self.go(Screen::Unlock);
                } else if matches!(self.screen, Screen::Loading | Screen::Unlock | Screen::Mfa) {
                    self.go(Screen::List); // locals first, the Passbolt prompt sits above the list
                }
            }
            Event::NeedMfa => self.go(Screen::Mfa),
            Event::Folders(folders) => {
                if matches!(&self.view, View::Folder(p) if !folders.contains(p)) {
                    self.view = View::All; // the folder was renamed or deleted
                }
                self.folders = folders;
            }
            Event::Connections(conns) => {
                if !self.view_chosen {
                    self.view_chosen = true; // decided once, at the first listing: a later Connect never switches the view
                    if conns.iter().any(|c| c.last_used.is_some()) {
                        self.view = View::Recent;
                    }
                }
                self.conns = conns;
                self.unlock.0 = false;
                if !matches!(self.screen, Screen::List | Screen::Settings | Screen::Editor) {
                    self.go(Screen::List);
                }
            }
            Event::PassboltUrl(url) => {
                if url.is_none() {
                    self.unlock.1 = false; // disconnected: no Passbolt passphrase to ask for
                }
                self.passbolt_url = url;
            }
            Event::Status(s) => self.status = Some((s, false)),
            Event::Error(e) => self.status = Some((e, true)),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.rx.try_recv() {
            self.on_event(event);
        }
        if self.last_lock_check.elapsed() >= Duration::from_secs(2) {
            self.last_lock_check = Instant::now();
            let locked = is_session_locked();
            if locked && !self.was_locked {
                self.clear_secrets();
                let _ = self.tx.send(Cmd::Lock);
            }
            self.was_locked = locked;
        }
        ctx.request_repaint_after(Duration::from_millis(if self.working { 250 } else { 2000 }));
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.heading("Protect local connections with:");
        ui.radio_value(&mut self.protection, Protection::Dpapi, "Windows account (DPAPI)");
        ui.radio_value(&mut self.protection, Protection::Master, "Master password");
        let mut ok = true;
        if self.protection == Protection::Master {
            field(ui, "Master password", &mut self.master, true);
            field(ui, "Confirm", &mut self.confirm, true);
            let color = tok(ui).secondary;
            ui.label(RichText::new("If you forget it, local connections cannot be recovered.").color(color));
            ok = !self.master.is_empty() && self.master == self.confirm;
        }
        ui.add_space(8.0);
        if ui.add_enabled_ui(ok, |ui| primary_button(ui, None, "Continue", None)).inner.clicked() {
            let master_password = (self.protection == Protection::Master).then(|| take_opt(&mut self.master)).flatten();
            self.confirm.clear();
            self.send(Cmd::Setup { protection: self.protection, master_password });
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Unlock");
        let mut enter = false;
        if self.unlock.0 {
            let r = field(ui, "Master password", &mut self.unlock_master, true);
            if std::mem::take(&mut self.focus_field) {
                r.request_focus();
            }
            enter |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        }
        if self.unlock.1 {
            let r = field(ui, "Passbolt passphrase", &mut self.unlock_passphrase, true);
            enter |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        }
        ui.add_space(8.0);
        if primary_button(ui, None, "Unlock", None).clicked() || enter {
            self.submit_unlock();
        }
    }

    fn submit_unlock(&mut self) {
        let master_password = take_opt(&mut self.unlock_master);
        let passbolt_passphrase = take_opt(&mut self.unlock_passphrase);
        let had_passphrase = passbolt_passphrase.is_some();
        self.send(Cmd::Unlock { master_password, passbolt_passphrase });
        if had_passphrase {
            self.unlock.1 = false; // the worker asks again (NeedUnlock) if the passphrase was wrong
        }
    }

    fn mfa(&mut self, ui: &mut egui::Ui) {
        ui.heading("Passbolt");
        let r = field(ui, "Authentication code", &mut self.mfa_code, false);
        if std::mem::take(&mut self.focus_field) {
            r.request_focus();
        }
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, None, "Verify", None).clicked() || enter {
                let code = std::mem::take(&mut self.mfa_code);
                self.send(Cmd::Mfa { code });
            }
            if ui.button("Cancel").clicked() {
                self.mfa_code.clear();
                self.go(Screen::List);
            }
        });
    }

    fn open_editor(&mut self, conn: Option<&Connection>) {
        self.editing = conn.map(|c| c.id.clone());
        self.folder = match (conn, &self.view) {
            (Some(c), _) => c.folder.clone(),
            (None, View::Folder(path)) => path.clone(),
            _ => String::new(),
        };
        self.name = conn.map(|c| c.name.clone()).unwrap_or_default();
        self.address = conn.map(|c| c.address.clone()).unwrap_or_default();
        self.username = conn.map(|c| c.username.clone()).unwrap_or_default();
        self.password.clear();
        self.clear_password = false;
        self.editor_error = None;
        self.go(Screen::Editor);
    }

    fn editor(&mut self, ui: &mut egui::Ui) {
        ui.heading(if self.editing.is_some() { "Edit connection" } else { "Add connection" });
        let r = field(ui, "Name", &mut self.name, false);
        if std::mem::take(&mut self.focus_field) {
            r.request_focus();
        }
        field(ui, "Address", &mut self.address, false);
        field(ui, "Username", &mut self.username, false);
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            caption(ui, "Folder");
            egui::ComboBox::from_id_salt("editor-folder")
                .width(ui.available_width())
                .selected_text(if self.folder.is_empty() { "(root)" } else { self.folder.as_str() })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.folder, String::new(), "(root)");
                    for f in &self.folders {
                        ui.selectable_value(&mut self.folder, f.clone(), f);
                    }
                });
        });
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            caption(ui, "Password");
            let mut edit = text_edit(&mut self.password).password(true).desired_width(f32::INFINITY);
            if self.editing.is_some() {
                edit = edit.hint_text("Leave empty to keep the current password");
            }
            ui.add_enabled(!self.clear_password, edit);
        });
        if self.editing.is_some() {
            ui.checkbox(&mut self.clear_password, "Clear password");
        }
        if let Some(e) = &self.editor_error {
            let color = ui.visuals().error_fg_color;
            ui.colored_label(color, e);
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, None, "Save", None).clicked() {
                self.save();
            }
            if ui.button("Cancel").clicked() {
                self.password.clear();
                self.go(Screen::List);
            }
        });
    }

    fn save(&mut self) {
        if let Err(e) = validate(&self.name, &self.address) {
            self.editor_error = Some(e);
            return;
        }
        let (name, address, username, folder) = (self.name.clone(), self.address.clone(), self.username.clone(), self.folder.clone());
        let cmd = match self.editing.clone() {
            None => Cmd::AddLocal { name, address, username, password: std::mem::take(&mut self.password), folder },
            Some(id) => {
                let typed = take_opt(&mut self.password);
                let password = if self.clear_password { Some(String::new()) } else { typed };
                Cmd::UpdateLocal { id, name, address, username, password, folder }
            }
        };
        self.send(cmd);
        self.go(Screen::List); // a worker error still shows in the status line
    }

    fn settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        if let Some(url) = self.passbolt_url.clone() {
            let color = tok(ui).secondary;
            ui.label(RichText::new(format!("Connected to {url}")).color(color));
            if self.confirm_disconnect {
                ui.horizontal(|ui| {
                    ui.label("Remove the Passbolt key and session from this PC?");
                    if ui.button("Disconnect").clicked() {
                        self.confirm_disconnect = false;
                        self.send(Cmd::DisconnectPassbolt);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_disconnect = false;
                    }
                });
            } else if ui.button("Disconnect Passbolt").clicked() {
                self.confirm_disconnect = true;
            }
        } else {
            field(ui, "URL", &mut self.url, false);
            field(ui, "Private key file (.asc)", &mut self.key_path, false);
            field(ui, "Passphrase", &mut self.pb_passphrase, true);
            let ok = ![&self.url, &self.key_path, &self.pb_passphrase].iter().any(|s| s.trim().is_empty());
            ui.add_space(8.0);
            if ui.add_enabled_ui(ok, |ui| primary_button(ui, None, "Connect Passbolt", None)).inner.clicked() {
                let passphrase = std::mem::take(&mut self.pb_passphrase);
                self.send(Cmd::ConnectPassbolt { url: self.url.clone(), key_path: self.key_path.clone(), passphrase });
            }
        }
        ui.add_space(8.0);
        let color = tok(ui).secondary;
        ui.label(RichText::new("RDP options can be changed in config.toml (see README).").color(color));
        ui.add_space(8.0);
        if ui.button("Back").clicked() {
            self.pb_passphrase.clear();
            self.go(Screen::List);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        let t = tok(ui);
        let error_color = t.error;
        let in_list = self.screen == Screen::List;
        egui::Panel::bottom("status").exact_size(32.0).frame(Frame::new().fill(t.canvas).inner_margin(Margin::symmetric(20, 0))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                if in_list {
                    ui.label(RichText::new(format!("{} connection{}", self.shown, if self.shown == 1 { "" } else { "s" })).size(12.0).color(t.muted));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match (&self.status, self.working) {
                    (_, true) => {
                        ui.label(RichText::new("Working…").size(12.0).color(t.secondary));
                    }
                    (Some((msg, true)), _) => {
                        ui.label(RichText::new(msg).size(12.0).color(error_color));
                    }
                    (Some((msg, false)), _) => {
                        ui.label(RichText::new(msg).size(12.0).color(t.secondary));
                    }
                    _ if in_list => {
                        // Added right to left: reads "Enter connect · F5 refresh".
                        let hint = |ui: &mut egui::Ui, s: &str| ui.label(RichText::new(s).size(12.0).color(t.muted));
                        hint(ui, "refresh");
                        keycap(ui, "F5", t.muted, t.control);
                        hint(ui, "·");
                        hint(ui, "connect");
                        keycap(ui, "Enter", t.muted, t.control);
                    }
                    _ => {}
                });
            });
        });
        if in_list {
            self.list(ui);
            return;
        }
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.add_enabled_ui(!self.working, |ui| match self.screen {
                    Screen::Loading => match &self.status {
                        Some((msg, true)) => {
                            ui.label(RichText::new(msg).size(18.0).color(error_color));
                        }
                        _ => {
                            ui.label("Loading…");
                        }
                    },
                    Screen::Welcome => card(ui, |ui| self.welcome(ui)),
                    Screen::Unlock => card(ui, |ui| self.unlock_screen(ui)),
                    Screen::Mfa => card(ui, |ui| self.mfa(ui)),
                    Screen::Editor => card(ui, |ui| self.editor(ui)),
                    Screen::Settings => card(ui, |ui| self.settings(ui)),
                    Screen::List => {}
                });
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Source;

    #[test]
    fn filter_matches_name_address_username_case_insensitive() {
        let c = |n: &str, a: &str, u: &str| Connection { id: n.into(), source: Source::Local, name: n.into(), address: a.into(), username: u.into(), folder: String::new(), last_used: None };
        let all = vec![c("Server A", "10.0.0.3", "alice"), c("Other", "srv2", "admin")];
        assert_eq!(filter(&all, "SERVER").len(), 1);
        assert_eq!(filter(&all, "0.0.3").len(), 1);
        assert_eq!(filter(&all, "admin")[0].name, "Other");
        assert_eq!(filter(&all, "").len(), 2);
    }
}
