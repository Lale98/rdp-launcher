// egui front end. All real work happens in the worker thread: the UI sends `Cmd`s and polls `Event`s every frame.
// Secret fields are emptied (`take`) the moment they are sent and never logged.
mod list;
pub mod theme;

use std::collections::HashSet;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{self, Frame, Key, Margin, RichText};

use self::list::{toggle_kind, FolderDialog, SortCol, View};
use self::theme::{busy_bar, card, chip, keycap, primary_button, secondary_button, text_edit, tok, LOCK};

use crate::config::{Protection, ThemeChoice};
use crate::connection::{Connection, Kind};
use crate::local::validate;
use crate::lock::is_session_locked;
use crate::worker::{spawn, Cmd, Event};

/// How the texts name the command key, the system and the computer.
const CMD: &str = if cfg!(target_os = "macos") { "⌘" } else { "Ctrl+" };
const OS: &str = if cfg!(target_os = "macos") { "macOS" } else { "Windows" };
const PC: &str = if cfg!(target_os = "macos") { "Mac" } else { "PC" };

/// Case-insensitive substring match on name, address, username and folder path; an empty query matches everything.
pub fn filter<'a>(conns: &'a [Connection], query: &str) -> Vec<&'a Connection> {
    let q = query.trim().to_lowercase();
    conns
        .iter()
        .filter(|c| [&c.name, &c.address, &c.username, &c.folder].iter().any(|f| f.to_lowercase().contains(&q)))
        .collect()
}

#[derive(PartialEq, Clone, Copy)]
enum Screen {
    Loading,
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
    /// Keys of the connections with an mstsc session open.
    open: HashSet<String>,
    passbolt_url: Option<String>,
    /// (master password needed, Passbolt passphrase needed)
    unlock: (bool, bool),
    status: Option<(String, bool)>,
    working: bool,
    last_lock_check: Instant,
    was_locked: bool,
    theme: ThemeChoice,
    /// The connection kinds the list shows; never empty.
    visible_kinds: Vec<Kind>,
    /// The first start: Settings opens as the Passbolt setup, with a skip button.
    first_run: bool,
    /// Passbolt was just connected from Settings: leave for the list once its connections arrive.
    leave_settings: bool,
    /// "Skip" on the Passbolt unlock screen: the list shows the inline prompt until the next session lock.
    skipped_unlock: bool,
    // Unlock / Mfa
    unlock_master: String,
    unlock_passphrase: String,
    mfa_code: String,
    // List
    search: String,
    /// Whether a search stays in the selected folder (the scope chip).
    search_scoped: bool,
    view: View,
    /// False until the first listing or a user pick decides the view.
    view_chosen: bool,
    sort: Option<(SortCol, bool)>,
    folder_dialog: Option<FolderDialog>,
    /// Rows shown by the current view or search.
    shown: usize,
    selected_key: Option<String>,
    scroll_to_selected: bool,
    /// Set by a click on a folder path: the tree opens the selected folder's parents and scrolls to it once.
    reveal_folder: bool,
    confirm_delete: Option<(String, String)>,
    /// Decrypted Passbolt notes of the selected row: (connection key, text). Shown on request, cleared on lock.
    notes: Option<(String, String)>,
    // Editor
    editing: Option<String>,
    name: String,
    address: String,
    username: String,
    password: String,
    folder: String,
    kind: Kind,
    clear_password: bool,
    editor_error: Option<String>,
    // Settings
    url: String,
    key_path: String,
    pb_passphrase: String,
    confirm_disconnect: bool,
    /// The open-file dialog runs on its own thread; the chosen path arrives here.
    key_pick: Option<Receiver<Option<String>>>,
    /// The start-up update check; it sends the newer version, if any, then closes.
    update_check: Receiver<String>,
    update: Option<String>,
    confirm_update: bool,
    /// Side panels of the main screen, hidden with the top bar buttons or by dragging their edge.
    left_open: bool,
    right_open: bool,
    /// The closed sidebar is hovered: it shows over the table.
    peek: bool,
}

impl App {
    pub fn new(theme: ThemeChoice, visible_kinds: Vec<Kind>, (left_open, right_open): (bool, bool)) -> App {
        let (tx, rx) = spawn();
        App {
            tx,
            rx,
            screen: Screen::Loading,
            focus_field: false,
            conns: vec![],
            folders: vec![],
            open: HashSet::new(),
            passbolt_url: None,
            unlock: (false, false),
            status: None,
            working: true, // the worker's first event may take a moment: show a busy state until it arrives
            last_lock_check: Instant::now(),
            was_locked: false,
            theme,
            visible_kinds,
            first_run: false,
            leave_settings: false,
            skipped_unlock: false,
            unlock_master: String::new(),
            unlock_passphrase: String::new(),
            mfa_code: String::new(),
            search: String::new(),
            search_scoped: true,
            view: View::All,
            view_chosen: false,
            sort: None,
            folder_dialog: None,
            shown: 0,
            selected_key: None,
            scroll_to_selected: false,
            reveal_folder: false,
            confirm_delete: None,
            notes: None,
            editing: None,
            name: String::new(),
            address: String::new(),
            username: String::new(),
            password: String::new(),
            folder: String::new(),
            kind: Kind::default(),
            clear_password: false,
            editor_error: None,
            url: String::new(),
            key_path: String::new(),
            pb_passphrase: String::new(),
            confirm_disconnect: false,
            key_pick: None,
            update_check: crate::update::spawn_check(),
            update: None,
            confirm_update: false,
            left_open,
            right_open,
            peek: false,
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

    /// Applies a new set of visible kinds and stores it. No reply on success: `send` would leave the UI busy.
    fn set_visible_kinds(&mut self, kinds: Vec<Kind>) {
        self.visible_kinds = kinds.clone();
        let _ = self.tx.send(Cmd::SetVisibleKinds(kinds));
    }

    fn clear_secrets(&mut self) {
        for s in [&mut self.unlock_master, &mut self.unlock_passphrase, &mut self.mfa_code, &mut self.password, &mut self.pb_passphrase] {
            s.clear();
        }
        self.notes = None;
    }

    fn on_event(&mut self, event: Event) {
        // `PassboltUrl` always comes before the rest of its command's events: the command is not done yet.
        // `Sessions` also arrives on its own when mstsc exits, in the middle of other commands.
        if !matches!(event, Event::PassboltUrl(_) | Event::Sessions(_)) {
            self.working = false;
        }
        match event {
            Event::NeedSetup => {
                // Passbolt first: local connections get the Windows-account protection without asking.
                self.first_run = true;
                self.send(Cmd::Setup { protection: Protection::Dpapi, master_password: None });
                self.go(Screen::Settings);
            }
            Event::NeedUnlock { master, passbolt } => {
                self.unlock = (master, passbolt);
                if master {
                    self.conns.clear();
                    self.folders.clear();
                    self.folder_dialog = None;
                    self.clear_secrets();
                    self.go(Screen::Unlock);
                } else if passbolt && !self.skipped_unlock && matches!(self.screen, Screen::Loading | Screen::Unlock | Screen::Mfa | Screen::List) {
                    self.go(Screen::Unlock); // also after a wrong passphrase, which first passes through the list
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
                let awaiting_passphrase = self.screen == Screen::Unlock && self.unlock.1;
                let leave = std::mem::take(&mut self.leave_settings) && self.screen == Screen::Settings;
                if leave || (!awaiting_passphrase && !matches!(self.screen, Screen::List | Screen::Settings | Screen::Editor)) {
                    self.go(Screen::List);
                }
            }
            Event::PassboltUrl(url) => {
                if url.is_none() {
                    self.unlock.1 = false; // disconnected: no Passbolt passphrase to ask for
                } else if self.screen == Screen::Settings && self.passbolt_url.is_none() {
                    self.first_run = false; // just connected: back to the list (or on to MFA) after the login
                    self.leave_settings = true;
                }
                self.passbolt_url = url;
            }
            Event::Notes { key, text } => {
                if self.selected_key.as_deref() == Some(key.as_str()) {
                    self.notes = Some((key, text)); // a late answer for another row is dropped
                }
            }
            Event::Sessions(keys) => self.open = keys,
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
                self.skipped_unlock = false;
                let _ = self.tx.send(Cmd::Lock);
            }
            self.was_locked = locked;
        }
        if let Some(Ok(picked)) = self.key_pick.as_ref().map(Receiver::try_recv) {
            self.key_pick = None;
            if let Some(path) = picked {
                self.key_path = path;
            }
        }
        if let Ok(version) = self.update_check.try_recv() {
            self.update = Some(version);
        }
        let busy = self.working || self.key_pick.is_some();
        ctx.request_repaint_after(Duration::from_millis(if busy { 250 } else { 2000 }));
    }

    fn update_dialog(&mut self, ui: &egui::Ui) {
        let ctx = ui.ctx();
        let (true, Some(version)) = (self.confirm_update, self.update.clone()) else { return };
        let (mut update, mut cancel) = (false, false);
        let t = tok(ui);
        let frame = Frame::new().fill(t.canvas).stroke(egui::Stroke::new(1.0, t.hairline)).corner_radius(12).inner_margin(24);
        let modal = egui::Modal::new(egui::Id::unique("update-dialog")).frame(frame).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(format!("Update to {version}"));
            ui.add_space(4.0);
            ui.label(RichText::new("rdp-launcher closes, installs the update and opens again. Open sessions stay open.").color(t.secondary));
            ui.add_space(20.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                update = primary_button(ui, None, "Update", Some("Enter")).clicked() || ui.input(|i| i.key_pressed(Key::Enter));
                ui.add_space(4.0);
                cancel = secondary_button(ui, "Cancel", Some("Esc")).clicked();
            });
        });
        if cancel || modal.should_close() {
            self.confirm_update = false;
        } else if update {
            self.confirm_update = false;
            match crate::update::start_update() {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.status = Some((format!("Could not start the update: {e}"), true)),
            }
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        let passbolt_only = !self.unlock.0;
        ui.heading(if passbolt_only { "Unlock Passbolt" } else { "Unlock" });
        if self.unlock.1 {
            let color = tok(ui).secondary;
            let from = self.passbolt_url.as_deref().map(|u| format!(" from {u}")).unwrap_or_default();
            ui.label(RichText::new(format!("Enter your Passbolt passphrase to load your connections{from}.")).color(color));
        }
        let focus = std::mem::take(&mut self.focus_field);
        let mut enter = false;
        if self.unlock.0 {
            let r = field(ui, "Master password", &mut self.unlock_master, true);
            if focus {
                r.request_focus();
            }
            enter |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        }
        if self.unlock.1 {
            let r = field(ui, "Passbolt passphrase", &mut self.unlock_passphrase, true);
            if focus && !self.unlock.0 {
                r.request_focus();
            }
            enter |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        }
        let ok = !(passbolt_only && self.unlock_passphrase.is_empty());
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.add_enabled_ui(ok, |ui| primary_button(ui, Some(LOCK), "Unlock", None)).inner.clicked() || (enter && ok) {
                self.submit_unlock();
            }
            if passbolt_only && ui.button("Skip").on_hover_text("Use local connections only").clicked() {
                self.skipped_unlock = true;
                self.unlock_passphrase.clear();
                self.go(Screen::List);
            }
        });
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
        self.kind = conn.map(|c| c.kind).unwrap_or_default();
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
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            caption(ui, "Type");
            ui.horizontal(|ui| {
                for k in [Kind::Rdp, Kind::Ssh, Kind::Web] {
                    ui.selectable_value(&mut self.kind, k, k.label());
                }
            });
        });
        let r = field(ui, "Name", &mut self.name, false);
        if std::mem::take(&mut self.focus_field) {
            r.request_focus();
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            caption(ui, if self.kind == Kind::Web { "URL" } else { "Address" });
            let hint = if self.kind == Kind::Web { "https://..." } else { "host or host:port" };
            ui.add(text_edit(&mut self.address).hint_text(hint).desired_width(f32::INFINITY));
        });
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
        if let Err(e) = validate(self.kind, &self.name, &self.address) {
            self.editor_error = Some(e);
            return;
        }
        if !list::shown(&self.visible_kinds, self.kind) {
            // Otherwise the connection just created would not show up.
            self.set_visible_kinds(toggle_kind(&self.visible_kinds, self.kind));
        }
        let (name, address, username, folder) = (self.name.clone(), self.address.clone(), self.username.clone(), self.folder.clone());
        let cmd = match self.editing.clone() {
            None => Cmd::AddLocal { kind: self.kind, name, address, username, password: std::mem::take(&mut self.password), folder },
            Some(id) => {
                let typed = take_opt(&mut self.password);
                let password = if self.clear_password { Some(String::new()) } else { typed };
                Cmd::UpdateLocal { id, kind: self.kind, name, address, username, password, folder }
            }
        };
        self.send(cmd);
        self.go(Screen::List); // a worker error still shows in the status line
    }

    fn settings(&mut self, ui: &mut egui::Ui) {
        let secondary = tok(ui).secondary;
        if self.first_run {
            ui.heading("Connect Passbolt");
            ui.label(RichText::new("Your RDP connections are loaded from Passbolt.").color(secondary));
        } else {
            ui.heading("Settings");
            section(ui, "Passbolt");
        }
        if let Some(url) = self.passbolt_url.clone() {
            ui.label(RichText::new(format!("Connected to {url}")).color(secondary));
            if self.confirm_disconnect {
                ui.horizontal(|ui| {
                    ui.label(format!("Remove the Passbolt key and session from this {PC}?"));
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
            let r = field(ui, "URL", &mut self.url, false);
            if self.first_run && std::mem::take(&mut self.focus_field) {
                r.request_focus();
            }
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                caption(ui, "Private key file (.asc)");
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(self.key_pick.is_none(), egui::Button::new("Browse…")).clicked() {
                            let (tx, rx) = channel();
                            std::thread::spawn(move || {
                                let _ = tx.send(pick_key_file());
                            });
                            self.key_pick = Some(rx);
                        }
                        ui.add(text_edit(&mut self.key_path).hint_text("Choose the key exported from Passbolt").desired_width(f32::INFINITY));
                    });
                });
            });
            field(ui, "Passphrase", &mut self.pb_passphrase, true);
            let ok = ![&self.url, &self.key_path, &self.pb_passphrase].iter().any(|s| s.trim().is_empty());
            ui.add_space(8.0);
            if ui.add_enabled_ui(ok, |ui| primary_button(ui, None, "Connect Passbolt", None)).inner.clicked() {
                let passphrase = std::mem::take(&mut self.pb_passphrase);
                self.send(Cmd::ConnectPassbolt { url: self.url.clone(), key_path: self.key_path.clone(), passphrase });
            }
        }
        if !self.first_run {
            section(ui, "Appearance");
            ui.horizontal(|ui| {
                for (choice, label) in [(ThemeChoice::System, format!("Follow {OS}")), (ThemeChoice::Light, "Light".into()), (ThemeChoice::Dark, "Dark".into())] {
                    if ui.selectable_value(&mut self.theme, choice, label).changed() {
                        theme::apply(ui.ctx(), self.theme);
                        let _ = self.tx.send(Cmd::SetTheme(self.theme)); // no reply on success: `send` would leave the UI busy
                    }
                }
            });
            section(ui, "Local connections");
            ui.label(RichText::new(format!("Stored only on this {PC}, outside Passbolt. Shortcut: {CMD}N in the list.")).color(secondary));
            if ui.button("Add local connection").clicked() {
                self.pb_passphrase.clear();
                self.open_editor(None);
            }
            ui.add_space(8.0);
            ui.label(RichText::new("RDP options can be changed in config.toml (see README).").color(secondary));
        }
        ui.add_space(8.0);
        if ui.button(if self.first_run { "Skip, use local connections only" } else { "Back" }).clicked() {
            self.first_run = false;
            self.pb_passphrase.clear();
            self.go(Screen::List);
        }
    }
}

/// A section title inside a settings card, with room above it.
fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(12.0);
    ui.label(theme::semi(title).size(14.0));
}

/// The macOS open-file dialog for the Passbolt key; `None` when cancelled. Blocks: call it off the UI thread,
/// the dialog itself runs on the main one as AppKit wants.
#[cfg(target_os = "macos")]
fn pick_key_file() -> Option<String> {
    use objc2_foundation::ns_string;
    dispatch2::run_on_main(|mtm| {
        let panel = objc2_app_kit::NSOpenPanel::openPanel(mtm);
        panel.setMessage(Some(ns_string!("Choose the private key exported from Passbolt (.asc)")));
        if panel.runModal() != objc2_app_kit::NSModalResponseOK {
            return None;
        }
        Some(panel.URL()?.path()?.to_string())
    })
}

/// The Windows open-file dialog for the Passbolt key; `None` when cancelled. Blocks: call it off the UI thread.
#[cfg(windows)]
fn pick_key_file() -> Option<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW};
    let filter: Vec<u16> = "Private key (*.asc, *.txt)\0*.asc;*.txt\0All files\0*.*\0\0".encode_utf16().collect();
    let mut path = [0u16; 1024];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(path.as_mut_ptr()),
        nMaxFile: path.len() as u32,
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    // SAFETY: `filter` and `path` outlive the call, and `nMaxFile` is the length of `path`.
    if !unsafe { GetOpenFileNameW(&mut ofn) }.as_bool() {
        return None;
    }
    let len = path.iter().position(|&c| c == 0).unwrap_or(path.len());
    Some(String::from_utf16_lossy(&path[..len]))
}

impl eframe::App for App {
    /// Runs before every `ui`, and alone while the window is hidden: a locked screen must be noticed then too.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let t = tok(ui);
        let error_color = t.error;
        let in_list = self.screen == Screen::List;
        if self.working {
            busy_bar(ui);
        }
        egui::Panel::bottom("status").exact_size(32.0).frame(Frame::new().fill(t.canvas).inner_margin(Margin::symmetric(20, 0))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                if in_list {
                    ui.label(RichText::new(format!("{} connection{}", self.shown, if self.shown == 1 { "" } else { "s" })).size(12.0).color(t.muted));
                }
                if let Some(version) = &self.update {
                    ui.add_space(8.0);
                    if chip(ui, &format!("Update to {version}")).on_hover_text("Installs the new version and reopens the app").clicked() {
                        self.confirm_update = true;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).size(11.0).color(t.muted));
                    ui.add_space(12.0);
                    match (&self.status, self.working) {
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
                    }
                });
            });
        });
        self.update_dialog(ui);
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
    use crate::connection::{Kind, Source};

    #[test]
    fn filter_matches_name_address_username_case_insensitive() {
        let c = |n: &str, a: &str, u: &str| Connection { id: n.into(), source: Source::Local, name: n.into(), address: a.into(), username: u.into(), folder: String::new(), description: String::new(), kind: Kind::Rdp, last_used: None };
        let all = vec![c("Server A", "10.0.0.3", "alice"), c("Other", "srv2", "admin")];
        assert_eq!(filter(&all, "SERVER").len(), 1);
        assert_eq!(filter(&all, "0.0.3").len(), 1);
        assert_eq!(filter(&all, "admin")[0].name, "Other");
        assert_eq!(filter(&all, "").len(), 2);
        let mut f = c("Db", "10.0.0.9", "sa");
        f.folder = "Clienti/Acme".into();
        assert_eq!(filter(&[f], "acme").len(), 1);
    }
}
