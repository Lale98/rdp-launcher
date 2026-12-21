// The main screen: top bar, folder tree on the left, connection table on the right.
use eframe::egui::collapsing_header::CollapsingState;
use eframe::egui::{self, pos2, Align, Align2, Button, FontFamily, FontId, Frame, Id, Key, Layout, Margin, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, UiBuilder, Vec2};
use egui_extras::{Column, TableBuilder};

use super::theme::*;
use super::{filter, App, CMD};
use crate::connection::{Connection, Kind, Source};
use crate::local::{in_folder, normalize_folder};
use crate::worker::Cmd;

const RECENT_LIMIT: usize = 10;
const ROW_HEIGHT: f32 = 40.0;
const SIDEBAR_WIDTH: f32 = 220.0;
const SIDEBAR_MARGIN: Margin = Margin { left: 8, right: 8, top: 12, bottom: 8 };

#[derive(Clone, PartialEq)]
pub enum View {
    Recent,
    All,
    Folder(String),
}

#[derive(Clone, Copy, PartialEq)]
pub enum SortCol {
    Name,
    Address,
    User,
    Folder,
    Source,
}

pub enum FolderOp {
    /// Parent path, empty for the root.
    New(String),
    Rename(String),
}

pub struct FolderDialog {
    pub op: FolderOp,
    pub text: String,
    error: Option<String>,
    focus: bool,
}

enum TreeAction {
    Select(View),
    New(String),
    Rename(String),
    Delete(String),
    Drop(String, String),
}

/// Row actions carry the connection key, so a re-sort or refresh never targets another row.
enum RowAction {
    Connect(String),
    Disconnect(String),
    Edit(String),
    CopyPassword(String),
    Delete(String),
    Move(String, String),
    OpenFolder(String),
}

fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn leaf_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn sort_key(c: &Connection, col: SortCol) -> String {
    match col {
        SortCol::Name => c.name.to_lowercase(),
        SortCol::Address => c.address.to_lowercase(),
        SortCol::User => c.username.to_lowercase(),
        SortCol::Folder => c.folder.to_lowercase(),
        SortCol::Source => if c.source == Source::Local { "local" } else { "passbolt" }.into(),
    }
}

/// Toggles a kind in the type filter, keeping the order Rdp, Ssh, Web, Other. An empty filter shows everything.
pub fn toggle_kind(kinds: &[Kind], k: Kind) -> Vec<Kind> {
    [Kind::Rdp, Kind::Ssh, Kind::Web, Kind::Other].into_iter().filter(|x| (kinds.contains(x)) != (*x == k)).collect()
}

/// Whether the type filter lets a kind through: no type selected shows every kind, Other included.
pub fn shown(kinds: &[Kind], k: Kind) -> bool {
    kinds.is_empty() || kinds.contains(&k)
}

/// The rows to show, of the filtered kinds only. A search stays in a selected folder and ignores Recent and All; Recent is the 10 most recently launched.
pub fn visible<'a>(conns: &'a [Connection], view: &View, query: &str, sort: Option<(SortCol, bool)>, kinds: &[Kind]) -> Vec<&'a Connection> {
    let mut rows: Vec<&Connection> = if !query.trim().is_empty() {
        let mut found = filter(conns, query);
        found.retain(|c| shown(kinds, c.kind) && !matches!(view, View::Folder(path) if !in_folder(&c.folder, path)));
        found
    } else {
        let of_kind = conns.iter().filter(|c| shown(kinds, c.kind));
        match view {
            View::All => of_kind.collect(),
            View::Recent => {
                let mut recent: Vec<_> = of_kind.filter(|c| c.last_used.is_some()).collect();
                recent.sort_by(|a, b| b.last_used.cmp(&a.last_used));
                recent.truncate(RECENT_LIMIT);
                recent
            }
            View::Folder(path) => of_kind.filter(|c| in_folder(&c.folder, path)).collect(),
        }
    };
    if let Some((col, asc)) = sort {
        rows.sort_by(|a, b| {
            let order = sort_key(a, col).cmp(&sort_key(b, col));
            if asc { order } else { order.reverse() }
        });
    }
    rows
}

/// Highlights a drop target under the pointer and returns the dropped connection key, if any.
fn drop_target(ui: &Ui, resp: &Response) -> Option<String> {
    if resp.dnd_hover_payload::<String>().is_some() {
        ui.painter().rect_stroke(resp.rect, 6, Stroke::new(1.0, ui.visuals().selection.stroke.color), StrokeKind::Inside);
    }
    resp.dnd_release_payload::<String>().map(|key| (*key).clone())
}

struct Nav<'a> {
    icon: char,
    label: &'a str,
    count: Option<usize>,
    selected: bool,
    depth: usize,
    /// `None`: no chevron column. `Some(None)`: a blank 16 px slot. `Some(Some(open))`: a chevron.
    chevron: Option<Option<bool>>,
}

/// A 32 px sidebar row. Returns the row response and whether its chevron was clicked.
fn nav_row(ui: &mut Ui, n: Nav) -> (Response, bool) {
    let t = tok(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
    let mut x = rect.left() + 8.0 + 16.0 * n.depth as f32;
    let mut toggled = false;
    let mut chevron_hot = false;
    if let Some(Some(_)) = n.chevron {
        let c = ui.interact(Rect::from_min_size(pos2(x, rect.top()), Vec2::new(16.0, 32.0)), resp.id.with("chevron"), Sense::click());
        toggled = c.clicked();
        chevron_hot = c.hovered();
    }
    let hot = resp.hovered() || resp.dnd_hover_payload::<String>().is_some();
    let p = ui.painter();
    if n.selected {
        p.rect_filled(rect, 6, t.brand_subtle);
        p.vline(rect.left() + 1.0, rect.top() + 6.0..=rect.bottom() - 6.0, Stroke::new(2.0, t.brand));
    } else if hot {
        p.rect_filled(rect, 6, t.raised);
    }
    let icon_color = if n.selected { t.brand_icon } else { t.muted };
    let label_color = if n.selected || hot { t.primary } else { t.secondary };
    if let Some(state) = n.chevron {
        if let Some(open) = state {
            let color = if chevron_hot { t.secondary } else { t.muted };
            p.text(pos2(x + 8.0, rect.center().y), Align2::CENTER_CENTER, if open { CHEVRON_DOWN } else { CHEVRON_RIGHT }.to_string(), FontId::new(16.0, icons()), color);
        }
        x += 16.0;
    }
    p.text(pos2(x + 8.0, rect.center().y), Align2::CENTER_CENTER, n.icon.to_string(), FontId::new(16.0, icons()), icon_color);
    x += 24.0;
    let mut right = rect.right() - 8.0;
    if let Some(count) = n.count {
        // Muted on the light active pill is 4.3:1, so the count steps up to secondary there.
        let color = if n.selected { t.secondary } else { t.muted };
        right = p.text(pos2(right, rect.center().y), Align2::RIGHT_CENTER, count.to_string(), FontId::new(12.0, FontFamily::Proportional), color).left() - 8.0;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(n.label.into(), FontId::new(13.0, FontFamily::Proportional), label_color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(right - x);
    let galley = p.layout_job(job);
    let elided = galley.elided;
    p.galley(pos2(x, rect.center().y - galley.size().y / 2.0), galley, label_color);
    (if elided { resp.on_hover_text(n.label) } else { resp }, toggled)
}

/// A 32 px icon of the closed sidebar, painted like a `nav_row`. Hovering the rail opens the sidebar over it, so it takes no clicks.
fn rail_icon(ui: &mut Ui, cp: char, selected: bool) {
    let t = tok(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
    if selected {
        ui.painter().rect_filled(rect, 6, t.brand_subtle);
    }
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, cp.to_string(), FontId::new(16.0, icons()), if selected { t.brand_icon } else { t.muted });
}

fn sort_header(ui: &mut Ui, label: &str, col: SortCol, sort: &mut Option<(SortCol, bool)>) {
    let t = tok(ui);
    let text = RichText::new(label).size(12.0).color(t.muted);
    let button = match *sort {
        Some((c, true)) if c == col => Button::new((text, icon(ARROW_UP, 12.0, t.muted))),
        Some((c, false)) if c == col => Button::new((text, icon(ARROW_DOWN, 12.0, t.muted))),
        _ => Button::new(text),
    };
    if ui.add(button.frame(false)).clicked() {
        *sort = match *sort {
            Some((c, asc)) if c == col => Some((col, !asc)),
            _ => Some((col, true)),
        };
    }
}

/// The icon of a kind and its index in `Tok::tags`.
fn kind_glyph(kind: Kind) -> (char, usize) {
    match kind {
        Kind::Rdp => (MONITOR, 0),
        Kind::Ssh => (TERMINAL, 1),
        Kind::Web => (GLOBE, 2),
        Kind::Other => (KEY, 3),
    }
}

/// The type filter: one segmented control, a segment per kind with its icon and count; the kinds on take their tag colors.
/// Returns the clicked kind.
fn kind_filter(ui: &mut Ui, on: &[Kind], counts: &[(Kind, usize)]) -> Option<Kind> {
    let t = tok(ui);
    let dark = ui.visuals().dark_mode;
    let (track, hover) = if dark { (t.side, t.raised) } else { (t.raised, t.active) };
    let p = ui.painter();
    let segments: Vec<_> = counts
        .iter()
        .map(|&(k, n)| {
            let label = p.layout_no_wrap(k.label().into(), FontId::new(12.0, semibold()), egui::Color32::PLACEHOLDER);
            let count = p.layout_no_wrap(n.to_string(), FontId::new(12.0, FontFamily::Proportional), egui::Color32::PLACEHOLDER);
            let width = 10.0 + 13.0 + 6.0 + label.size().x + 6.0 + count.size().x + 10.0;
            (k, label, count, width)
        })
        .collect();
    let width = segments.iter().map(|s| s.3 + 2.0).sum::<f32>() + 2.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 28.0), Sense::hover());
    ui.painter().rect(rect, 8, track, Stroke::new(1.0, t.hairline), StrokeKind::Inside);
    let mut x = rect.left() + 2.0;
    let mut clicked = None;
    for (k, label, count, w) in segments {
        let seg = Rect::from_min_size(pos2(x, rect.top() + 2.0), Vec2::new(w, 24.0));
        x += w + 2.0;
        let resp = ui.interact(seg, ui.scope_id().with(("kind_filter", k.label())), Sense::click());
        let sel = on.contains(&k);
        let hot = resp.hovered();
        let (glyph, i) = kind_glyph(k);
        let p = ui.painter();
        let (fg, bg) = t.tags[i];
        if sel {
            p.rect(seg, 6, bg, Stroke::new(1.0, fg.gamma_multiply(0.35)), StrokeKind::Inside);
        } else if hot {
            p.rect_filled(seg, 6, hover);
        }
        let text = if sel { fg } else if hot { t.secondary } else { t.muted };
        let icon = p.layout_no_wrap(glyph.to_string(), FontId::new(13.0, icons()), text);
        // Centered on the drawn glyphs, as in `kind_tag`.
        let cy = seg.center().y;
        let mut gx = seg.left() + 10.0;
        p.galley(pos2(gx + 6.5 - icon.mesh_bounds.center().x, cy - icon.mesh_bounds.center().y), icon, egui::Color32::PLACEHOLDER);
        gx += 13.0 + 6.0;
        let lw = label.size().x;
        p.galley(pos2(gx, cy - label.mesh_bounds.center().y), label, text);
        p.galley(pos2(gx + lw + 6.0, cy - count.mesh_bounds.center().y), count, if sel { fg } else { t.muted });
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, sel, k.label()));
        if resp.on_hover_text(format!("Filter by {}", k.label())).clicked() {
            clicked = Some(k);
        }
    }
    clicked
}

/// The type tag in front of a row's name: icon and label on a tint of the type's color.
fn kind_tag(ui: &mut Ui, kind: Kind) {
    let t = tok(ui);
    let (glyph, i) = kind_glyph(kind);
    let (fg, bg) = t.tags[i];
    let p = ui.painter();
    let icon = p.layout_no_wrap(glyph.to_string(), FontId::new(11.0, icons()), fg);
    let text = p.layout_no_wrap(kind.label().into(), FontId::new(11.0, semibold()), fg);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(25.0 + text.size().x, 20.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 10, bg);
    // Centered on the drawn glyphs, not the line boxes: Lucide and Inter sit at different heights in their lines.
    let cy = rect.center().y;
    p.galley(pos2(rect.left() + 12.0 - icon.mesh_bounds.center().x, cy - icon.mesh_bounds.center().y), icon, egui::Color32::PLACEHOLDER);
    p.galley(pos2(rect.left() + 19.0, cy - text.mesh_bounds.center().y), text, egui::Color32::PLACEHOLDER);
}

/// A raised row above the table (Passbolt prompt, delete confirmation).
fn bar(ui: &mut Ui, small: bool, add_contents: impl FnOnce(&mut Ui)) {
    let t = tok(ui);
    egui::Frame::new().fill(t.raised).corner_radius(6).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if small {
            ui.spacing_mut().interact_size.y = 28.0;
        }
        ui.horizontal(add_contents);
    });
    ui.add_space(8.0);
}

struct Tree<'a> {
    folders: &'a [String],
    conns: &'a [Connection],
    kinds: &'a [Kind],
    view: &'a View,
    actions: &'a mut Vec<TreeAction>,
    reveal: bool,
}

fn folder_row(ui: &mut Ui, t: &mut Tree, path: &str, depth: usize, chevron: Option<bool>) -> bool {
    let count = t.conns.iter().filter(|c| shown(t.kinds, c.kind) && in_folder(&c.folder, path)).count();
    let selected = *t.view == View::Folder(path.into());
    let (resp, toggled) = nav_row(ui, Nav { icon: FOLDER, label: leaf_of(path), count: Some(count), selected, depth, chevron: Some(chevron) });
    if selected && t.reveal {
        resp.scroll_to_me(Some(Align::Center));
    }
    if let Some(key) = drop_target(ui, &resp) {
        t.actions.push(TreeAction::Drop(key, path.into()));
    }
    if resp.clicked() && !toggled {
        t.actions.push(TreeAction::Select(View::Folder(path.into())));
    }
    resp.context_menu(|ui| {
        if ui.button("New subfolder").clicked() {
            t.actions.push(TreeAction::New(path.into()));
            ui.close();
        }
        if ui.button("Rename").clicked() {
            t.actions.push(TreeAction::Rename(path.into()));
            ui.close();
        }
        if ui.button("Delete").clicked() {
            t.actions.push(TreeAction::Delete(path.into()));
            ui.close();
        }
    });
    toggled
}

fn tree_level(ui: &mut Ui, t: &mut Tree, parent: &str, depth: usize) {
    let folders = t.folders;
    for path in folders.iter().filter(|p| parent_of(p) == parent) {
        if folders.iter().any(|f| parent_of(f) == path.as_str()) {
            let id = ui.make_persistent_id(("folder", path));
            let mut state = CollapsingState::load_with_default_open(ui.ctx(), id, false);
            if t.reveal && matches!(t.view, View::Folder(v) if v != path && in_folder(v, path)) {
                state.set_open(true);
            }
            if folder_row(ui, t, path, depth, Some(state.is_open())) {
                state.toggle(ui);
            }
            state.store(ui.ctx());
            if state.is_open() {
                tree_level(ui, t, path, depth + 1);
            }
        } else {
            folder_row(ui, t, path, depth, None);
        }
    }
}

impl App {
    pub(super) fn list(&mut self, ui: &mut Ui) {
        let t = tok(ui);
        let ctx = ui.ctx().clone();
        let enabled = !self.working;
        let search_id = Id::unique("search");
        let mut go_refresh = false;
        let mut go_settings = false;
        let mut kind_click: Option<Kind> = None;
        // Per kind, the rows the current view and search would show with that kind on.
        let kind_counts = [Kind::Rdp, Kind::Ssh, Kind::Web, Kind::Other].map(|k| (k, visible(&self.conns, self.search_view(), &self.search, None, &[k]).len()));
        let panels = (self.left_open, self.right_open);

        if self.folder_dialog.is_none() && ctx.input(|i| i.modifiers.command && i.key_pressed(Key::F)) {
            self.focus_field = true;
        }
        let (mut toggle_left, mut toggle_right) = if self.folder_dialog.is_none() {
            let shortcut = |key| egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, key);
            ctx.input_mut(|i| (i.consume_shortcut(&shortcut(Key::B)), i.consume_shortcut(&shortcut(Key::I))))
        } else {
            (false, false)
        };

        let mut tree_actions: Vec<TreeAction> = vec![];
        let kinds = self.visible_kinds.clone();
        let of_kind = |c: &&Connection| shown(&kinds, c.kind);
        let recent_count = self.conns.iter().filter(of_kind).filter(|c| c.last_used.is_some()).count().min(RECENT_LIMIT);
        let all_count = self.conns.iter().filter(of_kind).count();
        // A local copy: the panel closures borrow `self` too.
        let mut left_open = self.left_open;
        // The expanded sidebar: in its panel, or over the table while the closed one is hovered.
        let mut sidebar_contents = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing.y = 2.0; // 32 px rows on a 34 px pitch
            ui.add_enabled_ui(enabled, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    if nav_row(ui, Nav { icon: SETTINGS, label: "Settings", count: None, selected: false, depth: 0, chevron: None }).0.clicked() {
                        go_settings = true;
                    }
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.horizontal(|ui| {
                            ui.add_space(8.0);
                            let (mark, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                            ui.painter().rect_filled(mark, 5, t.primary);
                            ui.painter().text(mark.center(), Align2::CENTER_CENTER, MONITOR.to_string(), FontId::new(12.0, icons()), t.canvas);
                            ui.label(semi("rdp-launcher").size(14.0));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                toggle_left |= icon_button(ui, PANEL_LEFT, 24.0, 14.0).on_hover_text(if self.left_open { format!("Hide sidebar ({CMD}B)") } else { format!("Keep sidebar open ({CMD}B)") }).clicked();
                            });
                        });
                        ui.add_space(14.0);
                        if nav_row(ui, Nav { icon: CLOCK, label: "Recent", count: Some(recent_count), selected: self.view == View::Recent, depth: 0, chevron: None }).0.clicked() {
                            tree_actions.push(TreeAction::Select(View::Recent));
                        }
                        let all = nav_row(ui, Nav { icon: LIST, label: "All connections", count: Some(all_count), selected: self.view == View::All, depth: 0, chevron: None }).0;
                        if let Some(key) = drop_target(ui, &all) {
                            tree_actions.push(TreeAction::Drop(key, String::new()));
                        }
                        if all.clicked() {
                            tree_actions.push(TreeAction::Select(View::All));
                        }
                        ui.add_space(14.0);
                        ui.scope(|ui| {
                            ui.spacing_mut().interact_size.y = 20.0;
                            ui.horizontal(|ui| {
                                ui.add_space(8.0);
                                ui.label(RichText::new("Folders").size(12.0).color(t.muted));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.add_space(4.0);
                                    if icon_button(ui, FOLDER_PLUS, 20.0, 14.0).on_hover_text("New folder").clicked() {
                                        tree_actions.push(TreeAction::New(String::new()));
                                    }
                                });
                            });
                        });
                        ui.add_space(4.0);
                        // Only the folders scroll: name, Recent, All and Settings stay in view.
                        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                            let reveal = std::mem::take(&mut self.reveal_folder);
                            let mut tree = Tree { folders: &self.folders, conns: &self.conns, kinds: &self.visible_kinds, view: &self.view, actions: &mut tree_actions, reveal };
                            tree_level(ui, &mut tree, "", 0);
                        });
                    });
                });
            });
        };
        let sidebar = egui::Panel::left("folders")
            .resizable(true)
            .default_size(SIDEBAR_WIDTH)
            .size_range(180.0..=320.0)
            .frame(Frame::new().fill(t.side).inner_margin(SIDEBAR_MARGIN));
        let rail = egui::Panel::left("folders_rail").resizable(true).exact_size(48.0).frame(Frame::new().fill(t.side).inner_margin(Margin::same(8)));
        let shown = egui::Panel::show_switched(ui, &mut left_open, rail, sidebar, |ui, expanded| {
            if expanded {
                sidebar_contents(ui);
                return;
            }
            // Closed, the sidebar keeps its views as icons.
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                rail_icon(ui, SETTINGS, false);
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    rail_icon(ui, PANEL_LEFT, false);
                    ui.add_space(14.0);
                    rail_icon(ui, CLOCK, self.view == View::Recent);
                    rail_icon(ui, LIST, self.view == View::All);
                    rail_icon(ui, FOLDER, matches!(self.view, View::Folder(_)));
                });
            });
        });
        // Peek: hovering the closed sidebar opens it over the table, leaving it closes it again.
        // A menu opened from it, or a connection dragged onto it, keeps it open.
        let rail_rect = shown.response.rect;
        let peek_rect = Rect::from_min_size(rail_rect.min, Vec2::new(SIDEBAR_WIDTH, rail_rect.height()));
        let pointer = ctx.pointer_hover_pos();
        let over = |r: Rect| pointer.is_some_and(|p| r.contains(p));
        self.peek = !left_open && !self.working && (over(rail_rect) || (self.peek && (over(peek_rect) || egui::Popup::is_any_open(&ctx))));
        if self.peek {
            egui::Area::new(Id::unique("sidebar_peek")).order(egui::Order::Foreground).fixed_pos(peek_rect.min).show(&ctx, |ui| {
                Frame::new().fill(t.side).inner_margin(SIDEBAR_MARGIN).shadow(ui.visuals().popup_shadow).show(ui, |ui| {
                    ui.set_width(SIDEBAR_WIDTH - f32::from(SIDEBAR_MARGIN.left + SIDEBAR_MARGIN.right));
                    ui.set_height(peek_rect.height() - f32::from(SIDEBAR_MARGIN.top + SIDEBAR_MARGIN.bottom));
                    sidebar_contents(ui);
                });
            });
        }
        self.left_open = left_open;

        // The sidebar runs the full height; the top bar sits over the table only.
        egui::Panel::top("topbar").show_separator_line(false).frame(Frame::new().fill(t.canvas).inner_margin(Margin::symmetric(20, 12))).show(ui, |ui| {
            ui.add_enabled_ui(enabled, |ui| {
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 620.0).clamp(160.0, 360.0);
                    let r = ui.add(
                        text_edit(&mut self.search)
                            .id(search_id)
                            .hint_text("Search")
                            .desired_width(width)
                            .margin(Margin { left: 32, right: 68, top: 6, bottom: 6 }),
                    );
                    if std::mem::take(&mut self.focus_field) {
                        r.request_focus();
                    }
                    if r.changed() {
                        self.selected_key = None;
                    }
                    ui.painter().text(pos2(r.rect.left() + 17.0, r.rect.center().y), Align2::CENTER_CENTER, SEARCH.to_string(), FontId::new(14.0, icons()), t.muted);
                    let mut key_ui = ui.new_child(UiBuilder::new().max_rect(r.rect.shrink2(Vec2::new(8.0, 0.0))).layout(Layout::right_to_left(Align::Center)));
                    keycap(&mut key_ui, if cfg!(target_os = "macos") { "⌘F" } else { "Ctrl F" }, t.secondary, t.control);
                    // Scope chip: with a folder selected, a search stays in it until the chip is turned off.
                    if let View::Folder(path) = &self.view {
                        let on = self.search_scoped;
                        let color = if on { t.primary } else { t.muted };
                        let chip = Button::selectable(on, (icon(FOLDER, 12.0, color), RichText::new(format!("in {}", leaf_of(path))).size(12.0).color(color)));
                        let tip = if on { format!("Searching in {path}. Click to search everywhere") } else { format!("Searching everywhere. Click to search in {path}") };
                        if ui.add(chip).on_hover_text(tip).clicked() {
                            self.search_scoped = !on;
                            self.selected_key = None;
                        }
                    }
                    // Local connections are secondary: no button here, only Ctrl+N and Settings.
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        toggle_right = icon_button(ui, PANEL_RIGHT, 32.0, 16.0).on_hover_text(if self.right_open { format!("Hide details ({CMD}I)") } else { format!("Show details ({CMD}I)") }).clicked();
                        go_refresh = icon_button(ui, REFRESH, 32.0, 16.0).on_hover_text("Refresh (F5)").clicked();
                        ui.add_space(4.0);
                        kind_click = kind_filter(ui, &self.visible_kinds, &kind_counts);
                    });
                });
            });
        });
        if go_refresh {
            self.send(Cmd::Refresh);
        }
        self.left_open ^= toggle_left;
        self.peek &= !self.left_open;
        self.right_open ^= toggle_right;
        if let Some(k) = kind_click {
            self.set_visible_kinds(toggle_kind(&self.visible_kinds, k));
        }

        let rows: Vec<Connection> = visible(&self.conns, self.search_view(), &self.search, self.sort, &self.visible_kinds).into_iter().cloned().collect();
        self.shown = rows.len();
        let mut sel = rows.iter().position(|c| Some(c.key()) == self.selected_key).unwrap_or(0);
        self.selected_key = rows.get(sel).map(Connection::key);

        // Declared before the table, so it shows last frame's selection: a change repaints at the end.
        let detail_key = self.selected_key.clone();
        if let Some(c) = rows.get(sel) {
            let mut right_open = self.right_open;
            egui::Panel::right("details")
                .resizable(true)
                .default_size(240.0)
                .size_range(200.0..=400.0)
                .frame(Frame::new().fill(t.side).inner_margin(Margin::same(16)))
                .show_collapsible(ui, &mut right_open, |ui| ui.add_enabled_ui(enabled, |ui| self.details(ui, c)));
            self.right_open = right_open;
        }

        let mut row_action: Option<RowAction> = None;
        egui::CentralPanel::default().frame(Frame::new().fill(t.canvas).inner_margin(Margin::symmetric(20, 0))).show(ui, |ui| {
            ui.add_enabled_ui(enabled, |ui| {
                // Inline Passbolt prompt: locals stay usable while Passbolt waits for its passphrase.
                let mut enter_consumed = false;
                if self.unlock.1 {
                    bar(ui, true, |ui| {
                        ui.label(icon(LOCK, 16.0, t.muted));
                        ui.label(RichText::new("Passbolt is locked").color(t.secondary));
                        let r = ui.add(text_edit(&mut self.unlock_passphrase).password(true).hint_text("Passbolt passphrase").desired_width((ui.available_width() - 90.0).clamp(120.0, 260.0)));
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        enter_consumed = enter;
                        if (ui.button("Unlock").clicked() || enter) && !self.unlock_passphrase.is_empty() {
                            self.submit_unlock();
                        }
                    });
                }
                if let Some((_, name)) = self.confirm_delete.clone() {
                    bar(ui, false, |ui| {
                        ui.label(format!("Delete {name}?"));
                        if ui.button("Delete").clicked() {
                            let (id, _) = self.confirm_delete.take().unwrap();
                            self.send(Cmd::DeleteLocal { id });
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_delete = None;
                        }
                    });
                }

                // Keyboard: only while nothing but the search box has focus and no command or dialog is open.
                let free = !self.working
                    && self.confirm_delete.is_none()
                    && self.folder_dialog.is_none()
                    && !self.confirm_update
                    && !egui::Popup::is_any_open(&ctx)
                    && ctx.memory(|m| m.focused()).is_none_or(|f| f == search_id);
                if free {
                    let (down, up, enter, new, refresh) = ctx.input(|i| {
                        (i.key_pressed(Key::ArrowDown), i.key_pressed(Key::ArrowUp), i.key_pressed(Key::Enter), i.modifiers.command && i.key_pressed(Key::N), i.key_pressed(Key::F5))
                    });
                    if down && sel + 1 < rows.len() {
                        sel += 1;
                        self.scroll_to_selected = true;
                    }
                    if up && sel > 0 {
                        sel -= 1;
                        self.scroll_to_selected = true;
                    }
                    self.selected_key = rows.get(sel).map(Connection::key);
                    if enter && !enter_consumed {
                        row_action = rows.get(sel).map(|c| RowAction::Connect(c.key()));
                    }
                    if new {
                        self.open_editor(None);
                    }
                    if refresh {
                        self.send(Cmd::Refresh);
                    }
                }

                if rows.is_empty() {
                    let none_yet = self.conns.is_empty();
                    let searching = !self.search.trim().is_empty();
                    // `rows` is empty here, so everything the current view would show with all kinds is hidden by the chips.
                    let hidden = visible(&self.conns, self.search_view(), &self.search, None, &[]).len();
                    let plural = if hidden == 1 { "" } else { "s" };
                    let text: String = if none_yet && self.passbolt_url.is_none() {
                        "No connections yet. Connect Passbolt to load them.".into()
                    } else if none_yet && self.unlock.1 {
                        "Unlock Passbolt to load your connections.".into()
                    } else if none_yet {
                        "No connections in Passbolt yet.".into()
                    } else if hidden > 0 && searching {
                        format!("No matches. {hidden} result{plural} hidden by type filter.")
                    } else if hidden > 0 {
                        format!("{hidden} connection{plural} hidden by type filter.")
                    } else if searching {
                        "No matches.".into()
                    } else if matches!(self.view, View::Folder(_)) {
                        "This folder is empty. Drag connections here.".into()
                    } else {
                        "No recent connections yet.".into()
                    };
                    let offer_settings = none_yet && self.passbolt_url.is_none();
                    let below = if offer_settings { 80.0 } else { 20.0 };
                    ui.add_space(((ui.available_height() - below) * 0.4).max(8.0)); // a little above the middle
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(text).color(t.secondary));
                        if offer_settings {
                            ui.add_space(8.0);
                            if primary_button(ui, None, "Connect Passbolt", None).clicked() {
                                go_settings = true;
                            }
                        }
                    });
                } else {
                    self.table(ui, &rows, sel, &mut row_action);
                }
            });
        });

        self.apply_tree_actions(tree_actions);
        self.folder_dialog(&ctx);
        self.drag_ghost(&ctx);
        if let Some(action) = row_action {
            self.apply_row_action(&rows, action);
            if self.reveal_folder {
                ctx.request_repaint(); // the tree is drawn before the table: it reveals the folder next frame
            }
        }
        if go_settings {
            self.go(super::Screen::Settings);
            ctx.request_repaint();
        }
        if self.selected_key != detail_key {
            ctx.request_repaint();
        }
        // Toggled by a button or by dragging an edge: either way, stored. No reply on success.
        if panels != (self.left_open, self.right_open) {
            let _ = self.tx.send(Cmd::SetPanels(self.left_open, self.right_open));
            ctx.request_repaint(); // a row click opens the details after they were drawn
        }
    }

    /// The right panel: the selected connection's fields, the Passbolt description and, on request, its notes.
    /// Local connections open the editor; Passbolt ones open the resource in the Passbolt web app.
    fn edit(&mut self, c: &Connection) {
        if c.source == Source::Local {
            self.open_editor(Some(c));
        } else if let Some(base) = &self.passbolt_url {
            let url = format!("{}/app/passwords/view/{}", base.trim_end_matches('/'), c.id);
            if let Err(e) = crate::web::open(&url) {
                self.status = Some((format!("Could not open Passbolt: {e}"), true));
            }
        }
    }

    fn details(&mut self, ui: &mut Ui, c: &Connection) {
        let t = tok(ui);
        if self.notes.as_ref().is_some_and(|(k, _)| *k != c.key()) {
            self.notes = None; // notes never outlive their row's selection
        }
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.add(egui::Label::new(semi(&c.name).size(16.0).color(t.primary)).wrap());
            let local = c.source == Source::Local;
            // A labeled ghost button: a bare pencil next to the name read as "rename".
            let (cp, label) = if local { (PENCIL, "Edit connection") } else { (EXTERNAL_LINK, "Open in Passbolt") };
            let edit = ui.add_enabled(
                local || self.passbolt_url.is_some(),
                Button::new((icon(cp, 14.0, t.secondary), RichText::new(label).color(t.secondary))).frame(false),
            );
            if edit.clicked() {
                self.edit(c);
            }
            let item = |ui: &mut Ui, label: &str, value: &str| {
                ui.add_space(8.0);
                ui.label(RichText::new(label).size(12.0).color(t.muted));
                ui.add(egui::Label::new(RichText::new(value).color(t.primary)).wrap().selectable(true));
            };
            // A value with a copy button at the end of its line; true when the button was clicked.
            let item_copy = |ui: &mut Ui, label: &str, value: RichText, hint: &str| -> bool {
                ui.add_space(8.0);
                ui.label(RichText::new(label).size(12.0).color(t.muted));
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 28.0).max(40.0);
                    ui.allocate_ui_with_layout(Vec2::new(width, 24.0), Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(value.color(t.primary)).truncate());
                    });
                    icon_button(ui, COPY, 24.0, 14.0).on_hover_text(hint).clicked()
                })
                .inner
            };
            item(ui, "Type", c.kind.label());
            if !c.address.is_empty() {
                item(ui, "Address", &c.address); // an Other resource may have no URI
            }
            // Web and Other connections are used by copying their credentials.
            let web = matches!(c.kind, Kind::Web | Kind::Other);
            if web && !c.username.is_empty() {
                if item_copy(ui, "User", RichText::new(&c.username), "Copy username") {
                    ui.ctx().copy_text(c.username.clone());
                    self.status = Some(("Username copied".into(), false));
                }
            } else if !c.username.is_empty() {
                item(ui, "User", &c.username);
            }
            if web && item_copy(ui, "Password", RichText::new("••••••••"), "Copy password (cleared after 30 s)") {
                self.send(Cmd::CopyPassword { id: c.id.clone(), source: c.source });
            }
            // Spaced separators let a long path wrap between folders instead of inside a name.
            item(ui, "Folder", &if c.folder.is_empty() { "(root)".into() } else { c.folder.replace('/', " / ") });
            item(ui, "Source", if c.source == Source::Local { "Local" } else { "Passbolt" });
            if !c.description.is_empty() {
                item(ui, "Description", &c.description);
            }
            if c.source == Source::Passbolt {
                match self.notes.as_ref().map(|(_, text)| text.clone()) {
                    Some(text) if text.is_empty() => item(ui, "Notes", "No notes"),
                    Some(text) => item(ui, "Notes", &text),
                    None => {
                        ui.add_space(8.0);
                        ui.label(RichText::new("Notes").size(12.0).color(t.muted));
                        if ui.button((icon(LOCK, 14.0, t.muted), "Show notes")).on_hover_text("Decrypts the notes stored in Passbolt").clicked() {
                            self.send(Cmd::Notes { id: c.id.clone() });
                        }
                    }
                }
            }
        });
    }

    fn table(&mut self, ui: &mut Ui, rows: &[Connection], sel: usize, action: &mut Option<RowAction>) {
        let t = tok(ui);
        let show_folder = !self.search.trim().is_empty() || !matches!(self.view, View::Folder(_));
        let mut sort = self.sort;
        let mut selected = sel;
        let folders = &self.folders;
        let open_keys = &self.open;
        let passbolt_on = self.passbolt_url.is_some();
        // Start widths as shares of the space left after Source, so every column fits at the minimum window size.
        let share = (ui.available_width() - 100.0 - ui.spacing().item_spacing.x * 4.0).max(300.0);
        let parts: &[f32] = if show_folder { &[0.34, 0.24, 0.18, 0.24] } else { &[0.44, 0.32, 0.24] };
        let mut builder = TableBuilder::new(ui)
            .id_salt(("connections", show_folder))
            .striped(false)
            .resizable(true)
            .sense(Sense::click_and_drag())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(share * parts[0]).at_least(80.0).clip(true))
            .column(Column::initial(share * parts[1]).at_least(80.0).clip(true))
            .column(Column::initial(share * parts[2]).at_least(60.0).clip(true));
        if show_folder {
            builder = builder.column(Column::initial(share * parts[3]).at_least(60.0).clip(true));
        }
        builder = builder.column(Column::remainder().at_least(70.0));
        if std::mem::take(&mut self.scroll_to_selected) {
            builder = builder.scroll_to_row(selected, None);
        }
        // egui_extras paints a selected row's text in `selection.stroke` (the focus ring color): reset it per cell.
        let plain = |ui: &mut Ui| ui.visuals_mut().override_text_color = None;
        builder
            .header(32.0, |mut header| {
                header.col(|ui| sort_header(ui, "Name", SortCol::Name, &mut sort));
                header.col(|ui| sort_header(ui, "Address", SortCol::Address, &mut sort));
                header.col(|ui| sort_header(ui, "User", SortCol::User, &mut sort));
                if show_folder {
                    header.col(|ui| sort_header(ui, "Folder", SortCol::Folder, &mut sort));
                }
                header.col(|ui| sort_header(ui, "Source", SortCol::Source, &mut sort));
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows.len(), |mut row| {
                    let i = row.index();
                    let c = &rows[i];
                    let open = open_keys.contains(&c.key());
                    row.set_selected(i == selected);
                    row.col(|ui| {
                        plain(ui);
                        kind_tag(ui, c.kind);
                        if open {
                            ui.label(icon(MONITOR, 14.0, t.success)).on_hover_text("Session open");
                        }
                        ui.add(egui::Label::new(semi(&c.name).color(t.primary)).truncate());
                    });
                    row.col(|ui| {
                        plain(ui);
                        ui.add(egui::Label::new(RichText::new(&c.address).color(t.secondary)).truncate());
                    });
                    row.col(|ui| {
                        plain(ui);
                        ui.add(egui::Label::new(RichText::new(&c.username).color(t.secondary)).truncate());
                    });
                    if show_folder {
                        row.col(|ui| {
                            plain(ui);
                            if c.folder.is_empty() {
                                ui.add(egui::Label::new(RichText::new("(root)").color(t.secondary)).truncate());
                            } else {
                                let link = RichText::new(&c.folder).color(t.accent).underline();
                                let r = ui.add(egui::Label::new(link).truncate().sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand);
                                if r.clicked() {
                                    *action = Some(RowAction::OpenFolder(c.folder.clone()));
                                }
                            }
                        });
                    }
                    row.col(|ui| {
                        plain(ui);
                        let (dot, word) = if c.source == Source::Local { (t.success, "Local") } else { (t.muted, "Passbolt") };
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 3.0, dot);
                        ui.label(RichText::new(word).color(t.secondary));
                    });
                    let resp = row.response();
                    if i == sel {
                        // The row tint alone is 1.1:1 on the canvas: the bar marks the selection.
                        let painter = resp.ctx.layer_painter(resp.layer_id);
                        painter.vline(resp.rect.left() + 1.0, resp.rect.top() + 6.0..=resp.rect.bottom() - 6.0, Stroke::new(2.0, t.accent));
                    }
                    resp.dnd_set_drag_payload(c.key());
                    if resp.clicked() || resp.secondary_clicked() {
                        selected = i;
                    }
                    if resp.clicked() {
                        self.right_open = true; // a closed details panel comes back on a row click
                    }
                    if resp.double_clicked() {
                        *action = Some(RowAction::Connect(c.key()));
                    }
                    resp.context_menu(|ui| {
                        let item = |cp: char, label: &'static str| Button::new((icon(cp, 14.0, t.muted), label));
                        if c.kind != Kind::Other && ui.add(item(LOG_IN, if open { "Switch to session" } else { "Connect" })).clicked() {
                            *action = Some(RowAction::Connect(c.key()));
                            ui.close();
                        }
                        if open && ui.add(item(LOG_OUT, "Disconnect")).clicked() {
                            *action = Some(RowAction::Disconnect(c.key()));
                            ui.close();
                        }
                        let local = c.source == Source::Local;
                        if ui.add_enabled(local || passbolt_on, if local { item(PENCIL, "Edit") } else { item(EXTERNAL_LINK, "Open in Passbolt") }).clicked() {
                            *action = Some(RowAction::Edit(c.key()));
                            ui.close();
                        }
                        if matches!(c.kind, Kind::Web | Kind::Other) {
                            if ui.add_enabled(!c.username.is_empty(), item(COPY, "Copy username")).clicked() {
                                ui.ctx().copy_text(c.username.clone());
                                ui.close();
                            }
                            if ui.add(item(COPY, "Copy password")).clicked() {
                                *action = Some(RowAction::CopyPassword(c.key()));
                                ui.close();
                            }
                        }
                        ui.menu_button((icon(FOLDER_INPUT, 14.0, t.muted), "Move to folder"), |ui| {
                            for target in std::iter::once(&String::new()).chain(folders.iter()) {
                                let label = if target.is_empty() { "(root)" } else { target.as_str() };
                                if ui.add_enabled(*target != c.folder, Button::new(label)).clicked() {
                                    *action = Some(RowAction::Move(c.key(), target.clone()));
                                    ui.close();
                                }
                            }
                        });
                        if ui.add_enabled(local, item(TRASH, "Delete")).clicked() {
                            *action = Some(RowAction::Delete(c.key()));
                            ui.close();
                        }
                    });
                });
            });
        self.sort = sort;
        self.selected_key = rows.get(selected).map(Connection::key);
    }

    /// The view a search runs in: the selected one, or All when the scope chip is off.
    fn search_view(&self) -> &View {
        static ALL_VIEW: View = View::All;
        if self.search_scoped || self.search.trim().is_empty() { &self.view } else { &ALL_VIEW }
    }

    fn apply_tree_actions(&mut self, actions: Vec<TreeAction>) {
        for action in actions {
            match action {
                TreeAction::Select(view) => {
                    self.view = view;
                    self.view_chosen = true;
                    self.selected_key = None;
                    self.search.clear();
                    self.search_scoped = true;
                }
                TreeAction::New(parent) => self.folder_dialog = Some(FolderDialog { op: FolderOp::New(parent), text: String::new(), error: None, focus: true }),
                TreeAction::Rename(path) => {
                    let text = leaf_of(&path).to_string();
                    self.folder_dialog = Some(FolderDialog { op: FolderOp::Rename(path), text, error: None, focus: true });
                }
                TreeAction::Delete(path) => self.send(Cmd::DeleteFolder { path }),
                TreeAction::Drop(key, folder) => self.move_key(&key, folder),
            }
        }
    }

    fn move_key(&mut self, key: &str, folder: String) {
        let Some(c) = self.conns.iter().find(|c| c.key() == key) else { return };
        if c.folder != folder {
            let cmd = Cmd::MoveToFolder { id: c.id.clone(), source: c.source, folder };
            self.send(cmd);
        }
    }

    fn apply_row_action(&mut self, rows: &[Connection], action: RowAction) {
        let find = |key: &str| rows.iter().find(|c| c.key() == key);
        match action {
            RowAction::Connect(key) => {
                if let (None, Some(c)) = (&self.confirm_delete, find(&key)) {
                    self.send(Cmd::Connect { id: c.id.clone(), source: c.source });
                    self.focus_field = true;
                }
            }
            RowAction::Disconnect(key) => self.send(Cmd::Disconnect { key }),
            RowAction::Edit(key) => {
                if let Some(c) = find(&key).cloned() {
                    self.edit(&c);
                }
            }
            RowAction::CopyPassword(key) => {
                if let Some(c) = find(&key) {
                    self.send(Cmd::CopyPassword { id: c.id.clone(), source: c.source });
                }
            }
            RowAction::Delete(key) => {
                if let Some(c) = find(&key) {
                    self.confirm_delete = Some((c.id.clone(), c.name.clone()));
                }
            }
            RowAction::Move(key, folder) => self.move_key(&key, folder),
            RowAction::OpenFolder(path) => {
                self.apply_tree_actions(vec![TreeAction::Select(View::Folder(path))]);
                self.reveal_folder = true;
            }
        }
    }

    /// Small label that follows the pointer while a row is dragged.
    fn drag_ghost(&self, ctx: &egui::Context) {
        let Some(key) = egui::DragAndDrop::payload::<String>(ctx) else { return };
        let (Some(pos), Some(c)) = (ctx.pointer_interact_pos(), self.conns.iter().find(|c| c.key() == *key)) else { return };
        egui::Area::new(Id::unique("drag-ghost")).order(egui::Order::Tooltip).fixed_pos(pos + Vec2::new(14.0, 14.0)).interactable(false).show(ctx, |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| ui.label(&c.name));
        });
    }

    fn folder_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.folder_dialog.take() else { return };
        let (title, button) = match &d.op {
            FolderOp::New(parent) if parent.is_empty() => ("New folder".to_string(), "Create"),
            FolderOp::New(parent) => (format!("New subfolder in {parent}"), "Create"),
            FolderOp::Rename(_) => ("Rename folder".to_string(), "Rename"),
        };
        let error_color = ctx.global_style().visuals.error_fg_color;
        let (mut submit, mut cancel) = (false, false);
        let modal = egui::Modal::new(Id::unique("folder-dialog")).show(ctx, |ui| {
            ui.set_width(300.0);
            ui.heading(title);
            let r = ui.add(text_edit(&mut d.text).hint_text("Folder name").desired_width(f32::INFINITY));
            if std::mem::take(&mut d.focus) {
                r.request_focus();
            }
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if let Some(e) = &d.error {
                ui.colored_label(error_color, e);
            }
            let ok = !d.text.trim().is_empty();
            ui.horizontal(|ui| {
                submit = ui.add_enabled_ui(ok, |ui| primary_button(ui, None, button, None)).inner.clicked() || (enter && ok);
                cancel = ui.button("Cancel").clicked();
            });
        });
        if modal.should_close() {
            cancel = true;
        }
        if cancel {
            return;
        }
        if submit {
            let parent = match &d.op {
                FolderOp::New(parent) => parent.as_str(),
                FolderOp::Rename(from) => parent_of(from),
            };
            match normalize_folder(&format!("{parent}/{}", d.text)) {
                Ok(path) => {
                    match &d.op {
                        FolderOp::New(_) => self.send(Cmd::CreateFolder { path }),
                        FolderOp::Rename(from) if *from != path => self.send(Cmd::RenameFolder { from: from.clone(), to: path }),
                        FolderOp::Rename(_) => {}
                    }
                    return;
                }
                Err(e) => d.error = Some(e),
            }
        }
        self.folder_dialog = Some(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Kind;

    fn conn(name: &str, folder: &str, last_used: Option<u64>) -> Connection {
        Connection { id: name.into(), source: Source::Local, name: name.into(), address: "10.0.0.1".into(), username: "alice".into(), folder: folder.into(), description: String::new(), kind: Kind::Rdp, last_used }
    }

    #[test]
    fn visible_by_view_search_and_sort() {
        const ALL: &[Kind] = &[Kind::Rdp, Kind::Ssh, Kind::Web];
        let all: Vec<_> = (0..12).map(|i| conn(&format!("c{i:02}"), if i < 3 { "A/B" } else { "" }, Some(100 + i))).chain([conn("never", "A", None), conn("AB", "AB", None)]).collect();
        let names = |v: Vec<&Connection>| v.into_iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        let recent = names(visible(&all, &View::Recent, "", None, ALL));
        assert_eq!((recent.len(), recent[0].as_str(), recent[9].as_str()), (10, "c11", "c02"));
        assert_eq!(names(visible(&all, &View::Folder("A".into()), "", None, ALL)), ["c00", "c01", "c02", "never"]);
        assert_eq!(names(visible(&all, &View::Folder("A".into()), "c0", None, ALL)), ["c00", "c01", "c02"]); // a search stays in the folder and its subfolders
        assert!(visible(&all, &View::Folder("A/B".into()), "ab", None, ALL).is_empty());
        assert_eq!(names(visible(&all, &View::All, "ab", None, ALL)), ["AB"]);
        assert_eq!(names(visible(&all, &View::Recent, "ab", None, ALL)), ["AB"]); // Recent does not limit a search
        let desc = names(visible(&all, &View::Folder("A".into()), "", Some((SortCol::Name, false)), ALL));
        assert_eq!(desc[0], "never");
    }

    #[test]
    fn toggle_kind_keeps_order_and_can_empty() {
        assert_eq!(toggle_kind(&[Kind::Rdp, Kind::Ssh], Kind::Web), vec![Kind::Rdp, Kind::Ssh, Kind::Web]);
        assert_eq!(toggle_kind(&[Kind::Rdp, Kind::Ssh], Kind::Rdp), vec![Kind::Ssh]);
        assert_eq!(toggle_kind(&[Kind::Ssh], Kind::Ssh), vec![]);
        assert_eq!(toggle_kind(&[Kind::Other], Kind::Rdp), vec![Kind::Rdp, Kind::Other]);
        assert_eq!(toggle_kind(&[Kind::Web, Kind::Rdp], Kind::Ssh), vec![Kind::Rdp, Kind::Ssh, Kind::Web]);
    }

    #[test]
    fn visible_filters_by_kind_in_views_search_and_recent() {
        let mk = |name: &str, kind, last_used| Connection { kind, ..conn(name, "", last_used) };
        let all = vec![mk("r", Kind::Rdp, None), mk("s", Kind::Ssh, None), mk("w", Kind::Web, Some(5))];
        let names = |v: Vec<&Connection>| v.into_iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        let kinds = [Kind::Rdp, Kind::Ssh];
        assert_eq!(names(visible(&all, &View::All, "", None, &kinds)), ["r", "s"]);
        assert!(visible(&all, &View::All, "w", None, &kinds).is_empty());
        assert!(visible(&all, &View::Recent, "", None, &kinds).is_empty());
        assert_eq!(names(visible(&all, &View::Recent, "", None, &[Kind::Web])), ["w"]);
        // No type selected: everything, Other included; any selected type hides Other.
        let all = [all, vec![mk("o", Kind::Other, None)]].concat();
        assert_eq!(names(visible(&all, &View::All, "", None, &[])), ["r", "s", "w", "o"]);
        assert_eq!(names(visible(&all, &View::All, "o", None, &[])), ["o"]);
        assert_eq!(names(visible(&all, &View::All, "", None, &[Kind::Rdp, Kind::Ssh, Kind::Web])), ["r", "s", "w"]);
        assert_eq!(names(visible(&all, &View::All, "", None, &[Kind::Other])), ["o"]);
    }
}
