// Fonts (Inter, Lucide icons), the TapMyLife light/dark tokens and the small shared widgets (keycap, primary button).
// The theme follows the system unless Settings picks light or dark (`apply`).
use crate::config::ThemeChoice;
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Response, RichText, Sense, Stroke, StrokeKind, TextStyle, Theme, Ui, Vec2,
};

pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn icons() -> FontFamily {
    FontFamily::Name("icons".into())
}

/// Text in the semibold Inter face.
pub fn semi(text: impl Into<String>) -> RichText {
    RichText::new(text).family(semibold())
}

/// A Lucide glyph. The color is always one of the text roles, never an icon color of its own.
pub fn icon(cp: char, size: f32, color: Color32) -> RichText {
    RichText::new(cp.to_string()).family(icons()).size(size).color(color)
}

// Lucide codepoints.
pub const SEARCH: char = '\u{e151}';
pub const REFRESH: char = '\u{e145}';
pub const SETTINGS: char = '\u{e154}';
pub const CLOCK: char = '\u{e087}';
pub const LIST: char = '\u{e106}';
pub const FOLDER: char = '\u{e0d7}';
pub const FOLDER_PLUS: char = '\u{e0d9}';
pub const CHEVRON_RIGHT: char = '\u{e06f}';
pub const CHEVRON_DOWN: char = '\u{e06d}';
pub const LOCK: char = '\u{e10b}';
pub const MONITOR: char = '\u{e11d}';
pub const PENCIL: char = '\u{e1f9}';
pub const TRASH: char = '\u{e18e}';
pub const ARROW_UP: char = '\u{e04a}';
pub const ARROW_DOWN: char = '\u{e042}';
pub const FOLDER_INPUT: char = '\u{e334}';
pub const LOG_IN: char = '\u{e10d}';
pub const LOG_OUT: char = '\u{e10e}';
pub const TERMINAL: char = '\u{e181}';
pub const GLOBE: char = '\u{e0e8}';
pub const COPY: char = '\u{e09e}';
pub const EXTERNAL_LINK: char = '\u{e0b9}';
pub const KEY: char = '\u{e0fd}';
pub const PANEL_LEFT: char = '\u{e12a}';
pub const PANEL_RIGHT: char = '\u{e431}';

/// Color tokens of one theme (see the UI polish brief).
pub struct Tok {
    pub side: Color32,
    pub canvas: Color32,
    pub raised: Color32,
    pub active: Color32,
    pub hover: Color32,
    pub hairline: Color32,
    /// Field and button borders: 3:1 against the surfaces they sit on.
    pub control: Color32,
    /// Text selection highlight.
    pub text_sel: Color32,
    pub primary: Color32,
    pub secondary: Color32,
    pub muted: Color32,
    pub btn: Color32,
    pub btn_label: Color32,
    pub accent: Color32,
    pub error: Color32,
    /// TapMyLife orange: only the selected sidebar row.
    pub brand: Color32,
    pub brand_subtle: Color32,
    /// The selected sidebar icon: the bright orange is 2.1:1 on the light brand_subtle.
    pub brand_icon: Color32,
    /// The "Local" source dot.
    pub success: Color32,
    /// Row type tags (text, fill) for RDP, SSH, Web and the neutral Other: 5.6:1 or more.
    pub tags: [(Color32, Color32); 4],
    /// Keycap colors on the primary button fill.
    pub kc_btn_fg: Color32,
    pub kc_btn_border: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

// The graphite dark theme: the design system has no dark theme, and the orange stays out of it
// (no sidebar selection bar, the selected icon in secondary as the rest of the row).
static DARK: Tok = Tok {
    side: rgb(0x111111),
    canvas: rgb(0x161616),
    raised: rgb(0x1e1e1e),
    active: rgb(0x262626),
    hover: rgb(0x1c1c1c),
    hairline: rgb(0x262626),
    control: rgb(0x3a3a3a),
    text_sel: rgb(0x3a3a3a),
    primary: rgb(0xededed),
    secondary: rgb(0xb4b4b4),
    muted: rgb(0x8f8f8f),
    btn: rgb(0xededed),
    btn_label: rgb(0x111111),
    accent: rgb(0x3fa58a),
    error: rgb(0xf87171),
    brand: Color32::TRANSPARENT,
    brand_subtle: rgb(0x262626),
    brand_icon: rgb(0xb4b4b4),
    success: rgb(0x3fa58a),
    tags: [(rgb(0x9cc0ff), rgb(0x1c2840)), (rgb(0x86d4a8), rgb(0x183026)), (rgb(0xc6aaf5), rgb(0x2a2140)), (rgb(0xb4b4b4), rgb(0x262626))],
    kc_btn_fg: rgb(0x404040),
    kc_btn_border: rgb(0xb4b4b4),
};

// The --ds-* tokens of tap-suite-frontend (suite-lib/assets/styles/suite-main.scss). Muted sits between text-secondary
// and text-muted (#7b8798, 3.6:1 on white): 4.5:1 on every light surface and still lighter than secondary.
static LIGHT: Tok = Tok {
    side: rgb(0xf8f9fb),         // bg-subtle
    canvas: rgb(0xffffff),       // bg-surface
    raised: rgb(0xf5f6f8),       // bg-neutral
    active: rgb(0xeef1f4),       // bg-muted
    hover: rgb(0xf8f9fb),        // bg-subtle
    hairline: rgb(0xdde3ea),     // border-default
    control: rgb(0x7b8798),      // text-muted
    text_sel: rgb(0xccd4e0),     // bg-divider
    primary: rgb(0x162033),      // text-primary
    secondary: rgb(0x4b5565),    // text-secondary
    muted: rgb(0x636e80),
    btn: rgb(0x4e5c78),          // bg-secondary-default
    btn_label: rgb(0xffffff),    // text-inverse
    accent: rgb(0x4e5c78),       // border-focus
    error: rgb(0xe7000b),        // icon-check-denied
    brand: rgb(0xf7941e),        // bg-brand-default
    brand_subtle: rgb(0xfff4e5), // bg-brand-subtle
    brand_icon: rgb(0x8f4d06),   // text-brand
    success: rgb(0x2e8b57),      // icon-step-done
    tags: [(rgb(0x1d4ed8), rgb(0xe8f0fe)), (rgb(0x1e6b3a), rgb(0xe3f3e8)), (rgb(0x6b2fbf), rgb(0xf1ebfd)), (rgb(0x4b5565), rgb(0xeef1f4))],
    kc_btn_fg: rgb(0xdde3ea),
    kc_btn_border: rgb(0xa5b0be),
};

pub fn apply(ctx: &egui::Context, choice: ThemeChoice) {
    ctx.set_theme(match choice {
        ThemeChoice::System => egui::ThemePreference::System,
        ThemeChoice::Light => egui::ThemePreference::Light,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
    });
}

pub fn tok(ui: &Ui) -> &'static Tok {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

pub fn install(ctx: &egui::Context, choice: ThemeChoice) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("Inter-Regular".into(), FontData::from_static(include_bytes!("../../assets/fonts/Inter-Regular.ttf")).into());
    fonts.font_data.insert("Inter-SemiBold".into(), FontData::from_static(include_bytes!("../../assets/fonts/Inter-SemiBold.ttf")).into());
    fonts.font_data.insert("Lucide".into(), FontData::from_static(include_bytes!("../../assets/fonts/lucide.ttf")).into());
    // egui's own fonts stay as fallbacks after Inter, so symbols and emoji still render.
    let fallbacks = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut semi_list = vec!["Inter-SemiBold".to_string()];
    semi_list.extend(fallbacks);
    semi_list.push("Lucide".into());
    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    proportional.insert(0, "Inter-Regular".into());
    proportional.push("Lucide".into()); // icons mixed into a label render
    fonts.families.insert(semibold(), semi_list);
    fonts.families.insert(icons(), vec!["Lucide".into()]);
    ctx.set_fonts(fonts);

    apply(ctx, choice);
    tune(ctx, Theme::Light, &LIGHT);
    tune(ctx, Theme::Dark, &DARK);
}

fn tune(ctx: &egui::Context, theme: Theme, t: &'static Tok) {
    ctx.style_mut_of(theme, |style| {
        let v = &mut style.visuals;
        // Text selection and the keyboard focus ring: the ring is `selection.stroke` (slate in light, sage in dark). Table cells of a
        // selected row get their text color reset in `list.rs`, so the stroke color never reaches the text.
        v.selection.bg_fill = t.text_sel;
        v.selection.stroke = Stroke::new(1.0, t.accent);
        v.hyperlink_color = t.primary;
        v.panel_fill = t.canvas;
        v.window_fill = if theme == Theme::Dark { t.raised } else { t.canvas };
        v.window_stroke = Stroke::new(1.0, t.control);
        v.faint_bg_color = t.raised;
        v.extreme_bg_color = t.raised; // text field background
        v.error_fg_color = t.error;
        v.weak_text_color = Some(t.muted);
        let radius = CornerRadius::same(6);
        v.window_corner_radius = CornerRadius::same(8);
        v.menu_corner_radius = CornerRadius::same(8);

        let w = &mut v.widgets;
        w.noninteractive.fg_stroke = Stroke::new(1.0, t.primary);
        w.noninteractive.bg_fill = t.canvas;
        w.noninteractive.weak_bg_fill = t.canvas;
        w.noninteractive.bg_stroke = Stroke::new(1.0, t.hairline);
        // Secondary buttons and text fields keep a control border; ghost buttons draw no frame.
        w.inactive.fg_stroke = Stroke::new(1.0, t.primary);
        w.inactive.bg_fill = t.raised;
        w.inactive.weak_bg_fill = t.raised;
        w.inactive.bg_stroke = Stroke::new(1.0, t.control);
        w.hovered.fg_stroke = Stroke::new(1.0, t.primary);
        w.hovered.bg_fill = t.active;
        w.hovered.weak_bg_fill = t.active;
        w.hovered.bg_stroke = Stroke::new(1.0, t.control);
        w.active.fg_stroke = Stroke::new(1.0, t.primary);
        w.active.bg_fill = t.active;
        w.active.weak_bg_fill = t.active;
        w.active.bg_stroke = Stroke::new(1.0, t.control);
        w.open.fg_stroke = Stroke::new(1.0, t.primary);
        w.open.bg_fill = t.active;
        w.open.weak_bg_fill = t.active;
        w.open.bg_stroke = Stroke::new(1.0, t.control);
        for s in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
            s.corner_radius = radius;
            s.expansion = 0.0;
        }

        v.table.striped = false;
        v.grid.striped = false;
        v.table.hovered_row_fill = Some(t.hover);
        v.table.selected_row_fill = Some(t.active);
        v.table.row_stroke = Stroke::new(1.0, t.hairline);
        v.table.header_stroke = Stroke::NONE;
        v.table.header_fill = Color32::TRANSPARENT;
        v.table.resize_stroke = Some(Stroke::new(1.0, Color32::TRANSPARENT)); // drawn only on hover/drag
        v.table.cell_margin = Margin::symmetric(8, 0);

        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size.y = 32.0;
        style.spacing.menu_margin = Margin::same(4);
        style.interaction.selectable_labels = false; // rows must stay draggable
        style.text_styles.insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Small, FontId::new(12.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Heading, FontId::new(20.0, semibold()));
    });
}

/// A centered column, at most 420 px wide, in a hairline-bordered card on the canvas.
pub fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let t = tok(ui);
    let width = ui.available_width().min(420.0);
    let side = (ui.available_width() - width) / 2.0;
    ui.add_space(24.0);
    ui.horizontal_top(|ui| {
        ui.add_space(side);
        ui.vertical(|ui| {
            ui.set_width(width);
            egui::Frame::new().fill(t.canvas).stroke(Stroke::new(1.0, t.hairline)).corner_radius(12).inner_margin(24).show(ui, |ui| {
                ui.set_width(width - 50.0); // 24 px padding and the 1 px border on both sides
                add_contents(ui);
            });
        });
    });
}

/// A single-line field, vertically centered in its 32 px.
pub fn text_edit(value: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(value).align(Align2::LEFT_CENTER)
}

fn keycap_galley(ui: &Ui, text: &str, color: Color32) -> std::sync::Arc<egui::Galley> {
    ui.painter().layout_no_wrap(text.into(), FontId::new(11.0, FontFamily::Proportional), color)
}

fn paint_keycap(ui: &Ui, rect: egui::Rect, galley: std::sync::Arc<egui::Galley>, border: Color32) {
    let p = ui.painter();
    p.rect_stroke(rect, 4, Stroke::new(1.0, border), StrokeKind::Inside);
    p.hline(rect.left() + 2.0..=rect.right() - 2.0, rect.bottom() - 1.0, Stroke::new(2.0, border)); // thicker bottom edge
    let pos = egui::pos2(rect.center().x - galley.size().x / 2.0, rect.center().y - galley.size().y / 2.0 - 0.5);
    p.galley(pos, galley, Color32::PLACEHOLDER);
}

/// A shortcut drawn as a small key.
pub fn keycap(ui: &mut Ui, text: &str, fg: Color32, border: Color32) -> Response {
    let galley = keycap_galley(ui, text, fg);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(galley.size().x + 10.0, 16.0), Sense::hover());
    paint_keycap(ui, rect, galley, border);
    resp
}

fn focus_ring(ui: &Ui, resp: &Response, radius: u8) {
    if resp.has_focus() {
        ui.painter().rect_stroke(resp.rect, radius, ui.visuals().selection.stroke, StrokeKind::Inside);
    }
}

/// The one primary button of a screen: optional icon in front, optional keycap behind the label.
pub fn primary_button(ui: &mut Ui, icon_cp: Option<char>, label: &str, shortcut: Option<&str>) -> Response {
    button(ui, icon_cp, label, shortcut, true)
}

/// The primary button's outlined sibling, for the other choice next to it.
pub fn secondary_button(ui: &mut Ui, label: &str, shortcut: Option<&str>) -> Response {
    button(ui, None, label, shortcut, false)
}

fn button(ui: &mut Ui, icon_cp: Option<char>, label: &str, shortcut: Option<&str>, filled: bool) -> Response {
    let t = tok(ui);
    let (fg, kc_fg, kc_border) = if filled { (t.btn_label, t.kc_btn_fg, t.kc_btn_border) } else { (t.primary, t.muted, t.control) };
    let label_galley = ui.painter().layout_no_wrap(label.into(), FontId::new(13.0, semibold()), fg);
    let key = shortcut.map(|s| keycap_galley(ui, s, kc_fg));
    let mut width = 24.0 + label_galley.size().x;
    if icon_cp.is_some() {
        width += 24.0; // 16 px icon and 8 px gap
    }
    if let Some(k) = &key {
        width += 8.0 + k.size().x + 10.0;
    }
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::click());
    let mut fill = if filled { t.btn } else { t.canvas };
    let toward = if ui.visuals().dark_mode { Color32::WHITE } else { Color32::BLACK };
    if !ui.is_enabled() {
        fill = fill.gamma_multiply(0.4);
    } else if resp.is_pointer_button_down_on() {
        fill = fill.lerp_to_gamma(toward, if filled { 0.3 } else { 0.1 });
    } else if resp.hovered() {
        fill = fill.lerp_to_gamma(toward, if filled { 0.15 } else { 0.05 });
    }
    let p = ui.painter();
    p.rect_filled(rect, 6, fill);
    if !filled {
        p.rect_stroke(rect, 6, Stroke::new(1.0, t.control), StrokeKind::Inside);
    }
    let mut x = rect.left() + 12.0;
    if let Some(cp) = icon_cp {
        p.text(egui::pos2(x + 8.0, rect.center().y), Align2::CENTER_CENTER, cp.to_string(), FontId::new(16.0, icons()), fg);
        x += 24.0;
    }
    p.galley(egui::pos2(x, rect.center().y - label_galley.size().y / 2.0), label_galley.clone(), fg);
    if let Some(k) = key {
        let kr = egui::Rect::from_min_size(egui::pos2(x + label_galley.size().x + 8.0, rect.center().y - 8.0), Vec2::new(k.size().x + 10.0, 16.0));
        paint_keycap(ui, kr, k, kc_border);
    }
    focus_ring(ui, &resp, 6);
    resp
}

/// A small clickable pill with a dot in front: orange in the light theme, the accent in the dark one (which keeps orange out).
pub fn chip(ui: &mut Ui, label: &str) -> Response {
    let t = tok(ui);
    let galley = ui.painter().layout_no_wrap(label.into(), FontId::new(12.0, semibold()), t.brand_icon);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(8.0 + 6.0 + 6.0 + galley.size().x + 10.0, 22.0), Sense::click());
    let toward = if ui.visuals().dark_mode { Color32::WHITE } else { Color32::BLACK };
    let fill = if resp.hovered() { t.brand_subtle.lerp_to_gamma(toward, 0.06) } else { t.brand_subtle };
    let dot = if t.brand == Color32::TRANSPARENT { t.accent } else { t.brand };
    let p = ui.painter();
    p.rect_filled(rect, 11, fill);
    p.circle_filled(egui::pos2(rect.left() + 11.0, rect.center().y), 3.0, dot);
    p.galley(egui::pos2(rect.left() + 20.0, rect.center().y - galley.size().y / 2.0), galley, Color32::PLACEHOLDER);
    focus_ring(ui, &resp, 11);
    resp
}

/// A frameless square icon button. The icon is muted, secondary on hover.
pub fn icon_button(ui: &mut Ui, cp: char, side: f32, glyph: f32) -> Response {
    let t = tok(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(side), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, 6, t.raised);
    }
    let color = if resp.hovered() { t.secondary } else { t.muted };
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, cp.to_string(), FontId::new(glyph, icons()), color);
    focus_ring(ui, &resp, 6);
    resp
}

/// Whether macOS has Reduce motion on (System Settings > Accessibility > Motion).
#[cfg(target_os = "macos")]
fn reduced_motion() -> bool {
    objc2_app_kit::NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion()
}

/// Whether Windows has animations turned off (Settings > Accessibility > Visual effects). Read once.
#[cfg(windows)]
fn reduced_motion() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS};
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| {
        let mut on = windows::core::BOOL(1);
        let read = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, Some(&mut on as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0)) };
        read.is_ok() && !on.as_bool()
    })
}

/// A 2 px indeterminate bar along the top of the window while work is running, as in api-console.
/// With animations off in the system it stands still, as a faint full-width bar.
pub fn busy_bar(ui: &Ui) {
    let color = tok(ui).accent;
    let ctx = ui.ctx();
    let top = ctx.content_rect();
    let bar = egui::Rect::from_min_size(top.min, Vec2::new(top.width(), 2.0));
    let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::NULL.with("busy_bar"))).with_clip_rect(bar);
    if reduced_motion() {
        painter.rect_filled(bar, 0, color.gamma_multiply(0.6));
        return;
    }
    let w = bar.width() * 0.4;
    let phase = (ctx.input(|i| i.time) / 1.1).fract() as f32; // one sweep every 1.1 s
    let x = bar.left() - w + phase * (bar.width() + w);
    painter.rect_filled(egui::Rect::from_min_size(egui::pos2(x, bar.top()), Vec2::new(w, 2.0)), 0, color);
    ctx.request_repaint();
}
