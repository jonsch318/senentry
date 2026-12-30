use std::cell::{Cell, RefCell};
use std::env;
use std::rc::Rc;
use std::time::Duration;

use gtk4::gdk;
use gtk4::glib;
use gtk4::pango;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;

use assuan_pinentry::{
    ConfirmRequest, ConfirmResult, MessageRequest, MetadataField, OperationKind, ParsedContext,
    PinRequest, PinResult, PinentryFrontend, SecureString,
};
use crate::security;
use crate::tty;

const STYLE_CSS: &str = include_str!("style.css");

/// Hybrid frontend: uses modern GTK4 + libadwaita when a Wayland or X11 display
/// is available, and automatically falls back to a secure terminal prompt when
/// running headless.
pub struct HybridFrontend {
    gtk_initialized: bool,
    force_tty: bool,
}

impl HybridFrontend {
    pub fn new(force_tty: bool) -> Self {
        Self {
            gtk_initialized: false,
            force_tty,
        }
    }

    fn has_graphical_display(&self) -> bool {
        if self.force_tty {
            return false;
        }
        let wayland = env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let x11 = env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        wayland || x11
    }

    fn ensure_gtk(&mut self) -> bool {
        if !self.has_graphical_display() {
            return false;
        }
        if self.gtk_initialized {
            return true;
        }

        if adw::init().is_err() {
            return false;
        }

        if let Some(display) = gdk::Display::default() {
            let provider = gtk4::CssProvider::new();
            provider.load_from_string(STYLE_CSS);
            gtk4::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }

        // Now that GTK/libadwaita has read xdg-desktop-portal settings cleanly,
        // lock down PR_SET_DUMPABLE before any window is shown or secret entered.
        security::harden_dumpable();

        self.gtk_initialized = true;
        true
    }
}

impl PinentryFrontend for HybridFrontend {
    fn get_pin(
        &mut self,
        req: &PinRequest,
        ttyname: Option<&str>,
        quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
    ) -> PinResult {
        if !self.ensure_gtk() {
            return tty::tty_get_pin(req, ttyname);
        }
        show_pin_dialog(req, quality_cb)
    }

    fn confirm(&mut self, req: &ConfirmRequest, ttyname: Option<&str>) -> ConfirmResult {
        if !self.ensure_gtk() {
            return tty::tty_confirm(req, ttyname);
        }
        show_confirm_dialog(req)
    }

    fn message(&mut self, req: &MessageRequest, ttyname: Option<&str>) -> ConfirmResult {
        if !self.ensure_gtk() {
            return tty::tty_message(req, ttyname);
        }
        let confirm_req = ConfirmRequest {
            context: req.context.clone(),
            ok_label: req.ok_label.clone(),
            cancel_label: None,
            not_ok_label: None,
            one_button: true,
            timeout_secs: req.timeout_secs,
        };
        show_confirm_dialog(&confirm_req)
    }
}

/// Immediately wipes the text inside an `adw::PasswordEntryRow` so no secret
/// remains in GLib/GTK heap buffers after the dialog closes.
fn wipe_password_row(row: &adw::PasswordEntryRow) {
    // Overwrite text with zeros of equal length first, then clear.
    let len = row.text().len();
    if len > 0 {
        let zeros = "\0".repeat(len.min(256));
        row.set_text(&zeros);
    }
    row.set_text("");
}

/// Configures privacy/security input hints on a `PasswordEntryRow`.
fn harden_password_row(row: &adw::PasswordEntryRow, is_pin: bool) {
    row.set_input_purpose(if is_pin {
        gtk4::InputPurpose::Pin
    } else {
        gtk4::InputPurpose::Password
    });
    row.set_input_hints(
        gtk4::InputHints::NO_SPELLCHECK
            | gtk4::InputHints::NO_EMOJI
            | gtk4::InputHints::PRIVATE,
    );
}

/// Ordered list of standard freedesktop/Adwaita symbolic icon candidates.
/// The UI picks the first one available in the active `gtk4::IconTheme`.
fn icon_candidates_for_kind(kind: OperationKind) -> &'static [&'static str] {
    match kind {
        OperationKind::Smartcard => &[
            "auth-smartcard-symbolic",
            "security-high-symbolic",
            "dialog-password-symbolic",
        ],
        OperationKind::SshKey => &[
            "utilities-terminal-symbolic",
            "channel-secure-symbolic",
            "dialog-password-symbolic",
        ],
        OperationKind::OpenPgpKey => &[
            "dialog-password-symbolic",
            "channel-secure-symbolic",
            "security-high-symbolic",
        ],
        OperationKind::Confirm => &["dialog-question-symbolic", "security-high-symbolic"],
        OperationKind::Message => &["dialog-information-symbolic", "security-high-symbolic"],
        OperationKind::Generic => &["channel-secure-symbolic", "dialog-password-symbolic"],
    }
}

/// Resolves the first available symbolic icon from `candidates` in the active
/// GTK icon theme so we never display a broken/missing icon placeholder.
fn resolve_icon_name(candidates: &[&'static str]) -> &'static str {
    if let Some(display) = gdk::Display::default() {
        let theme = gtk4::IconTheme::for_display(&display);
        for &name in candidates {
            if theme.has_icon(name) {
                return name;
            }
        }
    }
    candidates.last().copied().unwrap_or("dialog-password-symbolic")
}

/// Helper to build a clean libadwaita `.boxed-list` of key/value metadata rows.
fn build_metadata_list(fields: &[MetadataField]) -> gtk4::ListBox {
    let list = gtk4::ListBox::new();
    list.set_selection_mode(gtk4::SelectionMode::None);
    list.add_css_class("boxed-list");

    for field in fields {
        let row_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        row_box.set_margin_top(9);
        row_box.set_margin_bottom(9);
        row_box.set_margin_start(14);
        row_box.set_margin_end(14);

        let key_label = gtk4::Label::new(Some(&field.label));
        key_label.set_halign(gtk4::Align::Start);
        key_label.set_valign(gtk4::Align::Center);
        key_label.add_css_class("senentry-meta-label");
        row_box.append(&key_label);

        let val_label = gtk4::Label::new(Some(&field.value));
        val_label.set_halign(gtk4::Align::End);
        val_label.set_hexpand(true);
        val_label.set_selectable(true);
        val_label.set_wrap(true);
        val_label.set_wrap_mode(pango::WrapMode::WordChar);
        val_label.set_xalign(1.0);
        val_label.add_css_class("senentry-meta-value");
        if field.monospace {
            val_label.add_css_class("mono");
        }
        row_box.append(&val_label);

        let row = gtk4::ListBoxRow::new();
        row.set_activatable(false);
        row.set_focusable(false);
        row.set_child(Some(&row_box));
        list.append(&row);
    }

    list
}

/// Builds the top hero header (crisp centered icon + headline + clear
/// plain-language explanation) and the concise 1–2 row primary summary card.
fn build_header_and_summary(
    container: &gtk4::Box,
    ctx: &ParsedContext,
    has_error: bool,
) {
    let hero_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    hero_box.set_halign(gtk4::Align::Fill);
    hero_box.set_hexpand(true);
    hero_box.set_margin_bottom(2);

    // Centered 54x54 rounded icon badge using gtk4::CenterBox so the symbolic
    // icon is always perfectly centered and never distorted.
    let icon_frame = gtk4::CenterBox::new();
    icon_frame.set_halign(gtk4::Align::Center);
    icon_frame.set_valign(gtk4::Align::Center);
    icon_frame.set_size_request(54, 54);
    icon_frame.add_css_class("senentry-hero-icon");
    if ctx.tries_remaining == Some(1) || ctx.tries_remaining == Some(0) {
        icon_frame.add_css_class("error-tint");
    } else if has_error {
        icon_frame.add_css_class("warning-tint");
    }

    let icon_name = resolve_icon_name(icon_candidates_for_kind(ctx.kind));
    let icon = gtk4::Image::from_icon_name(icon_name);
    icon.set_pixel_size(26);
    icon.set_halign(gtk4::Align::Center);
    icon.set_valign(gtk4::Align::Center);
    icon_frame.set_center_widget(Some(&icon));
    hero_box.append(&icon_frame);

    let headline = gtk4::Label::new(Some(&ctx.headline));
    headline.add_css_class("title-2");
    headline.set_halign(gtk4::Align::Fill);
    headline.set_hexpand(true);
    headline.set_xalign(0.5);
    headline.set_wrap(true);
    headline.set_wrap_mode(pango::WrapMode::WordChar);
    headline.set_justify(gtk4::Justification::Center);
    headline.set_margin_top(2);
    hero_box.append(&headline);

    let explanation = gtk4::Label::new(Some(&ctx.explanation));
    explanation.add_css_class("senentry-explanation");
    explanation.set_halign(gtk4::Align::Fill);
    explanation.set_hexpand(true);
    explanation.set_xalign(0.5);
    explanation.set_wrap(true);
    explanation.set_wrap_mode(pango::WrapMode::WordChar);
    explanation.set_justify(gtk4::Justification::Center);
    hero_box.append(&explanation);

    container.append(&hero_box);

    if !ctx.primary_fields.is_empty() {
        container.append(&build_metadata_list(&ctx.primary_fields));
    }
}

/// Builds the optional collapsed "Details" expander containing technical
/// metadata (keygrip, signature count, process/PID) and raw GnuPG text.
fn build_details_expander(container: &gtk4::Box, ctx: &ParsedContext) {
    if ctx.detail_fields.is_empty() && ctx.raw_description.is_none() {
        return;
    }

    let expander = gtk4::Expander::new(Some("Details"));
    expander.add_css_class("senentry-raw-expander");

    let details_box = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    details_box.set_margin_top(8);

    if !ctx.detail_fields.is_empty() {
        details_box.append(&build_metadata_list(&ctx.detail_fields));
    }

    if let Some(raw) = &ctx.raw_description {
        let raw_label = gtk4::Label::new(Some(raw));
        raw_label.set_wrap(true);
        raw_label.set_xalign(0.0);
        raw_label.set_selectable(true);
        raw_label.add_css_class("senentry-raw-box");
        details_box.append(&raw_label);
    }

    expander.set_child(Some(&details_box));
    container.append(&expander);
}

/// Builds an error banner widget (initially hidden if `message` is None).
fn build_error_banner(initial: Option<&str>, tries_remaining: Option<u32>) -> (gtk4::Box, gtk4::Label) {
    let banner = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    banner.add_css_class("senentry-error-banner");

    let icon = gtk4::Image::from_icon_name("dialog-warning-symbolic");
    icon.set_valign(gtk4::Align::Center);
    banner.append(&icon);

    let text = match (initial, tries_remaining) {
        (Some(msg), Some(1)) => format!("{msg} — Final attempt before lock!"),
        (Some(msg), _) => msg.to_string(),
        (None, _) => String::new(),
    };

    let label = gtk4::Label::new(Some(&text));
    label.set_wrap(true);
    label.set_xalign(0.0);
    label.set_hexpand(true);
    banner.append(&label);

    banner.set_visible(initial.is_some());
    (banner, label)
}

/// Creates a live Caps Lock warning pill connected to the GDK keyboard device.
fn build_capslock_indicator() -> gtk4::Box {
    let pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    pill.add_css_class("senentry-capslock-pill");

    let icon = gtk4::Image::from_icon_name("dialog-warning-symbolic");
    pill.append(&icon);

    let label = gtk4::Label::new(Some("Caps Lock is active"));
    pill.append(&label);

    let mut is_caps = false;
    if let Some(display) = gdk::Display::default()
        && let Some(seat) = display.default_seat()
        && let Some(keyboard) = seat.keyboard()
    {
        is_caps = keyboard.is_caps_locked();
        let pill_weak = pill.downgrade();
        keyboard.connect_notify_local(Some("caps-lock-state"), move |dev, _| {
            if let Some(p) = pill_weak.upgrade() {
                p.set_visible(dev.is_caps_locked());
            }
        });
    }
    pill.set_visible(is_caps);
    pill
}

/// Attaches a countdown progress bar + timer that cancels the dialog when expired.
fn attach_timeout_widget(
    container: &gtk4::Box,
    timeout_secs: u32,
    on_timeout: impl Fn() + 'static,
) -> Option<glib::SourceId> {
    if timeout_secs == 0 {
        return None;
    }

    let box_ = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
    let bar = gtk4::ProgressBar::new();
    bar.add_css_class("senentry-timeout-bar");
    bar.set_fraction(1.0);
    box_.append(&bar);

    let label = gtk4::Label::new(Some(&format!("Auto-cancels in {timeout_secs}s")));
    label.add_css_class("caption");
    label.add_css_class("dim-label");
    label.set_halign(gtk4::Align::End);
    box_.append(&label);

    container.append(&box_);

    let total_ms = (timeout_secs as u64) * 1000;
    let remaining_ms = Rc::new(Cell::new(total_ms));
    let bar_weak = bar.downgrade();
    let label_weak = label.downgrade();

    let source_id = glib::timeout_add_local(Duration::from_millis(200), move || {
        let cur = remaining_ms.get().saturating_sub(200);
        remaining_ms.set(cur);

        if let Some(b) = bar_weak.upgrade() {
            b.set_fraction((cur as f64) / (total_ms as f64));
        }
        if let Some(l) = label_weak.upgrade() {
            let secs = cur.div_ceil(1000);
            l.set_label(&format!("Auto-cancels in {secs}s"));
        }

        if cur == 0 {
            on_timeout();
            glib::ControlFlow::Break
        } else {
            glib::ControlFlow::Continue
        }
    });

    Some(source_id)
}

fn show_pin_dialog(
    req: &PinRequest,
    quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
) -> PinResult {
    let main_loop = glib::MainLoop::new(None, false);
    let result: Rc<RefCell<Option<PinResult>>> = Rc::new(RefCell::new(None));

    let window = adw::Window::builder()
        .title(&req.context.headline)
        .default_width(430)
        .resizable(false)
        .modal(true)
        .build();
    window.add_css_class("senentry-window");

    let toolbar_view = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    header.set_show_title(false);
    header.set_show_end_title_buttons(true);
    toolbar_view.add_top_bar(&header);

    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
    content.set_margin_top(6);
    content.set_margin_bottom(20);
    content.set_margin_start(22);
    content.set_margin_end(22);

    build_header_and_summary(&content, &req.context, req.error.is_some());

    // Error banner
    let (error_banner, error_label) =
        build_error_banner(req.error.as_deref(), req.context.tries_remaining);
    content.append(&error_banner);

    // Caps Lock warning
    let capslock_pill = build_capslock_indicator();
    content.append(&capslock_pill);

    // Password / PIN input card
    let input_list = gtk4::ListBox::new();
    input_list.set_selection_mode(gtk4::SelectionMode::None);
    input_list.add_css_class("boxed-list");

    let primary_title = req
        .prompt
        .as_deref()
        .unwrap_or(if req.context.is_pin { "PIN" } else { "Passphrase" })
        .trim_end_matches(':');

    let entry = adw::PasswordEntryRow::builder()
        .title(primary_title)
        .activates_default(false)
        .build();
    harden_password_row(&entry, req.context.is_pin);
    input_list.append(&entry);

    let repeat_entry = req.repeat_prompt.as_deref().map(|rp| {
        let rep = adw::PasswordEntryRow::builder()
            .title(rp.trim_end_matches(':'))
            .activates_default(false)
            .build();
        harden_password_row(&rep, req.context.is_pin);
        input_list.append(&rep);
        rep
    });

    content.append(&input_list);

    // Optional passphrase quality bar
    if let Some(q_label_text) = &req.quality_bar_label {
        let q_box = gtk4::Box::new(gtk4::Orientation::Vertical, 4);
        let q_header = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);

        let q_title = gtk4::Label::new(Some(q_label_text.trim_end_matches(':')));
        q_title.add_css_class("caption");
        q_title.add_css_class("dim-label");
        q_title.set_halign(gtk4::Align::Start);
        q_header.append(&q_title);

        let q_status = gtk4::Label::new(Some("Empty"));
        q_status.add_css_class("caption");
        q_status.add_css_class("dim-label");
        q_status.set_hexpand(true);
        q_status.set_halign(gtk4::Align::End);
        q_header.append(&q_status);
        q_box.append(&q_header);

        let level_bar = gtk4::LevelBar::for_interval(0.0, 100.0);
        level_bar.add_css_class("senentry-quality-bar");
        level_bar.add_offset_value("low", 35.0);
        level_bar.add_offset_value("medium", 70.0);
        level_bar.add_offset_value("high", 100.0);
        level_bar.set_value(0.0);
        if let Some(tt) = &req.quality_bar_tooltip {
            level_bar.set_tooltip_text(Some(tt));
        }
        q_box.append(&level_bar);
        content.append(&q_box);

        // Wrap quality callback in an Rc<RefCell<...>> safely for the lifetime of this dialog.
        // We transmute the lifetime to 'static ONLY because the signal handler is disconnected
        // and the window is destroyed before `show_pin_dialog` returns!
        if let Some(cb) = quality_cb {
            // SAFETY: `window` and `entry` are destroyed before `show_pin_dialog` returns,
            // so `cb` strictly outlives all invocations of the signal handler.
            let cb_static: &'static mut dyn FnMut(&str) -> i32 =
                unsafe { std::mem::transmute(cb) };
            let cb_cell = Rc::new(RefCell::new(cb_static));
            let level_weak = level_bar.downgrade();
            let status_weak = q_status.downgrade();

            entry.connect_changed(move |e| {
                let text = e.text();
                let score = if text.is_empty() {
                    0
                } else {
                    (cb_cell.borrow_mut())(text.as_str())
                };
                if let Some(lb) = level_weak.upgrade() {
                    lb.set_value(score.clamp(0, 100) as f64);
                }
                if let Some(st) = status_weak.upgrade() {
                    let desc = match score {
                        ..=-1 => "Rejected",
                        0 => "Empty",
                        1..=34 => "Weak",
                        35..=69 => "Fair",
                        70..=89 => "Good",
                        _ => "Strong",
                    };
                    st.set_label(desc);
                }
            });
        }
    }

    // Collapsed technical details (keygrip, process, raw GnuPG description)
    build_details_expander(&content, &req.context);

    // Action buttons
    let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    actions.set_homogeneous(true);
    actions.set_margin_top(4);

    let cancel_btn = gtk4::Button::with_label(&req.cancel_label);
    cancel_btn.add_css_class("senentry-action-btn");
    actions.append(&cancel_btn);

    let ok_btn = gtk4::Button::with_label(&req.ok_label);
    ok_btn.add_css_class("suggested-action");
    ok_btn.add_css_class("senentry-action-btn");
    actions.append(&ok_btn);

    content.append(&actions);

    // Timeout helper
    let finish = {
        let result = Rc::clone(&result);
        let main_loop = main_loop.clone();
        let window = window.clone();
        let entry = entry.clone();
        let repeat_entry = repeat_entry.clone();
        Rc::new(move |outcome: PinResult| {
            wipe_password_row(&entry);
            if let Some(rep) = &repeat_entry {
                wipe_password_row(rep);
            }
            if result.borrow().is_none() {
                *result.borrow_mut() = Some(outcome);
            }
            window.close();
            if main_loop.is_running() {
                main_loop.quit();
            }
        })
    };

    let timeout_source = attach_timeout_widget(&content, req.timeout_secs, {
        let finish = Rc::clone(&finish);
        move || finish(PinResult::Timeout)
    });

    // Submit logic (handles optional repeat verification in constant time)
    let repeat_err_msg = req
        .repeat_error
        .clone()
        .unwrap_or_else(|| "Passphrases do not match. Please try again.".to_string());

    let submit = {
        let entry = entry.clone();
        let repeat_entry = repeat_entry.clone();
        let error_banner = error_banner.clone();
        let error_label = error_label.clone();
        let finish = Rc::clone(&finish);
        Rc::new(move || {
            let first = SecureString::from_string(entry.text().to_string());
            if let Some(rep) = &repeat_entry {
                let second = SecureString::from_string(rep.text().to_string());
                if !first.ct_eq(&second) {
                    error_label.set_label(&repeat_err_msg);
                    error_banner.set_visible(true);
                    wipe_password_row(rep);
                    rep.grab_focus();
                    return;
                }
                finish(PinResult::Entered {
                    secret: first,
                    repeated: true,
                });
            } else {
                finish(PinResult::Entered {
                    secret: first,
                    repeated: false,
                });
            }
        })
    };

    ok_btn.connect_clicked({
        let submit = Rc::clone(&submit);
        move |_| submit()
    });

    // Pressing Enter in primary entry moves to repeat entry (if present and empty),
    // otherwise submits immediately.
    entry.connect_entry_activated({
        let submit = Rc::clone(&submit);
        let repeat_entry = repeat_entry.clone();
        move |_| {
            if let Some(rep) = &repeat_entry
                && rep.text().is_empty()
            {
                rep.grab_focus();
                return;
            }
            submit();
        }
    });

    if let Some(rep) = &repeat_entry {
        rep.connect_entry_activated({
            let submit = Rc::clone(&submit);
            move |_| submit()
        });
    }

    cancel_btn.connect_clicked({
        let finish = Rc::clone(&finish);
        move |_| finish(PinResult::Canceled)
    });

    // Escape key immediately cancels
    let key_ctrl = gtk4::EventControllerKey::new();
    key_ctrl.connect_key_pressed({
        let finish = Rc::clone(&finish);
        move |_, key, _, _| {
            if key == gdk::Key::Escape {
                finish(PinResult::Canceled);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        }
    });
    window.add_controller(key_ctrl);

    // Window close button (X) cancels cleanly
    window.connect_close_request({
        let result = Rc::clone(&result);
        let main_loop = main_loop.clone();
        let entry = entry.clone();
        let repeat_entry = repeat_entry.clone();
        move |_| {
            wipe_password_row(&entry);
            if let Some(rep) = &repeat_entry {
                wipe_password_row(rep);
            }
            if result.borrow().is_none() {
                *result.borrow_mut() = Some(PinResult::Canceled);
            }
            if main_loop.is_running() {
                main_loop.quit();
            }
            glib::Propagation::Proceed
        }
    });

    toolbar_view.set_content(Some(&content));
    window.set_content(Some(&toolbar_view));
    window.present();
    entry.grab_focus();

    main_loop.run();

    if let Some(src) = timeout_source {
        src.remove();
    }
    window.destroy();

    // Flush pending GTK destroy events before returning.
    let ctx = glib::MainContext::default();
    while ctx.iteration(false) {}

    result
        .borrow_mut()
        .take()
        .unwrap_or(PinResult::Canceled)
}

fn show_confirm_dialog(req: &ConfirmRequest) -> ConfirmResult {
    let main_loop = glib::MainLoop::new(None, false);
    let result: Rc<RefCell<Option<ConfirmResult>>> = Rc::new(RefCell::new(None));

    let window = adw::Window::builder()
        .title(&req.context.headline)
        .default_width(420)
        .resizable(false)
        .modal(true)
        .build();
    window.add_css_class("senentry-window");

    let toolbar_view = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    header.set_show_title(false);
    header.set_show_end_title_buttons(true);
    toolbar_view.add_top_bar(&header);

    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 14);
    content.set_margin_top(6);
    content.set_margin_bottom(20);
    content.set_margin_start(22);
    content.set_margin_end(22);

    build_header_and_summary(&content, &req.context, false);
    build_details_expander(&content, &req.context);

    let finish = {
        let result = Rc::clone(&result);
        let main_loop = main_loop.clone();
        let window = window.clone();
        Rc::new(move |outcome: ConfirmResult| {
            if result.borrow().is_none() {
                *result.borrow_mut() = Some(outcome);
            }
            window.close();
            if main_loop.is_running() {
                main_loop.quit();
            }
        })
    };

    let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    actions.set_homogeneous(true);
    actions.set_margin_top(6);

    if let Some(cancel_label) = &req.cancel_label {
        let btn = gtk4::Button::with_label(cancel_label);
        btn.add_css_class("senentry-action-btn");
        btn.connect_clicked({
            let finish = Rc::clone(&finish);
            move |_| finish(ConfirmResult::Canceled)
        });
        actions.append(&btn);
    }

    if let Some(not_ok_label) = &req.not_ok_label {
        let btn = gtk4::Button::with_label(not_ok_label);
        btn.add_css_class("destructive-action");
        btn.add_css_class("senentry-action-btn");
        btn.connect_clicked({
            let finish = Rc::clone(&finish);
            move |_| finish(ConfirmResult::NotConfirmed)
        });
        actions.append(&btn);
    }

    let ok_btn = gtk4::Button::with_label(&req.ok_label);
    ok_btn.add_css_class("suggested-action");
    ok_btn.add_css_class("senentry-action-btn");
    ok_btn.connect_clicked({
        let finish = Rc::clone(&finish);
        move |_| finish(ConfirmResult::Confirmed)
    });
    actions.append(&ok_btn);

    content.append(&actions);

    let timeout_source = attach_timeout_widget(&content, req.timeout_secs, {
        let finish = Rc::clone(&finish);
        move || finish(ConfirmResult::Timeout)
    });

    let key_ctrl = gtk4::EventControllerKey::new();
    key_ctrl.connect_key_pressed({
        let finish = Rc::clone(&finish);
        move |_, key, _, _| {
            if key == gdk::Key::Escape {
                finish(ConfirmResult::Canceled);
                glib::Propagation::Stop
            } else if key == gdk::Key::Return || key == gdk::Key::KP_Enter {
                finish(ConfirmResult::Confirmed);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        }
    });
    window.add_controller(key_ctrl);

    window.connect_close_request({
        let result = Rc::clone(&result);
        let main_loop = main_loop.clone();
        move |_| {
            if result.borrow().is_none() {
                *result.borrow_mut() = Some(ConfirmResult::Canceled);
            }
            if main_loop.is_running() {
                main_loop.quit();
            }
            glib::Propagation::Proceed
        }
    });

    toolbar_view.set_content(Some(&content));
    window.set_content(Some(&toolbar_view));
    window.present();
    ok_btn.grab_focus();

    main_loop.run();

    if let Some(src) = timeout_source {
        src.remove();
    }
    window.destroy();

    let ctx = glib::MainContext::default();
    while ctx.iteration(false) {}

    result
        .borrow_mut()
        .take()
        .unwrap_or(ConfirmResult::Canceled)
}
