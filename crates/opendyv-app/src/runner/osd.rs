//! The floating K button and its menu, which Skydive operates by clicking what it sees.

mod notes;

use super::{PrivacyPolicyHandle, TaskNote, TaskNotes, TokenRedactor};
use opendyv_platform::overlay::{OverlayDrawable, OverlayStyle};
use opendyv_platform::{DisplayInfo, Hotkey, PictureSize};
use opendyv_protocol::{CommandBody, CommandKind, CommandPoint, MAX_EVENT_BYTES};

const RADIUS: f64 = 28.0;
const MENU_WIDTH: f64 = 400.0;
const HEADER: f64 = 44.0;
const ROW: f64 = 50.0;
const ROW_STEP: f64 = 58.0;
const MARGIN: f64 = 10.0;
const DRAG_SLOP: f64 = 5.0;
const SHOWN_ANSWER_CHARS: usize = 32;
const SHOWN_APP_CHARS: usize = 24;

type Point = (f64, f64);

#[derive(Clone, Copy)]
struct Area {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

impl Area {
    fn contains(self, (x, y): Point) -> bool {
        (self.x..self.x + self.w).contains(&x) && (self.y..self.y + self.h).contains(&y)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Page {
    Closed,
    Main,
    Answer,
    Notes,
}

#[derive(Debug, PartialEq)]
pub(super) enum Route {
    /// Not for the menu: run the command on the desktop.
    Desktop,
    Navigate,
    Handled,
    Refused(&'static str),
    Switch(usize),
    Finish(String),
}

pub(super) struct Osd {
    labels: Vec<String>,
    /// Button centers as fractions of each display's picture.
    buttons: Vec<Point>,
    view: usize,
    picture: Option<Point>,
    page: Page,
    answer: String,
    notes: notes::Notebook,
    pointer: Option<Point>,
    /// The real pointer is still on the display shown before the switch.
    pointer_left_behind: bool,
    dismissed_editor: bool,
    pressed: Option<Point>,
    dragged: bool,
    /// The display and app that have the keyboard focus.
    focus: Option<(usize, String)>,
}

impl Osd {
    pub(super) fn new(displays: &[DisplayInfo], view: usize) -> Self {
        let labels = displays
            .iter()
            .enumerate()
            .map(|(index, display)| {
                let primary = if display.is_primary { ", primary" } else { "" };
                format!("Display {} ({}x{}{primary})", index + 1, display.width, display.height)
            })
            .collect();
        Self {
            labels,
            buttons: vec![(0.97, 0.5); displays.len()],
            view,
            picture: None,
            page: Page::Closed,
            answer: String::new(),
            notes: notes::Notebook::default(),
            pointer: None,
            pointer_left_behind: false,
            dismissed_editor: false,
            pressed: None,
            dragged: false,
            focus: None,
        }
    }

    pub(super) fn set_focus(&mut self, focus: Option<(usize, String)>) {
        self.focus = focus;
    }

    /// The hint beside the button while the keyboard focus is on a display Skydive does not see.
    fn hint(&self, picture: Point) -> Option<(Area, usize, String)> {
        let (view, app) = self.focus.as_ref().filter(|(view, _)| *view != self.view && self.page == Page::Closed)?;
        let app: String = app.chars().filter(|c| !c.is_control()).take(SHOWN_APP_CHARS).collect();
        let text = format!("Focus: {app} on Display {}", view + 1);
        let w = 28.0 + text.chars().map(|c| if c.is_ascii() { 11.0 } else { 20.0 }).sum::<f64>();
        let (x, y) = self.button(picture);
        let gap = RADIUS + 12.0;
        let left = x - gap - w;
        let x = if left >= MARGIN { left } else { x + gap };
        Some((Area { x, y: y - ROW / 2.0, w, h: ROW }, *view, text))
    }

    pub(super) fn set_picture(&mut self, picture: PictureSize) {
        self.picture = Some((f64::from(picture.width), f64::from(picture.height)));
    }

    pub(super) fn show(&mut self, view: usize, picture: PictureSize) {
        self.view = view;
        self.set_picture(picture);
        self.page = Page::Closed;
        self.pointer = None;
        self.pointer_left_behind = true;
        self.dismissed_editor = false;
        self.pressed = None;
        self.dragged = false;
    }

    fn button(&self, (w, h): Point) -> Point {
        let (x, y) = self.buttons[self.view];
        ((x * w).clamp(RADIUS, (w - RADIUS).max(RADIUS)), (y * h).clamp(RADIUS, (h - RADIUS).max(RADIUS)))
    }

    fn on_button(&self, picture: Point, (x, y): Point) -> bool {
        let (bx, by) = self.button(picture);
        (x - bx).hypot(y - by) <= RADIUS
    }

    fn menu(&self, picture: Point) -> Area {
        let (bx, by) = self.button(picture);
        if self.page == Page::Notes {
            return notes::panel(picture, (bx, by));
        }
        let h = HEADER + (self.labels.len() + 2) as f64 * ROW_STEP + MARGIN;
        let gap = RADIUS + 12.0;
        let left = bx - gap - MENU_WIDTH;
        let x = if left >= MARGIN { left } else { bx + gap };
        let y = (by - h / 2.0).clamp(MARGIN, (picture.1 - h - MARGIN).max(MARGIN));
        Area { x, y, w: MENU_WIDTH, h }
    }

    fn row(&self, picture: Point, index: usize) -> Area {
        let menu = self.menu(picture);
        Area { x: menu.x + MARGIN, y: menu.y + HEADER + index as f64 * ROW_STEP, w: menu.w - 2.0 * MARGIN, h: ROW }
    }

    fn back(&self, picture: Point) -> Area {
        Area { w: 120.0, ..self.row(picture, 1) }
    }

    fn send(&self, picture: Point) -> Area {
        let row = self.row(picture, 1);
        Area { x: row.x + row.w - 120.0, w: 120.0, ..row }
    }

    fn hit(&self, picture: Point, at: Point) -> bool {
        self.on_button(picture, at)
            || self.notes_tab(picture).is_some_and(|area| area.contains(at))
            || (self.page != Page::Closed && self.menu(picture).contains(at))
            || self.hint(picture).is_some_and(|(area, ..)| area.contains(at))
    }

    fn click(&mut self, picture: Point, at: Point) -> Route {
        if self.on_button(picture, at) {
            self.page = if self.page == Page::Closed { Page::Main } else { Page::Closed };
        } else if let Some(tab) = self.notes_tab(picture).filter(|area| area.contains(at)) {
            self.notes.open(tab, at);
            self.page = Page::Notes;
        } else if let Some((_, view, _)) = self.hint(picture).filter(|(area, ..)| area.contains(at)) {
            return Route::Switch(view);
        } else if self.page == Page::Closed {
            self.dismissed_editor = false;
            return Route::Desktop;
        } else if !self.menu(picture).contains(at) {
            self.dismissed_editor = matches!(self.page, Page::Answer | Page::Notes);
            self.page = Page::Closed;
        } else if self.page == Page::Main {
            let displays = self.labels.len();
            match (0..=displays + 1).find(|&row| self.row(picture, row).contains(at)) {
                Some(row) if row == displays => self.page = Page::Answer,
                Some(row) if row == displays + 1 => self.page = Page::Notes,
                Some(row) if row == self.view => self.page = Page::Closed,
                Some(row) => return Route::Switch(row),
                None => {}
            }
        } else if self.page == Page::Notes {
            return self.notes.click(self.menu(picture), at, &mut self.page);
        } else if self.send(picture).contains(at) {
            return self.finish();
        } else if self.back(picture).contains(at) {
            self.page = Page::Main;
        }
        Route::Handled
    }

    fn finish(&mut self) -> Route {
        if self.answer.trim().is_empty() {
            return Route::Refused("empty_answer");
        }
        self.page = Page::Closed;
        Route::Finish(std::mem::take(&mut self.answer).trim().to_owned())
    }

    fn shift_button(&mut self, picture: Point, from: Point, to: Point) {
        let (x, y) = self.button(picture);
        self.buttons[self.view] = ((x + to.0 - from.0) / picture.0, (y + to.1 - from.1) / picture.1);
        self.page = Page::Closed;
    }

    fn point((w, h): Point, x: f64, y: f64) -> Point {
        if (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y) { (x * w, y * h) } else { (x, y) }
    }

    fn target(&self, picture: Point, cmd: &CommandBody) -> Option<Point> {
        match (cmd.x, cmd.y) {
            (Some(x), Some(y)) if cmd.relative == Some(true) => self.pointer.map(|(px, py)| (px + x, py + y)),
            (Some(x), Some(y)) => Some(Self::point(picture, x, y)),
            _ => self.pointer,
        }
    }

    fn navigation(cmd: &CommandBody) -> bool {
        let Some(sequence) = cmd.name.as_deref().or(cmd.key.as_deref()) else { return false };
        let Ok(chord) = Hotkey::parse(sequence) else { return false };
        ["alt+tab", "alt+shift+tab", "ctrl+tab", "ctrl+shift+tab", "ctrl+l"]
            .iter()
            .any(|name| Hotkey::parse(name).is_ok_and(|nav| nav == chord.resolved()))
    }

    pub(super) fn navigated(&mut self) {
        self.page = Page::Closed;
        self.dismissed_editor = false;
    }

    pub(super) fn route(&mut self, cmd: &CommandBody) -> Route {
        let Some(picture) = self.picture else { return Route::Desktop };
        let absolute = cmd.relative != Some(true) && cmd.x.is_some() && cmd.y.is_some();
        match cmd.kind {
            CommandKind::Move | CommandKind::Click | CommandKind::Scroll | CommandKind::Hold | CommandKind::Drag
                if self.pointer_left_behind
                    && !(absolute || cmd.from.is_some())
                    && (cmd.kind != CommandKind::Hold || cmd.button.is_some()) =>
            {
                Route::Refused("view_changed")
            }
            CommandKind::Move => {
                self.pointer = self.target(picture, cmd);
                self.pointer_left_behind &= !absolute;
                if let (Some(from), Some(to)) = (self.pressed, self.pointer) {
                    self.shift_button(picture, from, to);
                    self.pressed = Some(to);
                    self.dragged |= (to.0 - from.0).hypot(to.1 - from.1) >= DRAG_SLOP;
                }
                Route::Desktop
            }
            CommandKind::Click => {
                self.pointer = self.target(picture, cmd);
                let Some(at) = self.pointer else { return Route::Desktop };
                let route = self.click(picture, at);
                // Only a click that reaches the desktop brings the real pointer along.
                self.pointer_left_behind &= route != Route::Desktop;
                route
            }
            CommandKind::Drag => {
                let from = cmd.from.map(|at| Self::point(picture, at.x, at.y)).or(self.pointer);
                let to = cmd.to.map(|at| Self::point(picture, at.x, at.y));
                let to = to.or_else(|| cmd.x.and_then(|_| self.target(picture, cmd)));
                let Some(from) = from.filter(|&from| self.hit(picture, from)) else {
                    self.pointer = to.or(self.pointer);
                    self.pointer_left_behind = false;
                    return Route::Desktop;
                };
                match to {
                    Some(to) if self.on_button(picture, from) => self.shift_button(picture, from, to),
                    None if self.on_button(picture, from) => self.pressed = Some(from),
                    _ => {}
                }
                Route::Handled
            }
            CommandKind::Hold if cmd.button.is_some() => {
                let Some(at) = self.pointer.filter(|&at| self.hit(picture, at)) else { return Route::Desktop };
                self.pressed = self.on_button(picture, at).then_some(at);
                Route::Handled
            }
            CommandKind::Release => match self.pressed.take() {
                Some(at) if !std::mem::take(&mut self.dragged) => self.click(picture, at),
                _ => Route::Desktop,
            },
            CommandKind::Hotkey if (self.dismissed_editor || self.page != Page::Closed) && Self::navigation(cmd) => {
                Route::Navigate
            }
            CommandKind::Text | CommandKind::Press | CommandKind::Hotkey | CommandKind::Hold | CommandKind::Scroll
                if self.page == Page::Notes =>
            {
                let area = self.menu(picture);
                self.notes.input(cmd, &mut self.page, area)
            }
            CommandKind::Scroll if self.pointer.is_some_and(|at| self.hit(picture, at)) => Route::Handled,
            CommandKind::Text if self.page == Page::Answer => {
                let text = cmd.text.as_deref().unwrap_or_default();
                if self.answer.len() + text.len() > MAX_EVENT_BYTES {
                    return Route::Refused("answer_too_long");
                }
                self.answer.push_str(text);
                Route::Handled
            }
            CommandKind::Press if self.page == Page::Answer => {
                let key = cmd.key.as_deref().or(cmd.character.as_deref()).unwrap_or_default();
                match key.to_ascii_lowercase().as_str() {
                    "enter" | "return" => return self.finish(),
                    "backspace" => drop(self.answer.pop()),
                    "escape" | "esc" => self.page = Page::Main,
                    _ => return Route::Refused("unsupported_key"),
                }
                Route::Handled
            }
            CommandKind::Hotkey if self.page == Page::Answer => Route::Refused("unsupported_key"),
            CommandKind::Text | CommandKind::Press | CommandKind::Hotkey | CommandKind::Hold
                if self.dismissed_editor || self.page == Page::Main =>
            {
                Route::Refused("click_target_first")
            }
            _ => Route::Desktop,
        }
    }

    fn notes_tab(&self, picture: Point) -> Option<Area> {
        if self.page != Page::Closed || picture.0 < 400.0 || picture.1 < 240.0 {
            return None;
        }
        let (bx, by) = self.button(picture);
        let width = if self.notes.count() == 0 { 112.0 } else { 280.0 };
        let left = (bx - width / 2.0).clamp(MARGIN, picture.0 - width - MARGIN);
        let above = by >= picture.1 / 2.0;
        let gap = RADIUS + 8.0;
        let space = if above { by } else { picture.1 - by };
        let height = self.notes.tab_height(space - gap - MARGIN);
        let top = if above { by - gap - height } else { by + gap };
        Some(Area { x: left, y: top, w: width, h: height })
    }

    pub(super) fn set_note_filter(&mut self, redactor: TokenRedactor, policy: PrivacyPolicyHandle) {
        self.notes.redactor = redactor;
        self.notes.policy = Some(policy);
    }

    pub(super) fn task_notes(&self) -> TaskNotes {
        self.notes.snapshot()
    }

    pub(super) fn draw_notes(&self) -> Vec<OverlayDrawable> {
        let Some(picture) = self.picture else { return Vec::new() };
        let mut art = Vec::new();
        if let Some(tab) = self.notes_tab(picture) {
            self.notes.draw_tab(tab, &mut art);
        } else if self.page == Page::Notes {
            self.notes.draw(self.menu(picture), &mut art);
        }
        art
    }

    pub(super) fn draw(&self) -> Vec<OverlayDrawable> {
        let Some(picture) = self.picture else { return Vec::new() };
        let mut art = Vec::new();
        if let Some(tab) = self.notes_tab(picture) {
            fill(&mut art, tab, "#0f766e");
            let label = match self.notes.count() {
                0 => "K Notes".into(),
                count => format!("K Notes   {count} saved"),
            };
            text(&mut art, tab.x + 10.0, tab.y + 13.0, label);
        } else if self.page == Page::Notes {
            self.notes.draw(self.menu(picture), &mut art);
        } else if matches!(self.page, Page::Main | Page::Answer) {
            self.draw_menu(picture, &mut art);
        }
        if let Some((area, _, label)) = self.hint(picture) {
            fill(&mut art, area, "#1d4ed8");
            text(&mut art, area.x + 14.0, area.y + 13.0, label);
        }
        let (x, y) = self.button(picture);
        art.push(OverlayDrawable::Circle {
            id: None,
            center: CommandPoint { x, y },
            radius: RADIUS - 2.0,
            style: OverlayStyle { stroke: Some("white".into()), fill: Some("#7c3aed".into()), width: 3.0 },
        });
        text(&mut art, x - 6.0, y - 12.0, "K".into());
        art
    }

    fn draw_menu(&self, picture: Point, art: &mut Vec<OverlayDrawable>) {
        let menu = self.menu(picture);
        fill(art, menu, "#0f172a");
        let title = if self.page == Page::Main { "kamidyv" } else { "Type your answer, then click Send" };
        text(art, menu.x + 14.0, menu.y + 10.0, title.into());
        let mut row = |area: Area, color: &str, label: String| {
            fill(art, area, color);
            text(art, area.x + 14.0, area.y + 13.0, label);
        };
        if self.page == Page::Main {
            for (index, label) in self.labels.iter().enumerate() {
                let (color, viewing) = if index == self.view { ("#15803d", " - viewing") } else { ("#334155", "") };
                let focused = self.focus.as_ref().is_some_and(|(view, _)| *view == index && index != self.view);
                let focus = if focused { " - focus" } else { "" };
                row(self.row(picture, index), color, format!("{label}{viewing}{focus}"));
            }
            row(self.row(picture, self.labels.len()), "#1d4ed8", "Finish task".into());
            row(self.row(picture, self.labels.len() + 1), "#0f766e", "K Notes".into());
        } else {
            let skip = self.answer.chars().count().saturating_sub(SHOWN_ANSWER_CHARS);
            let tail: String = self.answer.chars().skip(skip).map(|c| if c == '\n' { ' ' } else { c }).collect();
            row(self.row(picture, 0), "#000000", format!("{tail}|"));
            row(self.back(picture), "#334155", "Back".into());
            row(self.send(picture), "#1d4ed8", "Send".into());
        }
    }
}

fn fill(art: &mut Vec<OverlayDrawable>, area: Area, color: &str) {
    art.push(OverlayDrawable::Rect {
        id: None,
        origin: CommandPoint { x: area.x, y: area.y },
        normalized_origin: false,
        width: area.w,
        height: area.h,
        style: OverlayStyle { stroke: None, fill: Some(color.into()), width: 1.0 },
    });
}

fn text(art: &mut Vec<OverlayDrawable>, x: f64, y: f64, text: String) {
    art.push(OverlayDrawable::Label { id: None, at: CommandPoint { x, y }, text, color: "white".into() });
}

#[cfg(test)]
mod tests {
    use super::*;

    const PICTURE: Point = (1920.0, 1080.0);

    fn osd() -> Osd {
        let display = |id, width, height| DisplayInfo {
            id,
            name: format!("DISPLAY{id}"),
            x: 0,
            y: 0,
            width,
            height,
            scale_factor: 1.0,
            is_primary: id == 2,
        };
        let mut osd = Osd::new(&[display(1, 1080, 1920), display(2, 1920, 1080), display(3, 1920, 1080)], 1);
        osd.set_picture(PictureSize { width: 1920, height: 1080 });
        osd
    }

    fn at(kind: CommandKind, (x, y): Point) -> CommandBody {
        CommandBody { x: Some(x), y: Some(y), ..CommandBody::empty(kind) }
    }

    fn middle(area: Area) -> Point {
        (area.x + area.w / 2.0, area.y + area.h / 2.0)
    }

    fn click(osd: &mut Osd, point: Point) -> Route {
        assert_eq!(osd.route(&at(CommandKind::Move, point)), Route::Desktop);
        osd.route(&CommandBody::empty(CommandKind::Click))
    }

    #[test]
    fn notes_stay_in_video_across_displays_and_do_not_finish_the_task() {
        let mut osd = osd();
        let tab = middle(osd.notes_tab(PICTURE).unwrap());
        assert_eq!(click(&mut osd, tab), Route::Handled);
        let panel = osd.menu(PICTURE);
        let button = |index| middle(notes::control(panel, index));
        let write = |value: &str| CommandBody { text: Some(value.into()), ..CommandBody::empty(CommandKind::Text) };
        assert_eq!(osd.route(&write("North")), Route::Handled);
        let enter = CommandBody { key: Some("Enter".into()), ..CommandBody::empty(CommandKind::Press) };
        assert_eq!(osd.route(&enter), Route::Handled);
        assert_eq!(osd.route(&write("1007 received\n2535 shipped")), Route::Handled);
        assert_eq!(click(&mut osd, button(2)), Route::Refused("save_or_cancel_note"));
        let snapshot = osd.task_notes();
        assert!(snapshot.notes.is_empty());
        assert_eq!(snapshot.note_draft.unwrap().content, "1007 received\n2535 shipped");
        assert_eq!(click(&mut osd, button(3)), Route::Handled);
        assert_eq!(click(&mut osd, button(5)), Route::Handled);
        assert_eq!(osd.page, Page::Closed);
        osd.show(2, PictureSize { width: 1920, height: 1080 });
        let tab = middle(osd.notes_tab(PICTURE).unwrap());
        click(&mut osd, tab);
        let body =
            |item: &OverlayDrawable| matches!(item, OverlayDrawable::Label { text, .. } if text.contains("1007"));
        assert!(osd.draw_notes().iter().any(body));
        assert!(osd.draw().iter().any(body));
        click(&mut osd, button(2));
        osd.route(&write("South\n5214"));
        click(&mut osd, button(5));
        let list = osd.notes_tab(PICTURE).unwrap();
        click(&mut osd, (list.x + 20.0, list.y + ROW + 5.0));
        assert!(osd.draw_notes().iter().any(body));
        osd.route(&write("discard this"));
        let snapshot = osd.task_notes();
        assert!(snapshot.note_draft.unwrap().content.ends_with("discard this"));
        assert_eq!(snapshot.notes[0].content, "1007 received\n2535 shipped");
        click(&mut osd, button(4));
        let snapshot = osd.task_notes();
        assert!(snapshot.note_draft.is_none());
        let saved = snapshot.notes;
        assert_eq!(saved.len(), 2);
        assert!(saved[0].completed && !saved[1].completed);
        assert_eq!(saved[0].title, "North");
        assert_eq!(saved[0].content, "1007 received\n2535 shipped");
        assert_eq!(saved[1].content, "5214");
        assert!(osd.answer.is_empty());
    }

    #[test]
    fn note_pattern_filter_follows_policy_at_input_display_and_export() {
        use opendyv_platform::{PolicyEdit, PolicyOrigin, PrivacyPolicy, PrivacyProfile, Shield};

        let mut osd = osd();
        let policy = PrivacyPolicyHandle::new(PrivacyProfile::Default, PrivacyPolicy::default()).unwrap();
        osd.set_note_filter(TokenRedactor::default(), policy.clone());
        osd.page = Page::Notes;
        let text = CommandBody {
            text: Some("Schema\nprimary_key = id\nBearer bonds".into()),
            ..CommandBody::empty(CommandKind::Text)
        };
        assert_eq!(osd.route(&text), Route::Handled);
        let save = middle(notes::control(osd.menu(PICTURE), 5));
        assert_eq!(click(&mut osd, save), Route::Handled);
        assert_eq!(osd.task_notes().notes.len(), 1);
        policy.update(PolicyEdit::SetShield(Shield::RedactSecretPatterns, true), PolicyOrigin::Session).unwrap();
        assert!(osd.task_notes().notes.is_empty());
        osd.page = Page::Notes;
        assert!(
            osd.draw().iter().any(|item| matches!(item, OverlayDrawable::Label { text, .. } if text == "[redacted]"))
        );
        assert_eq!(osd.route(&text), Route::Refused("sensitive_note"));
    }

    #[test]
    fn long_notes_scroll_back_from_the_end_and_reject_secrets() {
        let mut osd = osd();
        osd.page = Page::Notes;
        osd.notes.redactor = TokenRedactor::new(Some("test-secret".into()));
        let write = |value: &str| CommandBody { text: Some(value.into()), ..CommandBody::empty(CommandKind::Text) };
        assert_eq!(osd.route(&write("test-")), Route::Handled);
        assert_eq!(osd.route(&write("secret")), Route::Refused("sensitive_note"));
        assert_eq!(osd.route(&write(&"x".repeat(8192))), Route::Refused("note_too_long"));
        assert_eq!(osd.route(&write(&"\nrecord".repeat(32))), Route::Handled);
        let tail = |item: &OverlayDrawable| matches!(item, OverlayDrawable::Label { text, .. } if text.ends_with('|'));
        assert!(osd.draw_notes().iter().any(tail));
        let scroll = CommandBody { dy: Some(-120.0), ..CommandBody::empty(CommandKind::Scroll) };
        assert_eq!(osd.route(&scroll), Route::Handled);
        assert!(!osd.draw_notes().iter().any(tail));
    }

    #[test]
    fn desktop_shows_live_note_text_only_while_editing() {
        let mut osd = osd();
        let labels = |osd: &Osd| {
            osd.draw()
                .into_iter()
                .filter_map(|item| match item {
                    OverlayDrawable::Label { text, .. } => Some(text),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert!(labels(&osd).contains("K Notes"));
        let tab = middle(osd.notes_tab(PICTURE).unwrap());
        click(&mut osd, tab);
        let note = CommandBody { text: Some("Private\nInventory".into()), ..CommandBody::empty(CommandKind::Text) };
        assert_eq!(osd.route(&note), Route::Handled);
        let open = labels(&osd);
        assert!(open.contains("K Notes") && open.contains("Save"));
        assert!(open.contains("Private") && open.contains("Inventory|"));
        let save = middle(notes::control(osd.menu(PICTURE), 5));
        click(&mut osd, save);
        let closed = labels(&osd);
        assert!(closed.contains("1 saved") && !closed.contains("Private") && !closed.contains("Inventory"));
        assert!(
            osd.draw_notes()
                .iter()
                .any(|item| matches!(item, OverlayDrawable::Label { text, .. } if text.contains("Private")))
        );
    }

    #[test]
    fn navigation_after_editing_preserves_drafts_and_waits_for_success() {
        for name in ["Alt+Tab", "Shift + Alt + Tab", "Control+Tab", "Ctrl+Shift+Tab", "Ctrl+L"] {
            let mut osd = osd();
            osd.page = Page::Notes;
            let typing = CommandBody { text: Some("Draft".into()), ..CommandBody::empty(CommandKind::Text) };
            let hotkey = |key: &str| CommandBody { name: Some(key.into()), ..CommandBody::empty(CommandKind::Hotkey) };
            assert_eq!(osd.route(&typing), Route::Handled);
            assert_eq!(osd.route(&hotkey(name)), Route::Navigate);
            assert_eq!(osd.page, Page::Notes);
            assert_eq!(click(&mut osd, (500.0, 500.0)), Route::Handled);
            assert_eq!(osd.route(&hotkey("ctrl+v")), Route::Refused("click_target_first"));
            let fallback = CommandBody { key: Some(name.into()), ..CommandBody::empty(CommandKind::Hotkey) };
            assert_eq!(osd.route(&fallback), Route::Navigate);
            assert_eq!(osd.route(&typing), Route::Refused("click_target_first"));
            osd.navigated();
            assert_eq!(osd.route(&typing), Route::Desktop);
            assert_eq!(osd.task_notes().note_draft.unwrap().title, "Draft");
        }
    }

    #[test]
    fn dismissing_a_panel_does_not_click_the_app_behind_it() {
        for page in [Page::Main, Page::Answer, Page::Notes] {
            let mut osd = osd();
            osd.page = page;
            let outside = (500.0, 500.0);
            assert_eq!(click(&mut osd, outside), Route::Handled, "{page:?}");
            assert_eq!(osd.page, Page::Closed);
            let typing = CommandBody::empty(CommandKind::Text);
            if page != Page::Main {
                assert_eq!(osd.route(&typing), Route::Refused("click_target_first"));
            }
            assert_eq!(click(&mut osd, outside), Route::Desktop);
            assert_eq!(osd.route(&typing), Route::Desktop);
        }
    }

    #[test]
    fn first_portrait_frame_has_the_new_displays_controls() {
        let mut osd = osd();
        osd.set_picture(PictureSize { width: 3136, height: 1312 });
        osd.show(0, PictureSize { width: 1080, height: 1920 });
        let portrait = (1080.0, 1920.0);
        let tab = osd.notes_tab(portrait).unwrap();
        assert!(osd.draw_notes().iter().any(|item| matches!(item,
            OverlayDrawable::Label { at, text, .. } if text == "K Notes" && tab.contains((at.x, at.y))
        )));
        assert_eq!(click(&mut osd, middle(tab)), Route::Handled);
        assert_eq!(osd.page, Page::Notes);
    }

    #[test]
    fn the_menu_switches_displays() {
        let mut osd = osd();
        assert_eq!(click(&mut osd, (500.0, 500.0)), Route::Desktop);
        let button = osd.button(PICTURE);
        assert_eq!(click(&mut osd, button), Route::Handled);
        let row = middle(osd.row(PICTURE, 2));
        assert_eq!(click(&mut osd, row), Route::Switch(2));
        osd.show(2, PictureSize { width: 1920, height: 1080 });
        assert_eq!(osd.route(&CommandBody::empty(CommandKind::Click)), Route::Refused("view_changed"));
        assert_eq!(click(&mut osd, (500.0, 500.0)), Route::Desktop);
    }

    #[test]
    fn the_hint_names_focus_on_an_unseen_display_and_leads_there() {
        let mut osd = osd();
        osd.set_focus(Some((1, "code.exe".into())));
        assert!(osd.hint(PICTURE).is_none());
        osd.set_focus(Some((2, "firefox.exe".into())));
        let (area, _, text) = osd.hint(PICTURE).unwrap();
        assert_eq!(text, "Focus: firefox.exe on Display 3");
        assert_eq!(click(&mut osd, middle(area)), Route::Switch(2));
        osd.show(2, PictureSize { width: 1920, height: 1080 });
        assert!(osd.hint(PICTURE).is_none());
    }

    #[test]
    fn answer_accepts_multiple_chunks_up_to_the_event_budget() {
        let mut osd = osd();
        osd.page = Page::Answer;
        let part = "a".repeat(MAX_EVENT_BYTES / 2);
        let command = CommandBody { text: Some(part.clone()), ..CommandBody::empty(CommandKind::Text) };
        assert_eq!(osd.route(&command), Route::Handled);
        assert_eq!(osd.route(&command), Route::Handled);
        assert_eq!(osd.route(&command), Route::Refused("answer_too_long"));
        assert_eq!(osd.finish(), Route::Finish(part.repeat(2)));
    }

    #[test]
    fn the_answer_page_takes_typing_and_finishes() {
        let mut osd = osd();
        let text = CommandBody { text: Some("4827".into()), ..CommandBody::empty(CommandKind::Text) };
        assert_eq!(osd.route(&text), Route::Desktop);
        let button = osd.button(PICTURE);
        click(&mut osd, button);
        let finish = middle(osd.row(PICTURE, 3));
        click(&mut osd, finish);
        let send = middle(osd.send(PICTURE));
        assert_eq!(click(&mut osd, send), Route::Refused("empty_answer"));
        assert_eq!(osd.route(&text), Route::Handled);
        assert_eq!(click(&mut osd, send), Route::Finish("4827".into()));
        assert_eq!(osd.route(&text), Route::Desktop);
    }

    #[test]
    fn a_press_moves_and_release_drag_the_button_without_opening_the_menu() {
        let mut osd = osd();
        let button = osd.button(PICTURE);
        osd.route(&at(CommandKind::Move, button));
        assert_eq!(osd.route(&CommandBody::empty(CommandKind::Drag)), Route::Handled);
        for point in [(1500.0, 600.0), (1000.0, 800.0)] {
            osd.route(&at(CommandKind::Move, point));
        }
        assert_eq!(osd.route(&CommandBody::empty(CommandKind::Release)), Route::Desktop);
        let (x, y) = osd.button(PICTURE);
        assert!((x - 1000.0).abs() < 0.01 && (y - 800.0).abs() < 0.01);
        assert_eq!(osd.page, Page::Closed);
    }
}
