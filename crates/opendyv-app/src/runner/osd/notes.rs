use super::*;

const MAX_NOTES: usize = 16;
const MAX_BYTES: usize = 8192;
const LINE: f64 = 27.0;

#[derive(Default, Clone, PartialEq)]
struct Note {
    text: String,
    completed: bool,
}

#[derive(Default)]
pub(super) struct Notebook {
    pub(super) redactor: TokenRedactor,
    pub(super) policy: Option<PrivacyPolicyHandle>,
    entries: Vec<Note>,
    index: usize,
    draft: Note,
    scroll: usize,
    selected: bool,
}

pub(super) fn panel(picture: Point, (bx, by): Point) -> Area {
    let width = (picture.0 - 2.0 * MARGIN).clamp(1.0, 780.0);
    let height = (picture.1 - 2.0 * MARGIN).clamp(1.0, 540.0);
    let left = if bx >= picture.0 / 2.0 { bx - RADIUS - MARGIN - width } else { bx + RADIUS + MARGIN };
    Area {
        x: left.clamp(MARGIN, (picture.0 - width - MARGIN).max(MARGIN)),
        y: (by - height / 2.0).clamp(MARGIN, (picture.1 - height - MARGIN).max(MARGIN)),
        w: width,
        h: height,
    }
}

pub(super) fn control(area: Area, index: usize) -> Area {
    let width = (area.w - 4.0 * MARGIN) / 3.0;
    Area {
        x: area.x + MARGIN + (index % 3) as f64 * (width + MARGIN),
        y: if index < 3 { area.y + HEADER } else { area.y + area.h - ROW - MARGIN },
        w: width,
        h: ROW,
    }
}

impl Notebook {
    fn sensitive(&self, text: &str) -> bool {
        self.redactor.written(text, MAX_BYTES) != text
            || self.policy.as_ref().is_some_and(|policy| {
                let state = policy.load();
                let policy = state.policy();
                policy.shields.redact_secret_patterns && policy.secret_patterns.contains_secret(text)
            })
    }

    pub(super) fn snapshot(&self) -> TaskNotes {
        let export = |note: &Note| {
            if note.text.trim().is_empty() || self.sensitive(&note.text) {
                return None;
            }
            let (title, content) = note.text.split_once('\n').unwrap_or((&note.text, ""));
            Some(TaskNote { title: title.trim().into(), content: content.into(), completed: note.completed })
        };
        TaskNotes {
            notes: self.entries.iter().filter_map(export).collect(),
            note_draft: if self.dirty() { export(&self.draft) } else { None },
        }
    }

    pub(super) fn count(&self) -> usize {
        self.entries.len()
    }

    fn dirty(&self) -> bool {
        self.entries.get(self.index).map_or_else(|| self.draft != Note::default(), |saved| *saved != self.draft)
    }

    fn first_visible(&self) -> usize {
        self.index.saturating_sub(2)
    }

    pub(super) fn open(&mut self, tab: Area, at: Point) {
        let row = (at.1 - tab.y - ROW) / LINE;
        if row >= 0.0 && !self.dirty() {
            let index = self.first_visible() + row as usize;
            if index < self.entries.len() {
                self.select(index);
            }
        }
    }

    pub(super) fn draw_tab(&self, tab: Area, art: &mut Vec<OverlayDrawable>) {
        fill(art, tab, "#0f766e");
        let label = if self.dirty() { "K Notes *" } else { "K Notes" };
        text(art, tab.x + 10.0, tab.y + 13.0, label.into());
        let rows = ((tab.h - ROW) / LINE) as usize;
        for (index, note) in self.entries.iter().skip(self.first_visible()).take(rows).enumerate() {
            let title: String = if self.sensitive(&note.text) {
                "[redacted]".into()
            } else {
                note.text.lines().next().unwrap_or_default().chars().take(10).collect()
            };
            let status = if note.completed { "[x]" } else { "[ ]" };
            text(art, tab.x + 10.0, tab.y + ROW + index as f64 * LINE, format!("{status} {title}"));
        }
    }

    pub(super) fn tab_height(&self, space: f64) -> f64 {
        let rows = ((space - ROW) / LINE) as usize;
        ROW + LINE * rows.min(3).min(self.entries.len()) as f64
    }

    fn select(&mut self, index: usize) {
        self.index = index;
        self.draft = self.entries.get(index).cloned().unwrap_or_default();
        self.selected = false;
        self.scroll = 0;
    }

    fn save(&mut self) -> Route {
        if self.draft.text.trim().is_empty() {
            return Route::Refused("empty_note");
        }
        if self.index == self.entries.len() {
            self.entries.push(self.draft.clone());
        } else {
            self.entries[self.index].clone_from(&self.draft);
        }
        self.select(self.index);
        Route::Handled
    }

    pub(super) fn click(&mut self, area: Area, at: Point, page: &mut Page) -> Route {
        let Some(index) = (0..6).find(|&index| control(area, index).contains(at)) else {
            self.selected = false;
            return Route::Handled;
        };
        match index {
            0..=2 => {
                if self.dirty() {
                    return Route::Refused("save_or_cancel_note");
                }
                let next = match index {
                    0 => self.index.saturating_sub(1),
                    1 => (self.index + 1).min(self.entries.len().saturating_sub(1)),
                    _ if self.entries.len() == MAX_NOTES => return Route::Refused("notes_full"),
                    _ => self.entries.len(),
                };
                self.select(next);
            }
            3 => self.draft.completed = !self.draft.completed,
            4 => {
                self.select(self.index.min(self.entries.len().saturating_sub(1)));
                *page = Page::Closed;
            }
            _ => {
                let result = self.save();
                if result == Route::Handled {
                    *page = Page::Closed;
                }
                return result;
            }
        }
        Route::Handled
    }

    pub(super) fn input(&mut self, cmd: &CommandBody, page: &mut Page, area: Area) -> Route {
        let key = cmd.key.as_deref().or(cmd.character.as_deref()).unwrap_or_default().to_ascii_lowercase();
        let insert = match cmd.kind {
            CommandKind::Text => cmd.text.as_deref().unwrap_or_default(),
            CommandKind::Press if matches!(key.as_str(), "enter" | "return") => "\n",
            CommandKind::Press if key == "backspace" => "",
            CommandKind::Press if matches!(key.as_str(), "escape" | "esc") => {
                *page = Page::Closed;
                self.selected = false;
                return Route::Handled;
            }
            CommandKind::Hotkey if cmd.name.as_deref().is_some_and(|name| name.eq_ignore_ascii_case("ctrl+a")) => {
                self.selected = true;
                return Route::Handled;
            }
            CommandKind::Scroll => {
                let delta = cmd.dy.unwrap_or_default();
                let (_, _, lines, rows) = self.layout(area);
                let last = lines.len().saturating_sub(rows);
                self.scroll = self.scroll.min(last);
                if delta < 0.0 {
                    self.scroll = self.scroll.saturating_sub(3);
                } else if delta > 0.0 {
                    self.scroll = (self.scroll + 3).min(last);
                }
                return Route::Handled;
            }
            _ => return Route::Refused("unsupported_key"),
        };
        let mut updated = if self.selected { String::new() } else { self.draft.text.clone() };
        if cmd.kind == CommandKind::Press && key == "backspace" {
            updated.pop();
        }
        if updated.len() + insert.len() > MAX_BYTES {
            return Route::Refused("note_too_long");
        }
        updated.push_str(&insert.replace("\r\n", "\n"));
        if self.sensitive(&updated) {
            return Route::Refused("sensitive_note");
        }
        self.selected = false;
        self.draft.text = updated;
        self.scroll = usize::MAX;
        Route::Handled
    }

    pub(super) fn draw(&self, area: Area, art: &mut Vec<OverlayDrawable>) {
        fill(art, area, "#0f172a");
        let total = self.entries.len().max(self.index + 1);
        let hint = if self.dirty() { "Save or Cancel" } else { "First line = title" };
        let header = format!("K Notes   {}/{}   {hint}", self.index + 1, total);
        text(art, area.x + 14.0, area.y + 10.0, header);
        let status = if self.draft.completed { "[x] Done" } else { "[ ] Done" };
        for (index, label) in ["Previous", "Next", "New note", status, "Cancel", "Save"].iter().enumerate() {
            let button = control(area, index);
            fill(art, button, if index == 5 { "#0f766e" } else { "#334155" });
            text(art, button.x + 10.0, button.y + 13.0, (*label).into());
        }
        let (body, start, lines, rows) = self.layout(area);
        fill(art, body, if self.selected { "#1d4ed8" } else { "#000000" });
        if self.sensitive(&self.draft.text) {
            text(art, body.x + 10.0, body.y + 6.0, "[redacted]".into());
            return;
        }
        if lines.len() > rows && area.w >= 540.0 {
            let range = format!("{}-{}/{}", start + 1, start + rows, lines.len());
            text(art, area.x + area.w - 170.0, area.y + 10.0, range);
        }
        for (index, line) in lines.into_iter().skip(start).take(rows).enumerate() {
            text(art, body.x + 10.0, body.y + 6.0 + index as f64 * LINE, line);
        }
    }

    fn layout(&self, area: Area) -> (Area, usize, Vec<String>, usize) {
        let top = area.y + HEADER + ROW + MARGIN;
        let height = control(area, 3).y - top - MARGIN;
        let body = Area { x: area.x + MARGIN, y: top, w: area.w - MARGIN * 2.0, h: height };
        let rows = ((height - 12.0) / LINE) as usize;
        let mut lines = vec![String::new()];
        let mut width = 0.0;
        for ch in self.draft.text.chars().chain(['|']) {
            let advance = if ch.is_ascii() { 12.0 } else { 22.0 };
            if ch == '\n' || width + advance > body.w - 20.0 {
                lines.push(String::new());
                width = 0.0;
            }
            if !ch.is_control() {
                lines.last_mut().unwrap().push(ch);
                width += advance;
            }
        }
        let start = self.scroll.min(lines.len().saturating_sub(rows));
        (body, start, lines, rows)
    }
}
