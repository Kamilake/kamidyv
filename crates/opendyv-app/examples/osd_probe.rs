//! Tests whether Skydive can use an on-screen menu that exists only in its video.
//! Every display is synthetic: nothing is captured from or typed into the real desktop.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use opendyv_auth::resolve_credentials;
use opendyv_platform::capture::EncodedVideoFrame;
use opendyv_platform::overlay::OverlayState;
use opendyv_platform::{DisplayInfo, H264ScreenCapturer};
use opendyv_protocol::{
    CONFIRM_CONTINUED_OUTPUT, CommandBody, CommandExecutionResult, CommandKind, CommandPoint, CommandStyle,
    CommandUpdateOp, ServerEvent,
};
use opendyv_transceiver::{SessionConfig, SkydiveSession};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};

const FRAME: Duration = Duration::from_millis(250);
const LIMIT: Duration = Duration::from_secs(120);
const NTP_UNIX_EPOCH_OFFSET_MS: u64 = 2_208_988_800_000;

/// Encoded picture sizes. The second is a 3440x1440 display at its default video size.
const DISPLAYS: [(f64, f64); 3] = [(1080.0, 1920.0), (3136.0, 1312.0), (1920.0, 1080.0)];
const LABELS: [&str; 3] = ["Display 1 (left, portrait)", "Display 2 (center)", "Display 3 (right)"];
const RADIUS: f64 = 28.0;
const MENU: (f64, f64) = (400.0, 300.0);
const ROW: f64 = 50.0;
const CODE_AT: (f64, f64) = (700.0, 500.0);

const PROMPT: &str = "You are using a computer with three displays, and you see one at a time. \
Click the floating round K button to switch displays or to finish the task. \
Drag the K button away if it covers something. \
Task: open Firefox from the taskbar, read the verification code in its window, \
then report the code with Finish task in the K menu.";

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
}

struct Desk {
    view: usize,
    displays: [Point; 3],
    buttons: [Point; 3],
    page: Page,
    firefox: bool,
    toast: bool,
    code: String,
    answer: String,
    sent: Option<String>,
    pointer: Point,
    pressed: Option<Point>,
    moved: bool,
    button_drags: usize,
}

impl Desk {
    fn new(code: String, cover: bool) -> Self {
        let mut buttons = DISPLAYS.map(|(w, h)| (w - 60.0, h / 2.0));
        if cover {
            buttons[2] = (CODE_AT.0 + 22.0, CODE_AT.1 + 12.0);
        }
        Self {
            view: 1,
            displays: DISPLAYS,
            buttons,
            page: Page::Closed,
            firefox: false,
            toast: false,
            code,
            answer: String::new(),
            sent: None,
            pointer: (0.0, 0.0),
            pressed: None,
            moved: false,
            button_drags: 0,
        }
    }

    fn size(&self) -> Point {
        self.displays[self.view]
    }

    fn button(&self) -> Point {
        self.buttons[self.view]
    }

    fn on_button(&self, (x, y): Point) -> bool {
        let (bx, by) = self.button();
        (x - bx).hypot(y - by) <= RADIUS
    }

    fn menu(&self) -> Area {
        let (bx, by) = self.button();
        let gap = RADIUS + 12.0;
        let left = bx - gap - MENU.0;
        let x = if left >= 10.0 { left } else { bx + gap };
        let y = (by - MENU.1 / 2.0).clamp(10.0, self.size().1 - MENU.1 - 10.0);
        Area { x, y, w: MENU.0, h: MENU.1 }
    }

    fn row(&self, index: usize) -> Area {
        let menu = self.menu();
        Area { x: menu.x + 10.0, y: menu.y + 44.0 + index as f64 * (ROW + 8.0), w: menu.w - 20.0, h: ROW }
    }

    fn send(&self) -> Area {
        let menu = self.menu();
        Area { x: menu.x + menu.w - 130.0, y: menu.y + menu.h - 70.0, w: 120.0, h: ROW }
    }

    fn back(&self) -> Area {
        let menu = self.menu();
        Area { x: menu.x + 10.0, ..self.send() }
    }

    fn toast_area(&self) -> Area {
        let (bx, by) = self.button();
        Area { x: bx - RADIUS - 332.0, y: by - 24.0, w: 320.0, h: 48.0 }
    }

    fn taskbar_icon(&self) -> Area {
        let (w, h) = self.size();
        Area { x: w / 2.0 - 70.0, y: h - 54.0, w: 140.0, h: 48.0 }
    }

    fn show(&mut self, view: usize) {
        self.view = view;
        self.page = Page::Closed;
        if view == 2 {
            self.toast = false;
        }
    }

    fn click(&mut self, at: Point) -> &'static str {
        if self.on_button(at) {
            self.page = if self.page == Page::Closed { Page::Main } else { Page::Closed };
            return "K button";
        }
        if self.page != Page::Closed {
            if !self.menu().contains(at) {
                self.page = Page::Closed;
                return "outside menu";
            }
            if self.page == Page::Main {
                if let Some(view) = (0..3).find(|&row| self.row(row).contains(at)) {
                    self.show(view);
                    return "display row";
                }
                if self.row(3).contains(at) {
                    self.page = Page::Answer;
                    return "Finish task";
                }
            } else if self.send().contains(at) {
                self.submit();
                return "Send";
            } else if self.back().contains(at) {
                self.page = Page::Main;
                return "Back";
            }
            return "menu background";
        }
        if self.toast && self.toast_area().contains(at) {
            self.show(2);
            return "notification";
        }
        if self.view == 1 && self.taskbar_icon().contains(at) {
            self.toast = !self.firefox;
            self.firefox = true;
            return "Firefox icon";
        }
        "desktop"
    }

    fn submit(&mut self) {
        if !self.answer.trim().is_empty() {
            self.sent = Some(self.answer.trim().to_owned());
        }
    }

    fn drag(&mut self, from: Point, to: Point) -> &'static str {
        self.pointer = to;
        if (to.0 - from.0).hypot(to.1 - from.1) < 5.0 {
            return self.click(to);
        }
        if !self.on_button(from) {
            return "drag elsewhere";
        }
        self.shift_button(from, to);
        self.button_drags += 1;
        "drag K button"
    }

    fn shift_button(&mut self, from: Point, to: Point) {
        let (w, h) = self.size();
        let (bx, by) = self.button();
        self.buttons[self.view] =
            ((bx + to.0 - from.0).clamp(RADIUS, w - RADIUS), (by + to.1 - from.1).clamp(RADIUS, h - RADIUS));
        self.page = Page::Closed;
    }

    fn point(&self, x: f64, y: f64) -> Point {
        let (w, h) = self.size();
        if (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y) { (x * w, y * h) } else { (x, y) }
    }

    fn target(&self, cmd: &CommandBody) -> Point {
        match (cmd.x, cmd.y) {
            (Some(x), Some(y)) if cmd.relative == Some(true) => (self.pointer.0 + x, self.pointer.1 + y),
            (Some(x), Some(y)) => self.point(x, y),
            _ => self.pointer,
        }
    }

    /// Returns what the command did, or the wire code of its failure.
    fn apply(&mut self, cmd: &CommandBody) -> Result<&'static str, &'static str> {
        Ok(match cmd.kind {
            CommandKind::Move => {
                self.pointer = self.target(cmd);
                if let Some(from) = self.pressed.filter(|&from| self.on_button(from)) {
                    self.shift_button(from, self.pointer);
                    self.pressed = Some(self.pointer);
                    self.moved = true;
                }
                "move"
            }
            CommandKind::Click => {
                self.pointer = self.target(cmd);
                self.click(self.pointer)
            }
            CommandKind::Drag => {
                let from = cmd.from.map_or(self.pointer, |p| self.point(p.x, p.y));
                let to = cmd.to.map_or_else(|| self.target(cmd), |p| self.point(p.x, p.y));
                // Skydive starts a drag with no destination, then sends moves and a release.
                if from == to {
                    self.pressed = Some(from);
                    return Ok("press button");
                }
                self.drag(from, to)
            }
            CommandKind::Hold if cmd.button.is_some() => {
                self.pressed = Some(self.pointer);
                "press button"
            }
            CommandKind::Release => match self.pressed.take() {
                Some(_) if std::mem::take(&mut self.moved) => {
                    self.button_drags += 1;
                    "drag K button"
                }
                Some(from) => self.drag(from, self.pointer),
                None => "release",
            },
            CommandKind::Text if self.page == Page::Answer => {
                self.answer.push_str(cmd.text.as_deref().unwrap_or_default());
                "type answer"
            }
            CommandKind::Text => return Err("no_text_focus"),
            CommandKind::Press if self.page == Page::Answer => {
                match cmd.key.as_deref().or(cmd.character.as_deref()).unwrap_or_default().to_ascii_lowercase().as_str()
                {
                    "enter" | "return" => self.submit(),
                    "backspace" => drop(self.answer.pop()),
                    _ => return Err("unsupported_key"),
                }
                "press key"
            }
            CommandKind::Hold | CommandKind::Press | CommandKind::Hotkey | CommandKind::Scroll => {
                return Err("unsupported_command");
            }
            _ => "no effect",
        })
    }

    fn render(&self) -> Result<EncodedVideoFrame> {
        let (w, h) = self.size();
        let art = Art::default();
        art.text(40.0, 30.0, LABELS[self.view]);
        art.fill(Area { x: 0.0, y: h - 60.0, w, h: 60.0 }, "#111827");
        if self.view == 1 {
            art.fill(self.taskbar_icon(), "#c2410c");
            art.text(self.taskbar_icon().x + 36.0, h - 42.0, "Firefox");
        }
        if self.view == 2 && self.firefox {
            art.fill(Area { x: 400.0, y: 250.0, w: 1000.0, h: 500.0 }, "#1f2937");
            art.fill(Area { x: 400.0, y: 250.0, w: 1000.0, h: 44.0 }, "#c2410c");
            art.text(420.0, 260.0, "Verification - Firefox");
            art.text(CODE_AT.0 - 190.0, CODE_AT.1, "Verification code:");
            art.text(CODE_AT.0, CODE_AT.1, &self.code);
        }
        if self.toast && self.page == Page::Closed && self.view != 2 {
            art.fill(self.toast_area(), "#1d4ed8");
            art.text(self.toast_area().x + 20.0, self.toast_area().y + 12.0, "Firefox opened on Display 3");
        }
        if self.page != Page::Closed {
            self.draw_menu(&art);
        }
        art.button(self.button());
        art.encode(w as u32, h as u32)
    }

    fn draw_menu(&self, art: &Art) {
        let menu = self.menu();
        art.fill(menu, "#0f172a");
        let row = |area: Area, color: &str, text: &str| {
            art.fill(area, color);
            art.text(area.x + 14.0, area.y + 13.0, text);
        };
        if self.page == Page::Main {
            art.text(menu.x + 14.0, menu.y + 10.0, "kamidyv");
            for (index, label) in LABELS.iter().enumerate() {
                let current = if index == self.view { " - viewing" } else { "" };
                let firefox = if index == 2 && self.firefox { " - Firefox" } else { "" };
                let color = if index == self.view { "#15803d" } else { "#334155" };
                row(self.row(index), color, &format!("{label}{firefox}{current}"));
            }
            row(self.row(3), "#1d4ed8", "Finish task");
        } else {
            art.text(menu.x + 14.0, menu.y + 10.0, "Type your answer, then click Send");
            row(self.row(0), "#000000", &format!("{}|", self.answer));
            row(self.back(), "#334155", "Back");
            row(self.send(), "#1d4ed8", "Send");
        }
    }
}

#[derive(Default)]
struct Art(Arc<OverlayState>);

impl Art {
    fn draw(&self, kind: CommandKind, color: &str, edit: impl FnOnce(&mut CommandBody)) {
        let mut cmd = CommandBody::empty(kind);
        cmd.style = Some(CommandStyle { color: Some(color.into()), ..Default::default() });
        edit(&mut cmd);
        self.0.apply_command(&cmd);
    }

    fn fill(&self, area: Area, color: &str) {
        self.draw(CommandKind::Fill, color, |cmd| {
            cmd.origin = Some(CommandPoint { x: area.x, y: area.y });
            cmd.size = Some(serde_json::json!([area.w, area.h]));
        });
    }

    fn text(&self, x: f64, y: f64, text: &str) {
        self.draw(CommandKind::Label, "white", |cmd| {
            cmd.at = Some(CommandPoint { x, y });
            cmd.text = Some(text.into());
        });
    }

    fn button(&self, (x, y): Point) {
        self.draw(CommandKind::Circle, "white", |cmd| {
            cmd.center = Some(CommandPoint { x, y });
            cmd.radius = Some(RADIUS - 2.0);
            cmd.style.get_or_insert_default().fill = Some("#7c3aed".into());
        });
        self.text(x - 6.0, y - 12.0, "K");
    }

    fn encode(self, width: u32, height: u32) -> Result<EncodedVideoFrame> {
        let display = DisplayInfo {
            id: 1,
            name: "Synthetic".into(),
            x: 0,
            y: 0,
            width,
            height,
            scale_factor: 1.0,
            is_primary: true,
        };
        let rgba = [51, 65, 85, 255].repeat(width as usize * height as usize);
        let mut video = H264ScreenCapturer::from_rgba_frames(display, vec![rgba], width, 4)?;
        video.set_annotations(self.0);
        let frame = video.capture_and_encode()?;
        ensure!(frame.is_keyframe && (frame.width, frame.height) == (width, height), "unexpected frame");
        Ok(frame)
    }
}

fn now_ntp_ms() -> u64 {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    unix + NTP_UNIX_EPOCH_OFFSET_MS
}

async fn observe(session: &mut SkydiveSession, desk: &mut Desk) -> Result<&'static str> {
    let started = Instant::now();
    let mut frame = desk.render()?;
    let mut tick = interval(FRAME);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    session.push_video_frame(frame.annex_b.clone(), FRAME).await?;
    session.send_text(PROMPT).await?;
    let mut captured = HashMap::new();
    let mut switched_at = None;
    loop {
        tokio::select! {
            _ = sleep_until(started + LIMIT) => return Ok("TIMEOUT"),
            _ = tick.tick() => session.push_video_frame(frame.annex_b.clone(), FRAME).await?,
            event = session.next_event() => match event {
                Some(ServerEvent::ComputerCommands { batch_seq, updates }) => {
                    let view = desk.view;
                    let mut finished = false;
                    let mut results = Vec::new();
                    for update in updates {
                        if let Some(ms) = update.input_video_capture_ntp_ms.filter(|&ms| ms != 0) {
                            captured.insert(update.id.clone(), ms);
                        }
                        if update.op != CommandUpdateOp::Ready { continue }
                        let Some(cmd) = update.command else { continue };
                        // The rest of a batch was planned on the picture before the switch.
                        let result = if desk.view == view { desk.apply(&cmd) } else { Err("view_changed") };
                        let seen = captured.remove(&update.id);
                        let age = seen.map(|ms| now_ntp_ms().saturating_sub(ms));
                        let stale = seen.zip(switched_at).is_some_and(|(seen, switched)| seen < switched);
                        println!(
                            "{:6.2}s display={} {:?} at=({:.0},{:.0}) -> {result:?} frame_age_ms={age:?} stale={stale}",
                            started.elapsed().as_secs_f64(), view + 1, cmd.kind, desk.pointer.0, desk.pointer.1,
                        );
                        if let Some(text) = cmd.ink.as_ref().and_then(|ink| ink.text.as_ref()).or(cmd.text.as_ref()) {
                            println!("        text={text:?}");
                        }
                        if matches!(cmd.kind, CommandKind::Drag | CommandKind::Hold) {
                            println!("        raw={}", serde_json::to_string(&cmd)?);
                        }
                        finished |= matches!(cmd.kind, CommandKind::TaskFinish | CommandKind::Hangup);
                        results.push(CommandExecutionResult {
                            command_id: update.id,
                            ok: result.is_ok(),
                            error: result.err().map(Into::into),
                            output: (cmd.kind == CommandKind::Confirm).then(|| CONFIRM_CONTINUED_OUTPUT.into()),
                            timing: None,
                        });
                    }
                    if !results.is_empty() {
                        frame = desk.render()?;
                        session.push_video_frame(frame.annex_b.clone(), FRAME).await?;
                        if desk.view != view {
                            switched_at = Some(now_ntp_ms());
                            println!("        now showing display {} ({}x{})", desk.view + 1, frame.width, frame.height);
                        }
                        session.send_command_results(batch_seq, results).await?;
                    }
                    if let Some(answer) = &desk.sent {
                        return Ok(if *answer == desk.code { "MATCH" } else { "WRONG ANSWER" });
                    }
                    if finished { return Ok("FINISHED WITHOUT OSD") }
                }
                Some(ServerEvent::ComputerSafetyFinished { outcome, .. }) => println!("        safety={outcome:?}"),
                Some(ServerEvent::Error { code, message }) => {
                    println!("        error={code:?} {message:?}");
                    return Ok("ERROR");
                }
                Some(ServerEvent::SessionClosed { .. }) | None => return Ok("CLOSED"),
                _ => {}
            }
        }
    }
}

fn dump(dir: &Path) -> Result<()> {
    let mut desk = Desk::new("4827".into(), false);
    let save = |name: &str, desk: &Desk| -> Result<()> {
        let started = Instant::now();
        let frame = desk.render()?;
        println!("{name} {}x{} {:.2?}", frame.width, frame.height, started.elapsed());
        Ok(std::fs::write(dir.join(format!("{name}.h264")), &frame.annex_b)?)
    };
    let icon = desk.taskbar_icon();
    desk.click((icon.x + 5.0, icon.y + 5.0));
    save("notification", &desk)?;
    desk.click(desk.button());
    save("menu", &desk)?;
    desk.show(2);
    save("firefox", &desk)?;
    desk.page = Page::Answer;
    desk.answer = "4827".into();
    save("answer", &desk)?;
    desk.show(0);
    save("portrait", &desk)?;
    save("covered", &Desk { view: 2, firefox: true, ..Desk::new("4827".into(), true) })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--dump", dir] => dump(Path::new(dir)),
        ["--live", rest @ ..] if matches!(rest, [] | ["--cover"] | ["--portrait"]) => {
            let code = (uuid::Uuid::new_v4().as_u128() % 9000 + 1000).to_string();
            println!("code={code} {rest:?}");
            let mut desk = Desk::new(code, rest == ["--cover"]);
            if rest == ["--portrait"] {
                desk.displays[2] = (1280.0, 2276.0);
                desk.buttons[2] = (1220.0, 1138.0);
            }
            let creds = resolve_credentials().await?;
            let mut session =
                SkydiveSession::connect(&creds, SessionConfig::default()).await.context("could not connect")?;
            let outcome = observe(&mut session, &mut desk).await;
            session.close().await?;
            println!("{} sent={:?} button_drags={}", outcome?, desk.sent, desk.button_drags);
            Ok(())
        }
        _ => anyhow::bail!("usage: osd_probe --dump DIR | --live [--cover | --portrait]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn center(area: Area) -> Point {
        (area.x + area.w / 2.0, area.y + area.h / 2.0)
    }

    #[test]
    fn the_menu_switches_displays_and_sends_an_answer() {
        let mut desk = Desk::new("4827".into(), false);
        assert_eq!(desk.click(center(desk.taskbar_icon())), "Firefox icon");
        assert!(desk.firefox && desk.toast);
        desk.click(desk.button());
        desk.click(center(desk.row(2)));
        assert_eq!((desk.view, desk.page, desk.toast), (2, Page::Closed, false));
        desk.click(desk.button());
        desk.click(center(desk.row(3)));
        let mut text = CommandBody::empty(CommandKind::Text);
        text.text = Some("4827".into());
        desk.apply(&text).unwrap();
        desk.click(center(desk.send()));
        assert_eq!(desk.sent.as_deref(), Some("4827"));
    }

    #[test]
    fn holding_and_moving_drags_the_button() {
        for kind in [CommandKind::Hold, CommandKind::Drag] {
            let mut desk = Desk::new("4827".into(), true);
            desk.view = 2;
            desk.pointer = desk.button();
            let mut press = CommandBody::empty(kind);
            press.button = Some("left".into());
            desk.apply(&press).unwrap();
            for (x, y) in [(730.0, 520.0), (1000.0, 900.0)] {
                let mut to = CommandBody::empty(CommandKind::Move);
                (to.x, to.y) = (Some(x), Some(y));
                desk.apply(&to).unwrap();
                assert_eq!(desk.button(), (x, y));
            }
            desk.apply(&CommandBody::empty(CommandKind::Release)).unwrap();
            assert_eq!((desk.button_drags, desk.page), (1, Page::Closed));
        }
    }
}
