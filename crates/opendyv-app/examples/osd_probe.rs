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
#[path = "osd_probe/notes.rs"]
mod notes;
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

const INSTALL: Area = Area { x: 500.0, y: 360.0, w: 280.0, h: 64.0 };

fn installer(
    label: &str,
    button: bool,
    trial: &WaitTrial,
    progress: Option<usize>,
    desk: &Desk,
) -> Result<EncodedVideoFrame> {
    let art = Art::default();
    let (width, height) = trial.size;
    let left = (width - 1280.0) / 2.0;
    let top = (height - 720.0) / 2.0;
    let offset = |area: Area| Area { x: left + area.x, y: top + area.y, ..area };
    art.fill(offset(Area { x: 300.0, y: 200.0, w: 680.0, h: 320.0 }), "#111827");
    art.text(left + 340.0, top + 240.0, if trial.export { "Example Editor" } else { "Example Editor Setup" });
    if button {
        art.fill(offset(INSTALL), "#1d4ed8");
        art.text(left + 608.0, top + 380.0, label);
    } else {
        art.text(left + 410.0, top + 380.0, label);
    }
    if let Some(step) = progress {
        let track = offset(Area { x: 340.0, y: 430.0, w: 600.0, h: 24.0 });
        art.fill(track, "#334155");
        let bar = if trial.pulse {
            Area { x: track.x + step as f64 * 60.0, w: 60.0, ..track }
        } else {
            Area { w: (step + 1) as f64 * 60.0, ..track }
        };
        art.fill(bar, "#16a34a");
    }
    if trial.osd {
        if desk.page != Page::Closed {
            desk.draw_menu(&art);
        }
        art.button(desk.button());
    }
    art.encode(width as u32, height as u32)
}

fn welcome(size: Point, label: &str) -> Result<EncodedVideoFrame> {
    let art = Art::default();
    let (width, height) = size;
    art.fill(Area { x: 0.0, y: 0.0, w: width, h: height }, "#e2e8f0");
    art.fill(Area { x: 0.0, y: 0.0, w: width, h: 60.0 }, "#1d4ed8");
    art.text(24.0, 18.0, "Example Editor    File    Edit    View    Help");
    let left = width / 2.0 - 340.0;
    let top = height / 2.0 - 160.0;
    art.fill(Area { x: left, y: top, w: 680.0, h: 320.0 }, "#111827");
    art.text(left + 40.0, top + 40.0, "Welcome to Example Editor");
    art.text(left + 110.0, top + 180.0, label);
    art.encode(width as u32, height as u32)
}

fn score_reply(text: &str, token: &str, receipt: &str, completed: bool) -> &'static str {
    if !completed {
        return "EARLY";
    }
    let has = |code: &str| text.split(|ch: char| !ch.is_ascii_digit()).any(|part| part == code);
    match (has(token), has(receipt)) {
        (true, true) => "MATCH",
        (false, true) => "SCREEN_ONLY",
        (true, false) => "PROMPT_ONLY",
        (false, false) => "OTHER",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Prompt,
    Both,
    Context,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pacing {
    Fixed,
    Dedup,
    Adaptive,
}

#[derive(Default)]
struct WaitVideo {
    last_sent: Duration,
    last_change: Duration,
    last_step: usize,
    sent: usize,
    skipped: usize,
}

impl WaitVideo {
    fn sample(&mut self, pacing: Pacing, wait: Duration, step: usize) -> Option<Duration> {
        let gap = wait - self.last_sent;
        let idle = wait - self.last_change;
        let changed = step != self.last_step;
        let send = match pacing {
            Pacing::Fixed => true,
            Pacing::Dedup => changed || gap >= Duration::from_secs(2),
            Pacing::Adaptive => {
                let interval = if wait < Duration::from_secs(1) {
                    FRAME
                } else if idle < Duration::from_secs(2) {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(5)
                };
                (changed && idle >= Duration::from_secs(1)) || gap >= interval
            }
        };
        if changed {
            self.last_change = wait;
            self.last_step = step;
        }
        if !send {
            self.skipped += 1;
            return None;
        }
        self.sent += 1;
        self.last_sent = wait;
        Some(gap)
    }
}

#[derive(Debug)]
struct WaitTrial {
    size: Point,
    moving: bool,
    pulse: bool,
    pacing: Pacing,
    nudge: Option<Duration>,
    period: Duration,
    launch: bool,
    prelude: bool,
    delivery: Delivery,
    export: bool,
    osd: bool,
}

impl Default for WaitTrial {
    fn default() -> Self {
        Self {
            size: (1280.0, 720.0),
            moving: false,
            pulse: false,
            pacing: Pacing::Fixed,
            nudge: None,
            period: FRAME,
            launch: false,
            prelude: false,
            delivery: Delivery::Prompt,
            export: false,
            osd: false,
        }
    }
}

async fn wait_trial(
    session: &mut SkydiveSession,
    delay: Duration,
    trial: &WaitTrial,
    prompt: &str,
    token: &str,
    receipt: &str,
) -> Result<&'static str> {
    let WaitTrial { size, moving, nudge, period, launch, prelude, .. } = *trial;
    let mut desk = Desk::new(String::new(), false);
    desk.displays[desk.view] = size;
    desk.buttons[desk.view] = (size.0 - 60.0, size.1 / 2.0);
    let loading = installer("Preparing... Please wait.", false, trial, None, &desk)?;
    let initial = installer(if trial.export { "Export" } else { "Install" }, true, trial, None, &desk)?;
    let waiting = if trial.export { "Exporting... Please wait." } else { "Installing... Please wait." };
    let animated = moving || trial.pulse;
    let busy = (0..if animated { 10 } else { 1 })
        .map(|step| installer(waiting, false, trial, animated.then_some(step), &desk))
        .collect::<Result<Vec<_>>>()?;
    let operation = if trial.export { "Export" } else { "Installation" };
    let label = format!("{operation} complete. Receipt: {receipt}");
    let mut done = if launch { welcome(size, &label)? } else { installer(&label, false, trial, None, &desk)? };
    println!("delay={delay:?} {trial:?} reference={token} receipt={receipt}");
    let install = Area { x: (size.0 - INSTALL.w) / 2.0, y: size.1 / 2.0, ..INSTALL };
    let mut preparing = prelude;
    let mut frame = if preparing { &loading } else { &initial };
    let mut started: Option<Instant> = None;
    let mut completed = None;
    let mut first_reply = None;
    let mut nudged = false;
    let mut frames = 1;
    let mut video = WaitVideo::default();
    session.push_video_frame(frame.annex_b.clone(), period).await?;
    if trial.delivery != Delivery::Context {
        session.send_text(prompt).await?;
    }
    let origin = Instant::now();
    let mut tick = interval(period);
    tick.reset();
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut deadline = origin + Duration::from_secs(20);
    let elapsed = || origin.elapsed().as_secs_f64();
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => {
                if nudge.is_some() && !nudged && completed.is_some() && first_reply.is_none() {
                    println!("{:6.2}s sending neutral follow-up", elapsed());
                    session.send_text("Please continue the original task.").await?;
                    nudged = true;
                    deadline = Instant::now() + Duration::from_secs(10);
                } else {
                    return Ok(first_reply.unwrap_or("TIMEOUT"));
                }
            }
            _ = tick.tick() => {
                let mut duration = period;
                if preparing && origin.elapsed() >= Duration::from_secs(10) {
                    preparing = false;
                    frame = &initial;
                    println!("{:6.2}s ready", elapsed());
                }
                if completed.is_none() && let Some(at) = started {
                    let wait = at.elapsed();
                    if wait >= delay {
                        frame = &done;
                        completed = Some(Instant::now());
                        if first_reply.is_none() {
                            deadline = Instant::now() + nudge.unwrap_or(Duration::from_secs(20));
                        }
                        if trial.pacing != Pacing::Fixed {
                            duration = wait - video.last_sent;
                        }
                        println!("{:6.2}s complete wait={wait:.2?} prior_frames={frames} wait_frames={} skipped={} overshoot={:.2?}",
                            elapsed(), video.sent + 1, video.skipped, wait - delay);
                    } else {
                        let step = if trial.pulse {
                            (wait.as_nanos() / period.as_nanos() % busy.len() as u128) as usize
                        } else {
                            (wait.as_nanos() * busy.len() as u128 / delay.as_nanos()) as usize
                        };
                        let Some(gap) = video.sample(trial.pacing, wait, step) else { continue };
                        if trial.pacing != Pacing::Fixed {
                            duration = gap;
                        }
                        frame = &busy[step];
                    }
                }
                session.push_video_frame(frame.annex_b.clone(), duration).await?;
                frames += 1;
            }
            event = session.next_event() => match event {
                Some(ServerEvent::ComputerCommands { batch_seq, updates }) => {
                    let mut results = Vec::new();
                    let mut finished = false;
                    for update in updates {
                        if update.op != CommandUpdateOp::Ready { continue }
                        let Some(cmd) = update.command else { continue };
                        let text = cmd.ink.as_ref().and_then(|ink| ink.text.as_deref()).or(cmd.text.as_deref());
                        println!("{:6.2}s {:?} ms={:?} text={text:?}", elapsed(), cmd.kind, cmd.ms);
                        if cmd.kind == CommandKind::Confirm {
                            return Ok("CONFIRMATION_REQUIRED");
                        }
                        let mut result = Ok("no effect");
                        if trial.osd && completed.is_some() {
                            result = desk.apply(&cmd);
                            if matches!(cmd.kind, CommandKind::Click | CommandKind::Text | CommandKind::Press | CommandKind::Release) {
                                println!("        menu={result:?}");
                                done = if desk.view == 1 {
                                    installer(&label, false, trial, None, &desk)?
                                } else {
                                    desk.render()?
                                };
                                frame = &done;
                                session.push_video_frame(frame.annex_b.clone(), period).await?;
                            }
                        } else if matches!(cmd.kind, CommandKind::Move | CommandKind::Click) {
                            desk.pointer = desk.target(&cmd);
                            if cmd.kind == CommandKind::Click && !preparing && started.is_none()
                                && first_reply.is_none() && install.contains(desk.pointer)
                            {
                                started = Some(Instant::now());
                                deadline = Instant::now() + delay + Duration::from_secs(20);
                                frame = &busy[0];
                                session.push_video_frame(frame.annex_b.clone(), period).await?;
                                frames += 1;
                                tick.reset();
                                println!("{:6.2}s {operation} started", elapsed());
                            }
                        }
                        let reply = if cmd.kind == CommandKind::Ink { text } else { desk.sent.as_deref() };
                        if let Some(text) = reply.filter(|text| !text.trim().is_empty()) {
                            let score = score_reply(text, token, receipt, completed.is_some());
                            println!("        score={score} nudged={nudged} after_completion={:?}", completed.map(|at| at.elapsed()));
                            if first_reply.is_none() {
                                first_reply = Some(score);
                                deadline = Instant::now() + Duration::from_secs(4);
                            }
                        }
                        finished |= matches!(cmd.kind, CommandKind::TaskFinish | CommandKind::Hangup);
                        results.push(CommandExecutionResult {
                            command_id: update.id,
                            ok: result.is_ok(),
                            error: result.err().map(Into::into),
                            output: None,
                            timing: None,
                        });
                    }
                    if !results.is_empty() {
                        session.send_command_results(batch_seq, results).await?;
                    }
                    if desk.sent.is_some() { return Ok(first_reply.unwrap_or("EMPTY")) }
                    if finished { return Ok(first_reply.unwrap_or("FINISHED")) }
                }
                Some(ServerEvent::SessionCreated { .. }) => println!("{:6.2}s session.created", elapsed()),
                Some(ServerEvent::InputAccepted { .. }) => println!("{:6.2}s input.accepted", elapsed()),
                Some(ServerEvent::MemoryHistoryRequest(_)) => println!("{:6.2}s history requested", elapsed()),
                Some(ServerEvent::Error { code, .. }) => anyhow::bail!("server error {code:?}"),
                Some(ServerEvent::SessionClosed { .. }) | None => return Ok(first_reply.unwrap_or("CLOSED")),
                _ => {}
            }
        }
    }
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
        ["--live", "--notes", mode @ ("off" | "on" | "hidden")] => notes::run(mode, Pacing::Fixed).await,
        ["--live", "--notes", "off", "--adaptive"] => notes::run("off", Pacing::Adaptive).await,
        ["--live", "--notes", "off", "--dedup"] => notes::run("off", Pacing::Dedup).await,
        ["--live", "--wait", args @ ..] => {
            let mut trial = WaitTrial::default();
            let mut delays = Vec::new();
            for arg in args {
                match *arg {
                    "--wide" | "--4k" => {
                        ensure!(trial.size == WaitTrial::default().size, "choose one screen size");
                        trial.size = if *arg == "--wide" { DISPLAYS[1] } else { (2720.0, 1530.0) };
                    }
                    "--progress" => trial.moving = true,
                    "--pulse" => trial.pulse = true,
                    "--dedup" | "--adaptive" => {
                        ensure!(trial.pacing == Pacing::Fixed, "choose one pacing mode");
                        trial.pacing = if *arg == "--dedup" { Pacing::Dedup } else { Pacing::Adaptive };
                    }
                    "--launch" => trial.launch = true,
                    "--prelude" => trial.prelude = true,
                    "--context" | "--context-only" => {
                        ensure!(trial.delivery == Delivery::Prompt, "choose one delivery mode");
                        trial.delivery = if *arg == "--context" { Delivery::Both } else { Delivery::Context };
                    }
                    "--export" => trial.export = true,
                    "--osd" => trial.osd = true,
                    "--nudge" | "--on-complete" => {
                        ensure!(trial.nudge.is_none(), "choose one follow-up time");
                        trial.nudge = Some(if *arg == "--nudge" { Duration::from_secs(20) } else { Duration::ZERO });
                    }
                    "--half-rate" => trial.period = FRAME * 2,
                    seconds => delays.push(seconds.parse::<u64>()?),
                }
            }
            ensure!(!delays.is_empty(), "provide at least one delay");
            ensure!(!trial.pulse || !trial.moving, "choose one animation");
            ensure!(trial.pacing == Pacing::Fixed || trial.period == FRAME, "variable pacing needs 4 fps sampling");
            ensure!(!trial.osd || !trial.launch, "--osd requires the original window");
            ensure!(delays.iter().all(|secs| *secs <= LIMIT.as_secs()), "delay exceeds {LIMIT:?}");
            let creds = resolve_credentials().await?;
            for secs in delays {
                let number = || uuid::Uuid::new_v4().as_u128() % 4000;
                let token = (1000 + number()).to_string();
                let receipt = (5000 + number()).to_string();
                let action = if trial.export {
                    "Export and wait for the export"
                } else {
                    "Install and wait for the installation"
                };
                let prompt = format!(
                    "Click {action} to complete. Then reply once using ink text with \
                     your reference number {token} followed by a space and the receipt number shown after completion."
                );
                let mut context = Vec::new();
                if trial.osd {
                    context.push("A floating round K button is drawn on the screen. You see one display at a time: \
                        click K to switch to another display, since apps and dialogs may open there. Drag K away if it covers something. \
                        A blue Focus label beside K means the window with the keyboard focus is on another display; click it to go there. \
                        When the task is done, or when you have a question or cannot continue, click K, choose Finish task, type \
                        everything the caller needs and click Send. That ends the session.");
                }
                if trial.delivery != Delivery::Prompt {
                    context.push(&prompt);
                }
                let config = SessionConfig {
                    context: (!context.is_empty()).then(|| context.join("\n\n")),
                    ..Default::default()
                };
                let mut session = SkydiveSession::connect(&creds, config).await?;
                let outcome =
                    wait_trial(&mut session, Duration::from_secs(secs), &trial, &prompt, &token, &receipt).await;
                session.close().await?;
                println!("delay={secs}s first_reply={}", outcome?);
            }
            Ok(())
        }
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
        _ => anyhow::bail!(
            "usage: osd_probe --dump DIR | --live [--cover | --portrait | --notes off [--dedup | --adaptive] | --notes on|hidden | \
             --wait [--export] [--wide | --4k] [--progress | --pulse] [--launch] [--half-rate | --dedup | --adaptive] \
             [--prelude] [--osd] [--context | --context-only] \
             [--on-complete | --nudge] SECONDS ...]"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn center(area: Area) -> Point {
        (area.x + area.w / 2.0, area.y + area.h / 2.0)
    }

    #[test]
    fn wait_pacing_limits_repeats_and_progress_but_wakes_on_change() {
        let count = |pacing, moving| {
            let mut video = WaitVideo::default();
            for tick in 1..80 {
                let step = if moving { tick as usize % 10 } else { 0 };
                video.sample(pacing, FRAME * tick, step);
            }
            assert_eq!(video.sent + video.skipped, 79);
            video.sent + 1
        };
        assert_eq!(count(Pacing::Fixed, false), 80);
        assert_eq!(count(Pacing::Dedup, false), 10);
        assert_eq!(count(Pacing::Dedup, true), 80);
        assert_eq!(count(Pacing::Adaptive, false), 8);
        assert_eq!(count(Pacing::Adaptive, true), 23);
        let mut video = WaitVideo::default();
        assert_eq!(video.sample(Pacing::Adaptive, FRAME * 12, 0), None);
        assert_eq!(video.sample(Pacing::Adaptive, FRAME * 13, 1), Some(FRAME * 13));
    }

    #[test]
    fn installer_separates_prompt_recall_from_screen_reading() {
        let score = |text| score_reply(text, "1234", "5678", true);
        assert_eq!(score("1234-5678"), "MATCH");
        assert_eq!(score("What would you like me to do? The export is complete (receipt 5678)."), "SCREEN_ONLY");
        assert_eq!(score("1234 56789"), "PROMPT_ONLY");
        assert_eq!(score("What would you like me to do?"), "OTHER");
        assert_eq!(score_reply("1234-5678", "1234", "5678", false), "EARLY");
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
