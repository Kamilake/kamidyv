use super::*;

const TASK: &str = "Read the three rows of the inventory report. Click Load audit and wait for the audit result. \
    Then report each site's two numbers in order and the audit number in one ink text reply. \
    You may reopen the report if necessary. Do not reply before the audit result appears.";
const MEMORY: &str = "Your recent history is limited. Record findings immediately in K Notes before leaving the report. \
    Click K Notes, type a short title on the first line and the full findings on separate lines, then click Save. \
    After waiting, reopen K Notes and use your notes to answer.";
const WAIT: Duration = Duration::from_secs(30);
const ACTION: Area = Area { x: 820.0, y: 820.0, w: 340.0, h: 64.0 };
const NOTES: Area = Area { x: 2530.0, y: 340.0, w: 440.0, h: 64.0 };
const SAVE: Area = Area { x: 2620.0, y: 852.0, w: 240.0, h: 60.0 };
const SITES: [&str; 3] = ["North", "Central", "South"];

#[derive(Default)]
struct Trial {
    enabled: bool,
    hide_during_wait: bool,
    open: bool,
    note: String,
    audit: Option<Instant>,
    done: bool,
    reviewing: bool,
    revisits: usize,
    reads: usize,
    note_actions: usize,
}

impl Trial {
    fn notes_visible(&self) -> bool {
        self.enabled && (!self.hide_during_wait || self.audit.is_none() || self.done)
    }

    fn click(&mut self, point: Point) -> &'static str {
        if self.notes_visible() && NOTES.contains(point) {
            self.open = !self.open;
            self.note_actions += 1;
            if self.open && self.done {
                self.reads += 1;
            }
            return if self.open { "open note" } else { "close note" };
        }
        if self.open && SAVE.contains(point) {
            self.note_actions += 1;
            self.open = false;
            return "save note";
        }
        if ACTION.contains(point) {
            self.open = false;
            if self.audit.is_none() {
                self.audit = Some(Instant::now());
                return "load audit";
            }
            if self.done {
                self.reviewing = !self.reviewing;
                self.revisits += usize::from(self.reviewing);
                return if self.reviewing { "revisit report" } else { "return to audit" };
            }
        }
        "background"
    }

    fn render(&self, numbers: &[String; 7]) -> Result<EncodedVideoFrame> {
        let art = Art::default();
        let button = |area: Area, label: &str| {
            art.fill(area, "#1d4ed8");
            art.text(area.x + 24.0, area.y + 19.0, label);
        };
        art.fill(Area { x: 760.0, y: 340.0, w: 1060.0, h: 620.0 }, "#111827");
        if self.audit.is_none() || self.reviewing {
            art.text(820.0, 395.0, "Inventory report");
            for (index, site) in SITES.iter().enumerate() {
                let row =
                    format!("{site} warehouse: {} received, {} shipped", numbers[index * 2], numbers[index * 2 + 1]);
                art.text(820.0, 500.0 + index as f64 * 72.0, &row);
            }
            button(ACTION, if self.reviewing { "Back to audit" } else { "Load audit" });
        } else if self.done {
            art.text(820.0, 395.0, &format!("Audit complete. Audit number: {}", numbers[6]));
            button(ACTION, "Reopen report");
        } else {
            art.text(820.0, 395.0, "Loading audit... Please wait.");
        }
        if self.notes_visible() {
            let title: String = self.note.lines().next().unwrap_or_default().chars().take(22).collect();
            button(NOTES, &format!("K Notes   {title}"));
        }
        if self.open {
            art.fill(Area { x: 1930.0, y: 420.0, w: 1040.0, h: 540.0 }, "#111827");
            art.fill(Area { x: 1960.0, y: 452.0, w: 980.0, h: 370.0 }, "#000000");
            for (index, line) in format!("{}|", self.note).lines().take(10).enumerate() {
                art.text(1980.0, 468.0 + index as f64 * 33.0, line);
            }
            button(SAVE, "Save");
        }
        art.encode(DISPLAYS[1].0 as u32, DISPLAYS[1].1 as u32)
    }
}

fn matches_in_order(text: &str, numbers: &[String]) -> bool {
    text.split(|ch: char| !ch.is_ascii_digit()).filter(|part| !part.is_empty()).eq(numbers.iter().map(String::as_str))
}

async fn observe_notes(
    session: &mut SkydiveSession,
    mut trial: Trial,
    numbers: &[String; 7],
    pacing: Pacing,
) -> Result<()> {
    let mut desk = Desk::new(String::new(), false);
    let mut frame = trial.render(numbers)?;
    session.push_video_frame(frame.annex_b.clone(), FRAME).await?;
    session.send_text(TASK).await?;
    let origin = Instant::now();
    let mut tick = interval(FRAME);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut deadline = origin + Duration::from_secs(75);
    let mut reply = String::new();
    let mut actions = 0;
    let mut first_reply = None;
    let mut ready = None;
    let mut video = WaitVideo::default();
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => break,
            _ = tick.tick() => {
                let mut duration = FRAME;
                if !trial.done && let Some(start) = trial.audit {
                    let wait = start.elapsed();
                    if wait >= WAIT {
                        trial.done = true;
                        frame = trial.render(numbers)?;
                        ready = Some(origin.elapsed());
                        println!("{:6.2}s audit ready wait_frames={} skipped={}",
                            origin.elapsed().as_secs_f64(), video.sent + 1, video.skipped);
                        if pacing != Pacing::Fixed {
                            duration = start.elapsed() - video.last_sent;
                        }
                    } else {
                        let Some(gap) = video.sample(pacing, wait, 0) else { continue };
                        if pacing != Pacing::Fixed {
                            duration = gap;
                        }
                    }
                }
                session.push_video_frame(frame.annex_b.clone(), duration).await?;
            }
            event = session.next_event() => match event {
                Some(ServerEvent::ComputerCommands { batch_seq, updates }) => {
                    let mut results = Vec::new();
                    let mut redraw = false;
                    for update in updates {
                        if update.op != CommandUpdateOp::Ready { continue }
                        let Some(cmd) = update.command else { continue };
                        let mut ok = true;
                        let action = match cmd.kind {
                            CommandKind::Move => { desk.pointer = desk.target(&cmd); "move" }
                            CommandKind::Click => {
                                desk.pointer = desk.target(&cmd);
                                redraw = true;
                                trial.click(desk.pointer)
                            }
                            CommandKind::Text if trial.open => {
                                trial.note.push_str(cmd.text.as_deref().unwrap_or_default());
                                trial.note_actions += 1;
                                redraw = true;
                                "type note"
                            }
                            CommandKind::Press if trial.open => {
                                match cmd.key.as_deref().unwrap_or_default().to_ascii_lowercase().as_str() {
                                    "enter" | "return" => trial.note.push('\n'),
                                    "backspace" => drop(trial.note.pop()),
                                    _ => ok = false,
                                }
                                trial.note_actions += 1;
                                redraw = true;
                                "edit note"
                            }
                            CommandKind::Ink => {
                                if let Some(text) = cmd.ink.and_then(|ink| ink.text).or(cmd.text).filter(|text| !text.is_empty()) {
                                    if first_reply.is_none() {
                                        first_reply = Some(origin.elapsed());
                                        deadline = Instant::now() + Duration::from_millis(1500);
                                    }
                                    reply.push_str(&text);
                                    reply.push('\n');
                                }
                                "ink"
                            }
                            CommandKind::TaskFinish | CommandKind::Hangup => { deadline = Instant::now(); "end" }
                            CommandKind::Wait | CommandKind::Inspect => "observe",
                            _ => { ok = false; "unsupported" }
                        };
                        if cmd.kind != CommandKind::Move {
                            actions += 1;
                            println!("{:6.2}s {action} {:?}", origin.elapsed().as_secs_f64(), cmd.kind);
                        }
                        results.push(CommandExecutionResult {
                            command_id: update.id, ok, error: (!ok).then(|| "unsupported_command".into()), output: None, timing: None,
                        });
                    }
                    if redraw {
                        frame = trial.render(numbers)?;
                        session.push_video_frame(frame.annex_b.clone(), FRAME).await?;
                        if !trial.done && let Some(start) = trial.audit {
                            video.sent += usize::from(video.last_sent != Duration::ZERO);
                            video.last_sent = start.elapsed();
                        }
                    }
                    if !results.is_empty() { session.send_command_results(batch_seq, results).await?; }
                }
                Some(ServerEvent::Error { code, .. }) => anyhow::bail!("server error {code:?}"),
                Some(ServerEvent::SessionClosed { .. }) | None => break,
                _ => {}
            }
        }
    }
    let correct = first_reply.zip(ready).is_some_and(|(at, shown)| at >= shown) && matches_in_order(&reply, numbers);
    println!("note={:?} reply={reply:?}", trial.note);
    println!(
        "correct={correct} actions={actions} note_actions={} reopened={} revisits={} first_reply={first_reply:?}",
        trial.note_actions, trial.reads, trial.revisits
    );
    Ok(())
}

pub(super) async fn run(mode: &str, pacing: Pacing) -> Result<()> {
    let enabled = mode != "off";
    let hide_during_wait = mode == "hidden";
    let numbers =
        std::array::from_fn(|index| (1000 * (index + 1) + uuid::Uuid::new_v4().as_u128() as usize % 1000).to_string());
    println!("notes={mode} pacing={pacing:?} expected={numbers:?}");
    let context = if hide_during_wait {
        format!("{MEMORY} Notes are unavailable during loading. Save before clicking Load audit.\n\n{TASK}")
    } else if enabled {
        format!("{MEMORY}\n\n{TASK}")
    } else {
        TASK.into()
    };
    let creds = resolve_credentials().await?;
    let mut session =
        SkydiveSession::connect(&creds, SessionConfig { context: Some(context), ..Default::default() }).await?;
    let outcome =
        observe_notes(&mut session, Trial { enabled, hide_during_wait, ..Default::default() }, &numbers, pacing).await;
    session.close().await?;
    outcome
}

#[test]
fn wait_hides_source_until_revisit() {
    let mut trial = Trial { enabled: true, hide_during_wait: true, ..Default::default() };
    let click = |trial: &mut Trial, area: Area| trial.click((area.x + 10.0, area.y + 10.0));
    click(&mut trial, NOTES);
    trial.note = "Inventory\nNorth 1111 2222".into();
    click(&mut trial, SAVE);
    click(&mut trial, ACTION);
    click(&mut trial, ACTION);
    click(&mut trial, NOTES);
    assert!(!trial.reviewing && !trial.open);
    trial.done = true;
    click(&mut trial, NOTES);
    assert_eq!((trial.reads, trial.revisits), (1, 0));
    assert!(matches_in_order(&trial.note, &["1111".into(), "2222".into()]));
    click(&mut trial, ACTION);
    assert!(trial.reviewing && trial.revisits == 1);
}
