use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opendyv_lab::mock::{AnswerFuture, MockConfig, MockPeer, MockServer, PeerAction, SdpAnswerer};
use opendyv_protocol::{
    CONFIRM_CONTINUED_OUTPUT, ClientEvent, CloseReason, CommandBody, CommandKind, CommandUpdate, CommandUpdateOp,
    MAX_EVENT_BYTES, OfferRequest, SafetyOutcome, ServerEvent,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;

const TOKEN: &str = "synthetic-mcp-token";
const ACCOUNT: &str = "synthetic-mcp-account";
const WAIT: Duration = Duration::from_secs(15);
const WORKER_PIPE: &str = "OPENDYV_WORKER_PIPE";
const WORKER_KEY: &str = "OPENDYV_WORKER_KEY";
/// Keeps a test off the service that may be installed on this computer.
const STANDALONE: &str = "";

fn key_file(pipe: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{}.key", pipe.rsplit('\\').next().unwrap()))
}

fn ready(id: &str, kind: CommandKind) -> CommandUpdate {
    let mut command = CommandBody::empty(kind);
    match command.kind {
        CommandKind::Hold => command.key = Some("shift".into()),
        CommandKind::Sleep => command.ms = Some(10_000),
        _ => {}
    }
    CommandUpdate {
        op: CommandUpdateOp::Ready,
        id: id.into(),
        command: Some(command),
        input_video_capture_ntp_ms: None,
        preview: None,
        append: None,
        field: None,
        command_type: None,
    }
}

struct RecordingAnswerer {
    peer: MockPeer,
    context: Mutex<Option<String>>,
}

impl SdpAnswerer for RecordingAnswerer {
    fn answer<'a>(&'a self, offer: &'a OfferRequest, session_id: &'a str) -> AnswerFuture<'a> {
        self.context.lock().unwrap().clone_from(&offer.session.context);
        self.peer.answer(offer, session_id)
    }
}

struct Client {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    peer: MockPeer,
    answerer: Arc<RecordingAnswerer>,
    server: MockServer,
    explicit_off: bool,
    progress: Vec<String>,
}

impl Client {
    async fn start(explicit_off: bool) -> Self {
        Self::launch(explicit_off, false).await
    }

    async fn launch(explicit_off: bool, video: bool) -> Self {
        Self::launch_with(explicit_off, video, STANDALONE).await
    }

    async fn launch_with(explicit_off: bool, video: bool, worker: &str) -> Self {
        Self::spawn(explicit_off, video, Some(worker), true).await
    }

    /// Without a `worker`, uses the installed service and the user's own credentials.
    async fn spawn(explicit_off: bool, video: bool, worker: Option<&str>, dry_run: bool) -> Self {
        Self::spawn_with(MockPeer::new(), explicit_off, video, worker, dry_run).await
    }

    async fn spawn_with(peer: MockPeer, explicit_off: bool, video: bool, worker: Option<&str>, dry_run: bool) -> Self {
        let answerer = Arc::new(RecordingAnswerer { peer: peer.clone(), context: Mutex::default() });
        let server = MockServer::start(MockConfig { answerer: answerer.clone(), ..Default::default() }).await.unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_opendyv"));
        cmd.args(["mcp", "--no-ice-servers", "--signaling-url", &server.signaling_url()]);
        if dry_run {
            cmd.arg("--dry-run");
        }
        match worker {
            Some(pipe) => cmd
                .env(WORKER_PIPE, pipe)
                .env(WORKER_KEY, key_file(pipe))
                .env("OPENDYV_ACCESS_TOKEN", TOKEN)
                .env("OPENDYV_ACCOUNT_ID", ACCOUNT),
            None => cmd.env_remove(WORKER_PIPE).env_remove("OPENDYV_ACCESS_TOKEN").env_remove("OPENDYV_ACCOUNT_ID"),
        };
        if !video {
            cmd.arg("--no-video");
        }
        if explicit_off {
            cmd.arg("--no-audio");
        }
        let mut child = cmd
            .env_remove("MYDIVE_ACCESS_TOKEN")
            .env_remove("MYDIVE_ACCOUNT_ID")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_SESSION_TYPE")
            .env("RUST_LOG", "warn")
            .env("OPENDYV_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut client = Self { child, lines, peer, answerer, server, explicit_off, progress: vec![] };
        client.send(json!({"id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"test","version":"1"}
        }})).await;
        let init = client.read().await;
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(init["result"]["capabilities"], json!({"tools":{}}));
        client.send(json!({"method":"notifications/initialized"})).await;
        client
    }

    async fn send(&mut self, mut message: Value) {
        message["jsonrpc"] = json!("2.0");
        self.child.stdin.as_mut().unwrap().write_all(format!("{message}\n").as_bytes()).await.unwrap();
    }

    async fn call(&mut self, id: u32, args: Value) {
        self.send(json!({"id":id,"method":"tools/call","params":{
            "name":"skydive_task","arguments":args,"_meta":{"progressToken":format!("progress-{ACCOUNT}-{TOKEN}")}
        }}))
        .await;
    }

    async fn read(&mut self) -> Value {
        let line = timeout(WAIT, self.lines.next_line()).await.unwrap().unwrap().expect("unexpected MCP EOF");
        assert!(!line.contains(TOKEN) && !line.contains(ACCOUNT), "{line}");
        for forbidden in [r#""image""#, "image/", "data:image", r#""frame""#, r#""frames""#] {
            assert!(!line.contains(forbidden), "{line}");
        }
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["jsonrpc"], "2.0");
        if msg["method"] == "notifications/progress" {
            let p = &msg["params"];
            assert_eq!(p["progressToken"], "progress-<redacted>-<redacted>");
            self.progress.push(p["message"].as_str().unwrap().into());
            assert_eq!(p["progress"], self.progress.len());
        }
        msg
    }

    async fn response(&mut self, id: u32) -> Value {
        loop {
            let msg = self.read().await;
            if msg["method"] != "notifications/progress" {
                assert_eq!(msg["id"], id, "{msg}");
                return msg;
            }
        }
    }

    async fn task_result(&mut self, outcome: &str) -> Value {
        let msg = self.response(10).await;
        let result = &msg["result"];
        assert_eq!(result["content"][0]["type"], "text", "{msg}");
        let data = &result["structuredContent"];
        assert_eq!(serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(), *data);
        assert_eq!(data["outcome"], outcome, "{msg}");
        assert_eq!(result["isError"], outcome != "finished");
        assert_eq!(self.peer.observation().offered_audio, vec![!self.explicit_off]);
        assert!(self.progress.iter().any(|s| s == "stopping"));
        data.clone()
    }

    async fn finish(mut self) {
        drop(self.child.stdin.take());
        assert!(timeout(WAIT, self.child.wait()).await.unwrap().unwrap().success());
        assert_eq!(self.lines.next_line().await.unwrap(), None);
        self.peer.shutdown().await;
        self.server.shutdown().await;
    }
}

#[tokio::test]
async fn stdio_lists_the_tools_and_rejects_overrides_before_connecting() {
    let mut client = Client::start(true).await;
    client.send(json!({"id":2,"method":"tools/list"})).await;
    let msg = client.response(2).await;
    let tools = msg["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    for tool in tools {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        match tool["name"].as_str().unwrap() {
            "skydive_task" => {
                assert_eq!(tool["inputSchema"]["required"], json!(["prompt"]));
                assert_eq!(tool["inputSchema"]["properties"]["prompt"]["maxLength"], MAX_EVENT_BYTES);
                assert_eq!(tool["inputSchema"]["properties"]["timeout_secs"]["exclusiveMinimum"], 0);
                assert_eq!(tool["inputSchema"]["properties"]["trace"]["type"], "boolean");
                assert_eq!(tool["inputSchema"]["properties"]["privacy"]["additionalProperties"], false);
            }
            "opendyv_doctor" => assert_eq!(tool["inputSchema"]["properties"], json!({})),
            "opendyv_privacy_status" => {
                assert_eq!(tool["inputSchema"]["properties"], json!({}));
                assert_eq!(tool["annotations"]["readOnlyHint"], true);
                assert_eq!(tool["annotations"]["destructiveHint"], false);
            }
            "opendyv_update_check" | "opendyv_update_dismiss" | "opendyv_update" => {
                assert_eq!(tool["inputSchema"]["properties"], json!({}));
                assert_eq!(tool["annotations"]["destructiveHint"] == true, tool["name"] == "opendyv_update");
            }
            other => panic!("{other}"),
        }
    }
    for key in [
        "dry_run",
        "ghost",
        "ghost_size",
        "launch",
        "live",
        "audio",
        "audio_source",
        "no_audio",
        "video",
        "backend_url",
        "signaling_url",
        "approve",
        "confirm",
        "anything",
    ] {
        client.call(3, json!({"prompt":"test",key:true})).await;
        assert_eq!(client.response(3).await["error"]["code"], -32602);
    }
    for args in [
        json!(null),
        json!({}),
        json!({"prompt":false}),
        json!({"prompt":""}),
        json!({"prompt":"  "}),
        json!({"prompt":"é".repeat(MAX_EVENT_BYTES/2+1)}),
        json!({"prompt":"\n".repeat(MAX_EVENT_BYTES/2) + "ok"}),
        json!({"prompt":"ok","timeout_secs":null}),
        json!({"prompt":"ok","timeout_secs":0}),
        json!({"prompt":"ok","timeout_secs":-1}),
        json!({"prompt":"ok","timeout_secs":"1"}),
        json!({"prompt":"ok","timeout_secs":1e100}),
    ] {
        client.call(4, args).await;
        assert_eq!(client.response(4).await["error"]["code"], -32602);
    }
    client
        .send(json!({"id":5,"method":"tools/call","params":{"name":"opendyv_doctor","arguments":{"approve":true}}}))
        .await;
    assert_eq!(client.response(5).await["error"]["code"], -32602);
    client
        .send(json!({"id":6,"method":"tools/call","params":{"name":"opendyv_privacy_status","arguments":{"curtain_active":false}}}))
        .await;
    assert_eq!(client.response(6).await["error"]["code"], -32602);
    for bad_privacy in [
        json!({"curtain":false}),
        json!({"mask_self":false}),
        json!({"allow_apps":["org.example.Editor"]}),
        json!({"privacy_profile":"Default"}),
    ] {
        client.call(7, json!({"prompt":"test","privacy":bad_privacy})).await;
        assert_eq!(client.response(7).await["error"]["code"], -32602);
    }
    client.send(json!({"id":format!("{TOKEN} {ACCOUNT}"),"method":"bogus"})).await;
    assert_eq!(client.read().await["id"], "<redacted> <redacted>");
    assert_eq!(client.peer.observation().answered, 0);
    client.finish().await;
}

#[tokio::test]
async fn default_audio_silence_progress_and_dry_run_confirmation_until_task_finish() {
    check_task_finish(STANDALONE).await;
}

async fn check_task_finish(worker: &str) {
    let mut client = Client::launch_with(false, false, worker).await;
    client.call(10, json!({"prompt":"/quit","trace":true})).await;
    let prompt = client.peer.wait_for_received(1, WAIT).await.unwrap();
    assert_eq!(client.answerer.context.lock().unwrap().as_deref(), Some("/quit"));
    assert!(matches!(prompt,ClientEvent::InputTextAppend {text,..} if text == "/quit"));
    client.peer.wait_until(WAIT, |obs| obs.audio.first().is_some_and(|audio| audio.frames >= 5)).await.unwrap();
    let observed = client.peer.observation();
    assert_eq!(observed.audio[0].error_count, 0);
    assert!(observed.audio[0].last_peak_amplitude.unwrap() < 0.0001);
    client
        .peer
        .act(vec![
            PeerAction::Event(ServerEvent::ComputerLabelUpdated {
                label_id: None,
                title: Some(format!("checking {TOKEN} {ACCOUNT}")),
            }),
            PeerAction::Event(ServerEvent::ComputerSafetyFinished {
                check_id: None,
                outcome: SafetyOutcome::Allowed,
                explanation: Some(ACCOUNT.into()),
            }),
            PeerAction::commands(
                1,
                vec![
                    ready("ask", CommandKind::Confirm),
                    ready("click", CommandKind::Click),
                    ready(TOKEN, CommandKind::TaskFinish),
                ],
            ),
        ])
        .await
        .unwrap();
    let data = client.task_result("finished").await;
    assert_eq!(data["last_label"], "checking <redacted> <redacted>");
    let trace = &data["trace"];
    let events = trace["events"].as_array().unwrap();
    let starts: Vec<_> = events.iter().filter_map(|item| item["start"].as_str()).collect();
    assert_eq!(starts, ["confirm", "click", "task.finish"]);
    assert!(!trace.to_string().contains("checking"));
    assert_eq!(trace["omitted"], 0);
    assert_eq!(data["safety_outcomes"], json!(["allowed"]));
    assert_eq!(data["executed_commands"], 3);
    assert_eq!(data["failed_commands"], 0);
    assert!(data["close_reason"].is_null());
    for expected in [
        "connected",
        "checking <redacted> <redacted>",
        "safety: Allowed",
        "confirm succeeded",
        "click succeeded",
        "task.finish succeeded",
        "task finished",
    ] {
        assert!(client.progress.iter().any(|s| s == expected), "{:?}", client.progress);
    }
    let ClientEvent::ComputerCommandResults { results, .. } = client.peer.wait_for_received(2, WAIT).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|r| r.ok));
    assert_eq!(results[0].output.as_deref(), Some(CONFIRM_CONTINUED_OUTPUT));
    assert_eq!(results[1].output, None);
    assert_eq!(results[2].output, None);
    let obs = client.peer.observation();
    let wire: Value = serde_json::from_slice(&obs.command_result_messages[0]).unwrap();
    assert_eq!(
        wire["results"],
        json!([
            {"command_id": "ask", "status": "succeeded", "output": {"review": "continued"}},
            {"command_id": "click", "status": "succeeded"},
            {"command_id": TOKEN, "status": "succeeded"}
        ])
    );
    client.finish().await;
}

#[cfg(windows)]
impl Client {
    /// Sends one batch and returns the status of each command.
    async fn batch(&self, seq: u64, commands: &[Value]) -> Vec<String> {
        let ids: Vec<String> = (0..commands.len()).map(|n| format!("batch{seq}-{n}")).collect();
        let update = |(id, command)| serde_json::from_value(json!({"op":"ready","id":id,"command":command})).unwrap();
        self.peer.act(vec![PeerAction::commands(seq, ids.iter().zip(commands).map(update).collect())]).await.unwrap();
        let mut statuses = Vec::new();
        self.peer
            .wait_until(WAIT, |obs| {
                let results: Vec<Value> = obs
                    .command_result_messages
                    .iter()
                    .flat_map(|message| {
                        let event: Value = serde_json::from_slice(message).unwrap();
                        event["results"].as_array().cloned().unwrap_or_default()
                    })
                    .collect();
                statuses = ids
                    .iter()
                    .filter_map(|id| results.iter().find(|result| result["command_id"] == **id))
                    .map(|result| result["status"].as_str().unwrap().to_owned())
                    .collect();
                statuses.len() == ids.len()
            })
            .await
            .unwrap();
        statuses
    }

    /// Waits for a picture shaped like `display` and returns its size.
    async fn picture_of(&self, display: &opendyv_platform::DisplayInfo) -> (f64, f64) {
        let shape = f64::from(display.width) / f64::from(display.height);
        let size = |obs: &opendyv_lab::mock::PeerObservation| {
            obs.video.first().and_then(|video| video.dimensions).map(|(w, h)| (w as f64, h as f64))
        };
        let matches = |(w, h): (f64, f64)| (w / h / shape - 1.0).abs() < 0.01;
        let seen = self.peer.wait_until(WAIT, |obs| size(obs).is_some_and(matches)).await.unwrap();
        size(&seen).unwrap()
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "captures every display and draws on it, sends no input"]
async fn the_k_menu_visits_every_display_and_sends_the_answer() {
    let mut displays = opendyv_platform::list_displays().unwrap();
    displays.sort_by_key(|display| (display.x, display.y));
    let primary = displays.iter().position(|display| display.is_primary).unwrap();
    let count = displays.len() as f64;
    let click = |(x, y): (f64, f64)| json!({"type":"click","x":x,"y":y});
    let button = |(w, h): (f64, f64)| ((w * 0.97).min(w - 28.0), h / 2.0);
    let row = |picture: (f64, f64), index: f64| {
        let (x, y) = button(picture);
        let height = 44.0 + (count + 2.0) * 58.0 + 10.0;
        let top = (y - height / 2.0).clamp(10.0, (picture.1 - height - 10.0).max(10.0));
        (x - 240.0, top + 44.0 + index * 58.0 + 25.0)
    };

    let mut client = Client::launch(true, true).await;
    client.call(10, json!({"prompt":"test"})).await;
    client.peer.wait_for_received(1, WAIT).await.unwrap();
    let mut picture = client.picture_of(&displays[primary]).await;
    let mut seq = 0;
    let others = (0..displays.len()).filter(|&view| view != primary);
    for view in others.chain((displays.len() > 1).then_some(primary)) {
        seq += 1;
        let commands = [click(button(picture)), click(row(picture, view as f64)), click((200.0, 200.0))];
        let statuses = client.batch(seq, &commands).await;
        assert_eq!(statuses, ["succeeded", "succeeded", "failed"], "display {}", view + 1);
        picture = client.picture_of(&displays[view]).await;
        eprintln!("display {} shown at {picture:?}", view + 1);
    }

    let (x, y) = row(picture, 1.0);
    let commands = [
        click(button(picture)),
        click(row(picture, count)),
        json!({"type":"text","text":"every display seen"}),
        click((x + 130.0, y)),
    ];
    assert_eq!(client.batch(seq + 1, &commands).await, ["succeeded"; 4]);
    let data = client.task_result("finished").await;
    assert_eq!(data["answer"], "every display seen");
    client.finish().await;
}

#[cfg(windows)]
mod task_manager {
    use windows::Win32::Foundation::{HWND, POINT, RECT};
    use windows::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetProcessDpiAwarenessContext,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GA_ROOT, GetAncestor, GetForegroundWindow, GetWindowRect, WindowFromPoint,
    };
    use windows::core::w;

    fn window() -> HWND {
        // SAFETY: the class name is static.
        unsafe { FindWindowW(w!("TaskManagerWindow"), None) }.expect("open Task Manager first")
    }

    /// An empty spot of the title bar, left of the caption buttons, in screen pixels.
    pub fn title_bar() -> (i32, i32) {
        let (window, mut area) = (window(), RECT::default());
        // SAFETY: `area` is writable, and the other arguments are plain values.
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            GetWindowRect(window, &mut area).unwrap();
            let dip = |length: i32| length * GetDpiForWindow(window) as i32 / 96;
            let at = POINT { x: area.right - dip(260), y: area.top + dip(24) };
            assert_eq!(GetAncestor(WindowFromPoint(at), GA_ROOT), window, "another window covers Task Manager");
            (at.x, at.y)
        }
    }

    pub fn is_foreground() -> bool {
        // SAFETY: takes no arguments.
        unsafe { GetForegroundWindow() == window() }
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "clicks the title bar of a running elevated Task Manager; needs the Kamidyv service"]
async fn the_installed_worker_clicks_task_manager_but_a_standalone_run_cannot() {
    let (x, y) = task_manager::title_bar();
    assert!(!task_manager::is_foreground(), "focus another window first");
    let mut displays = opendyv_platform::list_displays().unwrap();
    displays.sort_by_key(|display| (display.x, display.y));
    let primary = displays.iter().position(|display| display.is_primary).unwrap();
    let inside = |at: i32, start: i32, size: u32| (start..start + size as i32).contains(&at);
    let view = displays.iter().position(|d| inside(x, d.x, d.width) && inside(y, d.y, d.height)).unwrap();

    for (path, worker) in [("standalone", Some(STANDALONE)), ("service", None)] {
        let mut client = Client::spawn(true, true, worker, false).await;
        let call = json!({"name":"skydive_task","arguments":{"prompt":"test"}});
        client.send(json!({"id":10,"method":"tools/call","params":call})).await;
        client.peer.wait_for_received(1, WAIT).await.unwrap();
        let mut picture = client.picture_of(&displays[primary]).await;
        if view != primary {
            let (bx, by) = ((picture.0 * 0.97).min(picture.0 - 28.0), picture.1 / 2.0);
            let height = 44.0 + (displays.len() as f64 + 2.0) * 58.0 + 10.0;
            let top = (by - height / 2.0).clamp(10.0, (picture.1 - height - 10.0).max(10.0));
            let row = (bx - 240.0, top + 44.0 + view as f64 * 58.0 + 25.0);
            let menu = [(bx, by), row].map(|(x, y)| json!({"type":"click","x":x,"y":y}));
            assert_eq!(client.batch(1, &menu).await, ["succeeded"; 2]);
            picture = client.picture_of(&displays[view]).await;
        }
        let display = &displays[view];
        let at = (
            f64::from(x - display.x) * picture.0 / f64::from(display.width),
            f64::from(y - display.y) * picture.1 / f64::from(display.height),
        );
        let click = client.batch(2, &[json!({"type":"click","x":at.0,"y":at.1})]).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        let focused = task_manager::is_foreground();
        eprintln!("{path}: click reported {click:?}, Task Manager took the focus: {focused}");
        client.batch(3, &[json!({"type":"task.finish"})]).await;
        assert_eq!(client.response(10).await["result"]["structuredContent"]["outcome"], "finished");
        client.finish().await;
        assert_eq!(focused, path == "service", "{path}");
    }
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "types into the window handle in KAMI_CONSOLE without Enter; needs the Kamidyv service"]
async fn the_installed_worker_types_into_a_console() {
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowRect, SetForegroundWindow};

    let handle: isize = std::env::var("KAMI_CONSOLE").unwrap().parse().unwrap();
    let window = HWND(handle as *mut _);
    let mut area = RECT::default();
    // Windows lets only the process behind the last input change the foreground window.
    let mut keyboard = enigo::Enigo::new(&enigo::Settings::default()).unwrap();
    enigo::Keyboard::key(&mut keyboard, enigo::Key::Other(0xE8), enigo::Direction::Click).unwrap();
    // SAFETY: `area` is writable, and the other arguments are plain values.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = SetForegroundWindow(window);
        GetWindowRect(window, &mut area).unwrap();
    }
    let (x, y) = ((area.left + area.right) / 2, (area.top + area.bottom) / 2);
    let mut displays = opendyv_platform::list_displays().unwrap();
    displays.sort_by_key(|display| (display.x, display.y));
    let primary = displays.iter().position(|display| display.is_primary).unwrap();
    let inside = |at: i32, start: i32, size: u32| (start..start + size as i32).contains(&at);
    let view = displays.iter().position(|d| inside(x, d.x, d.width) && inside(y, d.y, d.height)).unwrap();

    let picture = Arc::new(Mutex::new(None));
    let kept = Arc::clone(&picture);
    let peer = MockPeer::inspecting_frames(Arc::new(move |frame| {
        *kept.lock().unwrap() = Some(frame.rgb.clone());
        Ok(())
    }));
    let save = |name: &str| {
        let guard = picture.lock().unwrap();
        let shot = guard.as_ref().unwrap();
        let rgb: Vec<u8> = (0..shot.height)
            .flat_map(|y| (0..shot.width).map(move |x| (x, y)))
            .flat_map(|(x, y)| {
                let pixel = shot.pixel(x, y);
                [pixel.r, pixel.g, pixel.b]
            })
            .collect();
        let path = std::env::temp_dir().join(format!("kami-console-{name}.png"));
        let mut encoder = png::Encoder::new(std::fs::File::create(&path).unwrap(), shot.width, shot.height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.write_header().unwrap().write_image_data(&rgb).unwrap();
    };

    let mut client = Client::spawn_with(peer, true, true, None, false).await;
    let call = json!({"name":"skydive_task","arguments":{"prompt":"test"}});
    client.send(json!({"id":10,"method":"tools/call","params":call})).await;
    client.peer.wait_for_received(1, WAIT).await.unwrap();
    let mut size = client.picture_of(&displays[primary]).await;
    if view != primary {
        let (bx, by) = ((size.0 * 0.97).min(size.0 - 28.0), size.1 / 2.0);
        let height = 44.0 + (displays.len() as f64 + 2.0) * 58.0 + 10.0;
        let top = (by - height / 2.0).clamp(10.0, (size.1 - height - 10.0).max(10.0));
        let row = (bx - 240.0, top + 44.0 + view as f64 * 58.0 + 25.0);
        let menu = [(bx, by), row].map(|(x, y)| json!({"type":"click","x":x,"y":y}));
        assert_eq!(client.batch(1, &menu).await, ["succeeded"; 2]);
        size = client.picture_of(&displays[view]).await;
    }
    let settle = || tokio::time::sleep(Duration::from_millis(1500));
    settle().await;
    save("0-before");
    // SAFETY: takes no arguments.
    let focused = unsafe { GetForegroundWindow() } == window;
    eprintln!("console focused before typing: {focused}, area {area:?}, picture {size:?}");
    if focused {
        let display = &displays[view];
        let at = (
            f64::from(x - display.x) * size.0 / f64::from(display.width),
            f64::from(y - display.y) * size.1 / f64::from(display.height),
        );
        let text = json!({"type":"text","text":"Hyper-V\\Get-VM | fl Name,Id"});
        let escape = json!({"type":"press","key":"escape"});
        let steps = [
            ("1-text", vec![text.clone()]),
            ("2-escape", vec![escape.clone()]),
            ("3-click-text", vec![json!({"type":"click","x":at.0,"y":at.1}), text]),
            ("4-escape", vec![escape.clone(), escape.clone()]),
            ("5-press", "abc".chars().map(|key| json!({"type":"press","key":key.to_string()})).collect()),
            ("6-escape", vec![escape]),
        ];
        for (seq, (name, commands)) in steps.iter().enumerate() {
            let statuses = client.batch(seq as u64 + 2, commands).await;
            settle().await;
            save(name);
            eprintln!("{name}: {statuses:?}");
        }
    }
    client.batch(20, &[json!({"type":"task.finish"})]).await;
    client.response(10).await;
    client.finish().await;
    assert!(focused, "the console did not take the focus");
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "raises a UAC prompt and dismisses it with Escape; needs the Kamidyv service"]
async fn the_installed_worker_sees_the_uac_prompt_and_can_dismiss_it() {
    let frames = Arc::new(Mutex::new((0usize, 0.0)));
    let seen = Arc::clone(&frames);
    let picture = Arc::new(Mutex::new(None));
    let kept = Arc::clone(&picture);
    let peer = MockPeer::inspecting_frames(Arc::new(move |frame| {
        *seen.lock().unwrap() = (frame.index, frame.mean_luma);
        *kept.lock().unwrap() = Some(frame.rgb.clone());
        Ok(())
    }));
    let mut client = Client::spawn_with(peer, true, true, None, false).await;
    let call = json!({"name":"skydive_task","arguments":{"prompt":"test"}});
    client.send(json!({"id":10,"method":"tools/call","params":call})).await;
    client.peer.wait_for_received(1, WAIT).await.unwrap();
    client.peer.wait_until(WAIT, |obs| obs.video.first().is_some_and(|video| video.frames >= 2)).await.unwrap();

    // `cmd /c exit` does nothing if the prompt is accepted by mistake.
    let prompt = "Start-Process cmd.exe -ArgumentList '/c exit' -Verb RunAs -WindowStyle Hidden";
    let mut elevation =
        Command::new("powershell.exe").args(["-NoProfile", "-Command", prompt]).kill_on_drop(true).spawn().unwrap();
    let on_user_desktop = || opendyv_platform::desktop_receives_input().unwrap();
    let shown = timeout(WAIT, async {
        while on_user_desktop() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(shown.is_ok(), "no UAC prompt took over the desktop");

    let before = *frames.lock().unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = *frames.lock().unwrap();
    let during = after.0 - before.0;
    eprintln!("frames decoded while the UAC prompt was up: {during}, mean luma {:.1} -> {:.1}", before.1, after.1);
    let shot = picture.lock().unwrap().take().unwrap();
    let rgb: Vec<u8> = (0..shot.height)
        .flat_map(|y| (0..shot.width).map(move |x| (x, y)))
        .flat_map(|(x, y)| {
            let pixel = shot.pixel(x, y);
            [pixel.r, pixel.g, pixel.b]
        })
        .collect();
    let path = std::env::temp_dir().join("kamidyv-uac-prompt.png");
    let mut encoder = png::Encoder::new(std::fs::File::create(&path).unwrap(), shot.width, shot.height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.write_header().unwrap().write_image_data(&rgb).unwrap();
    eprintln!("the last picture sent during the prompt: {}", path.display());

    let key: Value = serde_json::to_value(opendyv_protocol::parse_dsl_line("press escape").unwrap()).unwrap();
    let pressed = client.batch(1, &[key]).await;
    let dismissed = timeout(Duration::from_secs(5), async {
        while !on_user_desktop() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok();
    eprintln!("Escape reported {pressed:?}, prompt dismissed by it: {dismissed}");
    if !dismissed {
        eprintln!("the prompt is still up: answer it by hand");
    }
    let declined = timeout(Duration::from_secs(60), elevation.wait()).await;
    client.batch(2, &[json!({"type":"task.finish"})]).await;
    client.response(10).await;
    client.finish().await;
    assert!(during > 0, "the worker sent no picture of the UAC prompt");
    assert!(dismissed, "Escape did not reach the UAC prompt");
    assert!(
        declined.is_ok_and(|status| status.is_ok_and(|status| !status.success())),
        "the elevation was not declined"
    );
}

#[tokio::test]
async fn peer_disconnect_cancels_without_a_protocol_close_reason() {
    let mut client = Client::start(true).await;
    client.call(10, json!({"prompt":"test"})).await;
    client.peer.wait_for_received(1, WAIT).await.unwrap();
    client.peer.act(vec![PeerAction::Disconnect]).await.unwrap();
    let result = client.task_result("cancelled").await;
    assert_eq!(result.get("close_reason"), Some(&Value::Null));
    assert!(result.get("error").is_none());
    client.finish().await;
}

#[tokio::test]
async fn server_error_close_safety_and_terminal_commands() {
    for (action, outcome) in [
        (PeerAction::error(TOKEN, ACCOUNT), "error"),
        (PeerAction::session_closed(CloseReason::ServerClosed, ACCOUNT), "cancelled"),
        (PeerAction::commands(1, vec![ready("stop", CommandKind::Stop)]), "finished"),
        (PeerAction::commands(1, vec![ready("hangup", CommandKind::Hangup)]), "finished"),
        (
            PeerAction::Event(ServerEvent::ComputerSafetyFinished {
                check_id: None,
                outcome: SafetyOutcome::Blocked,
                explanation: Some(TOKEN.into()),
            }),
            "denied",
        ),
    ] {
        let mut client = Client::start(true).await;
        client.call(10, json!({"prompt":"test"})).await;
        client.peer.wait_for_received(1, WAIT).await.unwrap();
        client.peer.act(vec![action]).await.unwrap();
        if outcome == "denied" {
            client.peer.act(vec![PeerAction::session_closed(CloseReason::ServerClosed, TOKEN)]).await.unwrap();
        }
        let data = client.task_result(outcome).await;
        match outcome {
            "error" => assert!(data["error"].as_str().unwrap().contains("<redacted>")),
            "cancelled" => assert_eq!(data["close_reason"], "server_closed"),
            "denied" => assert_eq!(data["safety_outcomes"], json!(["blocked"])),
            _ => {}
        }
        client.finish().await;
    }
}

#[tokio::test]
async fn busy_ping_doctor_cancel_timeout_and_eof_during_command() {
    check_task_shutdown(STANDALONE).await;
}

#[cfg(windows)]
struct Worker {
    child: Child,
    pipe: String,
}

#[cfg(windows)]
impl Worker {
    fn start() -> Self {
        let pipe = format!(r"\\.\pipe\opendyv-test-{}", uuid::Uuid::new_v4());
        std::fs::write(key_file(&pipe), "k".repeat(64)).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_opendyv"))
            .args(["service", "worker"])
            .env(WORKER_PIPE, &pipe)
            .env(WORKER_KEY, key_file(&pipe))
            .env("OPENDYV_ACCESS_TOKEN", TOKEN)
            .env("OPENDYV_ACCOUNT_ID", ACCOUNT)
            .env_remove("MYDIVE_ACCESS_TOKEN")
            .env_remove("MYDIVE_ACCOUNT_ID")
            .env("RUST_LOG", "warn")
            .env("OPENDYV_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self { child, pipe }
    }
}

#[cfg(windows)]
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(key_file(&self.pipe));
    }
}

#[cfg(windows)]
#[tokio::test]
async fn a_client_with_another_key_is_not_served() {
    let worker = Worker::start();
    let folder = tempfile::tempdir().unwrap();
    let key = folder.path().join("other.key");
    std::fs::write(&key, "x".repeat(64)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args(["mcp", "--dry-run", "--no-video"])
        .env(WORKER_PIPE, &worker.pipe)
        .env(WORKER_KEY, &key)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = timeout(WAIT, output).await.unwrap().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(stderr.contains("worker key"), "{stderr}");
    check_task_finish(&worker.pipe).await;
}

#[cfg(windows)]
#[tokio::test]
async fn one_worker_serves_every_proxy_but_only_one_task_at_a_time() {
    let mut worker = Worker::start();
    let mut first = Client::launch_with(true, false, &worker.pipe).await;
    let mut second = Client::launch_with(true, false, &worker.pipe).await;
    first.call(10, json!({"prompt":"first"})).await;
    first.peer.wait_for_received(1, WAIT).await.unwrap();
    second.call(9, json!({"prompt":"second"})).await;
    assert_eq!(second.response(9).await["error"]["message"], "Session busy");
    second.send(json!({"id":11,"method":"ping"})).await;
    assert_eq!(second.response(11).await["result"], json!({}));
    assert_eq!(second.peer.observation().answered, 0);
    drop(first.child.stdin.take());
    first.task_result("cancelled").await;
    first.finish().await;

    second.call(10, json!({"prompt":"second"})).await;
    second.peer.wait_for_received(1, WAIT).await.unwrap();
    second.child.kill().await.unwrap();
    second.peer.wait_until(WAIT, |obs| obs.channel_closed).await.unwrap();
    assert!(worker.child.try_wait().unwrap().is_none(), "a lost proxy stopped the worker");
    check_task_finish(&worker.pipe).await;
}

#[cfg(windows)]
#[tokio::test]
async fn a_worker_refuses_a_client_with_its_own_credentials() {
    let worker = Worker::start();
    let output = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args(["mcp", "--dry-run", "--no-video"])
        .env(WORKER_PIPE, &worker.pipe)
        .env(WORKER_KEY, key_file(&worker.pipe))
        .env("OPENDYV_ACCESS_TOKEN", "synthetic-other-token")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = timeout(WAIT, output).await.unwrap().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(stderr.contains("OPENDYV_ACCESS_TOKEN") && !stderr.contains("synthetic-other-token"), "{stderr}");
}

#[cfg(windows)]
#[tokio::test]
async fn a_broken_stdout_closes_the_workers_session() {
    let worker = Worker::start();
    let mut client = Client::launch_with(true, false, &worker.pipe).await;
    client.call(10, json!({"prompt":"test"})).await;
    client.peer.wait_for_received(1, WAIT).await.unwrap();
    drop(client.lines);
    let _input = client.child.stdin.take().unwrap();
    client.peer.act(vec![PeerAction::commands(1, vec![ready("wait", CommandKind::Sleep)])]).await.unwrap();
    client.peer.wait_until(WAIT, |obs| obs.channel_closed).await.unwrap();
    assert!(!timeout(WAIT, client.child.wait()).await.unwrap().unwrap().success());
    client.peer.shutdown().await;
    client.server.shutdown().await;
}

#[cfg(windows)]
#[tokio::test]
async fn an_oversized_request_ends_the_proxy_with_stdin_open() {
    let worker = Worker::start();
    let mut child = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args(["mcp", "--dry-run", "--no-video", "--no-audio"])
        .env(WORKER_PIPE, &worker.pipe)
        .env(WORKER_KEY, key_file(&worker.pipe))
        .env("OPENDYV_ACCESS_TOKEN", TOKEN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&vec![b'x'; 8 * MAX_EVENT_BYTES]).await.unwrap();
    let output = timeout(WAIT, child.wait_with_output()).await.unwrap().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Kamidyv worker"));
}

#[cfg(windows)]
#[tokio::test]
async fn a_shared_worker_preserves_progress_results_and_shutdown() {
    let worker = Worker::start();
    check_task_finish(&worker.pipe).await;
    check_task_shutdown(&worker.pipe).await;
}

async fn check_task_shutdown(worker: &str) {
    for end in ["cancelled", "timeout", "eof"] {
        let mut client = Client::launch_with(true, false, worker).await;
        let mut args = json!({"prompt":"test"});
        if end == "timeout" {
            args["timeout_secs"] = json!(3.5);
        }
        client.call(10, args).await;
        client.peer.wait_for_received(1, WAIT).await.unwrap();
        client
            .peer
            .act(vec![PeerAction::commands(
                1,
                vec![
                    ready("hold", CommandKind::Hold),
                    ready("sleep", CommandKind::Sleep),
                    ready("after", CommandKind::Click),
                ],
            )])
            .await
            .unwrap();
        while !client.progress.iter().any(|m| m == "starting sleep") {
            assert_eq!(client.read().await["method"], "notifications/progress");
        }
        if end == "cancelled" {
            client.send(json!({"method":"notifications/cancelled","params":{"requestId":"10"}})).await;
            client.call(11, json!({"prompt":"second"})).await;
            assert_eq!(client.response(11).await["error"]["message"], "Session busy");
            client.send(json!({"id":12,"method":"ping"})).await;
            assert_eq!(client.response(12).await["result"], json!({}));
            client.send(json!({"id":13,"method":"tools/call","params":{"name":"opendyv_doctor"}})).await;
            let report = client.response(13).await;
            let data = &report["result"]["structuredContent"];
            assert!(
                data["auth"]["authenticated"] == true
                    && data["ghost"]["check"].is_object()
                    && data["readiness"].is_object()
                    && data["platform"].is_object(),
                "{report}"
            );
            client.send(json!({"method":"notifications/cancelled","params":{"requestId":10}})).await;
        }
        if end == "eof" {
            drop(client.child.stdin.take());
        }
        let expected = if end == "timeout" { "timeout" } else { "cancelled" };
        let data = timeout(Duration::from_secs(7), client.task_result(expected)).await.unwrap();
        assert_eq!(data["executed_commands"], 2);
        assert_eq!(data["failed_commands"], 2);
        assert!(!client.progress.iter().any(|s| s == "starting click"));
        assert_eq!(client.peer.observation().answered, 1);
        client.peer.wait_until(WAIT, |o| o.channel_closed).await.unwrap();
        client.finish().await;
    }
}

#[tokio::test]
async fn auth_failure_redacts_local_and_environment_credentials_before_connect() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("auth.json"),
        json!({"tokens":{"access_token":TOKEN,"account_id":ACCOUNT}}).to_string(),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args(["mcp", "--dry-run", "--no-video", "--no-ice-servers"])
        .env(WORKER_PIPE, STANDALONE)
        .env("CODEX_HOME", home.path())
        .env_remove("OPENDYV_ACCESS_TOKEN")
        .env("OPENDYV_ACCOUNT_ID", "alternate-account")
        .env("MYDIVE_ACCESS_TOKEN", "obsolete")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let input = child.stdin.as_mut().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":format!("{TOKEN} {ACCOUNT} alternate-account"),"method":"tools/call",
              "params":{"name":"skydive_task","arguments":{"prompt":"test"}}}),
    ] {
        input.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    }
    for i in 0..2 {
        let line = timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap();
        assert!(!line.contains(TOKEN) && !line.contains(ACCOUNT) && !line.contains("alternate-account"));
        let message: Value = serde_json::from_str(&line).unwrap();
        if i == 1 {
            assert_eq!(message["id"], "<redacted> <redacted> <redacted>");
            assert_eq!(message["result"]["structuredContent"]["outcome"], "error");
            assert!(message["result"]["structuredContent"]["error"].as_str().unwrap().contains("credentials"));
        }
    }
    drop(child.stdin.take());
    assert!(timeout(WAIT, child.wait()).await.unwrap().unwrap().success());
    assert_eq!(lines.next_line().await.unwrap(), None);
}

#[tokio::test]
async fn persisted_profile_cli_flags_mcp_restrictions_and_privacy_status_end_to_end() {
    use opendyv_protocol::parse_dsl_line;
    use tokio::io::AsyncReadExt;

    let config_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(config_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let prefs_path = config_dir.path().join("preferences.json");
    let prefs_json = json!({
        "schema": 2,
        "active_profile": "VaultProfile",
        "profiles": {
            "VaultProfile": {
                "regions": [{
                    "id": "saved-secret-zone",
                    "label": "SecretPayrollBand",
                    "kind": "exclude",
                    "rect": [0.0, 0.0, 0.25, 1.0],
                    "enabled": true
                }],
                "secret_patterns": [{"literal": "SYNTHETIC_CUSTOM_SECRET_XYZ"}],
                "input_gates": {
                    "denied_hotkeys": ["ctrl+alt+delete"]
                }
            }
        }
    })
    .to_string();
    std::fs::write(&prefs_path, &prefs_json).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&prefs_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let peer = MockPeer::new();
    let server =
        MockServer::start(MockConfig { answerer: Arc::new(peer.clone()), ..Default::default() }).await.unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args([
            "mcp",
            "--dry-run",
            "--no-video",
            "--no-ice-servers",
            "--telemetry-report",
            "--signaling-url",
            &server.signaling_url(),
            "--mask-region",
            "0.75,0,0.25,1:CliPrivateZone",
            "--deny-hotkeys",
            "ctrl+q",
        ])
        .env(WORKER_PIPE, STANDALONE)
        .env("OPENDYV_CONFIG_DIR", config_dir.path())
        .env("OPENDYV_ACCESS_TOKEN", TOKEN)
        .env("OPENDYV_ACCOUNT_ID", ACCOUNT)
        .env_remove("MYDIVE_ACCESS_TOKEN")
        .env_remove("MYDIVE_ACCOUNT_ID")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_SESSION_TYPE")
        .env("RUST_LOG", "debug")
        .env("OPENDYV_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    });
    let mut stdout_log = Vec::<String>::new();

    let send_msg = async |stdin: &mut tokio::process::ChildStdin, mut message: Value| {
        message["jsonrpc"] = json!("2.0");
        stdin.write_all(format!("{message}\n").as_bytes()).await.unwrap();
    };
    let read_msg = async |lines: &mut Lines<BufReader<ChildStdout>>, log: &mut Vec<String>| -> Value {
        let line = timeout(WAIT, lines.next_line()).await.unwrap().unwrap().expect("unexpected MCP EOF");
        log.push(line.clone());
        serde_json::from_str(&line).unwrap()
    };

    {
        let stdin = child.stdin.as_mut().unwrap();
        send_msg(
            stdin,
            json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
        )
        .await;
        assert_eq!(read_msg(&mut lines, &mut stdout_log).await["id"], 1);
        send_msg(stdin, json!({"method":"notifications/initialized"})).await;

        // Idle privacy status reflects persisted profile + CLI flags without sensitive names.
        send_msg(stdin, json!({"id":2,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
        let idle = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(idle["id"], 2);
        let data = &idle["result"]["structuredContent"];
        assert_eq!(data["policy_valid"], true);
        assert_eq!(data["session_active"], false);
        assert_eq!(data["curtain_active"], false);
        assert_eq!(data["has_region_masks"], true);
        assert_eq!(data["has_spotlight"], false);
        assert_eq!(data["has_denied_hotkeys"], true);
        assert_eq!(data["has_cli_locks"], true);
        assert_eq!(data["dry_run"], true);

        // Doctor reflects CLI + persisted regions and omits preferences/profile.
        send_msg(stdin, json!({"id":3,"method":"tools/call","params":{"name":"opendyv_doctor"}})).await;
        let doc = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(doc["id"], 3);
        let doc_priv = &doc["result"]["structuredContent"]["privacy"];
        assert_eq!(doc_priv["has_regions"], true);
        assert!(doc_priv.get("preferences").is_none());
        assert!(doc_priv.get("active_profile").is_none());

        // Task 1: prompt "/curtain" + MCP session spotlight + extra mask region.
        send_msg(
            stdin,
            json!({
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "skydive_task",
                    "arguments": {
                        "prompt": "/curtain",
                        "privacy": {
                            "spotlight": "0,0,0.5,1",
                            "mask_regions": ["0.25,0,0.25,0.5:McpBand"]
                        }
                    }
                }
            }),
        )
        .await;
        let wait_result = |peer: &MockPeer, id: &'static str| {
            let peer = peer.clone();
            async move {
                let mut found = None;
                peer.wait_until(WAIT, |obs| {
                    found = obs.received.iter().find_map(|ev| match ev {
                        ClientEvent::ComputerCommandResults { results, .. } => {
                            results.iter().find(|r| r.command_id == id).cloned()
                        }
                        _ => None,
                    });
                    found.is_some()
                })
                .await
                .unwrap();
                found.unwrap()
            }
        };

        // Wait for startup prompt to arrive at peer (with --telemetry-report, startup_timing may arrive too).
        peer.wait_until(WAIT, |obs| {
            obs.received.iter().any(|ev| matches!(ev, ClientEvent::InputTextAppend { text, .. } if text == "/curtain"))
        })
        .await
        .unwrap();

        // Live opendyv_privacy_status mid-session shows session_active + MCP spotlight.
        send_msg(stdin, json!({"id":11,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
        let active = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(active["id"], 11);
        assert_eq!(active["result"]["structuredContent"]["session_active"], true);
        assert_eq!(active["result"]["structuredContent"]["has_spotlight"], true);
        assert_eq!(active["result"]["structuredContent"]["curtain_active"], false);

        let make = |id: &str, dsl: &str| CommandUpdate {
            op: CommandUpdateOp::Ready,
            id: id.into(),
            command: Some(parse_dsl_line(dsl).unwrap()),
            input_video_capture_ntp_ms: None,
            preview: None,
            append: None,
            field: None,
            command_type: None,
        };
        // Send inspect + blocked commands in separate batches using normalized coordinates so the
        // assertions are independent of the host display's resolution.
        peer.act(vec![PeerAction::commands(1, vec![make("i1", "inspect"), make("c1", "click 0.1,0.5")])])
            .await
            .unwrap();
        let i1 = wait_result(&peer, "i1").await;
        let c1 = wait_result(&peer, "c1").await;
        assert!(i1.ok && i1.output.is_none(), "wire inspect keeps local diagnostics off the wire: {i1:?}");
        assert_eq!(c1.error.as_deref(), Some("masked_region"));

        peer.act(vec![PeerAction::commands(2, vec![make("c2", "click 0.625,0.25")])]).await.unwrap();
        let c2 = wait_result(&peer, "c2").await;
        assert_eq!(c2.error.as_deref(), Some("outside_geofence"));

        peer.act(vec![PeerAction::commands(3, vec![make("c3", "hotkey ctrl+q")])]).await.unwrap();
        let c3 = wait_result(&peer, "c3").await;
        assert_eq!(c3.error.as_deref(), Some("denied_hotkey"));

        peer.act(vec![PeerAction::commands(4, vec![ready("done", CommandKind::TaskFinish)])]).await.unwrap();
        let task1 = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(task1["id"], 10);
        assert_eq!(task1["result"]["structuredContent"]["outcome"], "finished");

        // After Task 1 ends, MCP spotlight is gone (session isolation).
        send_msg(stdin, json!({"id":12,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
        let after1 = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(after1["id"], 12);
        assert_eq!(after1["result"]["structuredContent"]["session_active"], false);
        assert_eq!(after1["result"]["structuredContent"]["has_spotlight"], false);

        // Task 2: MCP enables curtain; "/curtain" prompt cannot lower it; typed password text is blocked and never leaks.
        let seen = peer.observation().received.len();
        send_msg(
            stdin,
            json!({
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "skydive_task",
                    "arguments": {
                        "prompt": "/curtain",
                        "privacy": {"curtain": true}
                    }
                }
            }),
        )
        .await;
        peer.wait_until(WAIT, |obs| {
            obs.received
                .iter()
                .skip(seen)
                .any(|ev| matches!(ev, ClientEvent::InputTextAppend { text, .. } if text == "/curtain"))
        })
        .await
        .unwrap();

        send_msg(stdin, json!({"id":21,"method":"tools/call","params":{"name":"opendyv_privacy_status"}})).await;
        let active2 = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(active2["id"], 21);
        assert_eq!(active2["result"]["structuredContent"]["curtain_active"], true);

        peer.act(vec![PeerAction::commands(1, vec![make("t1", "type SYNTHETIC_TYPED_PASSWORD_123")])]).await.unwrap();
        let t1 = wait_result(&peer, "t1").await;
        assert_eq!(t1.error.as_deref(), Some("curtain_active"));

        peer.act(vec![PeerAction::commands(2, vec![ready("done2", CommandKind::TaskFinish)])]).await.unwrap();
        let task2 = read_msg(&mut lines, &mut stdout_log).await;
        assert_eq!(task2["id"], 20);
        assert_eq!(task2["result"]["structuredContent"]["outcome"], "finished");
    }

    drop(child.stdin.take());
    assert!(timeout(WAIT, child.wait()).await.unwrap().unwrap().success());
    let stderr = stderr_task.await.unwrap();
    let stdout = stdout_log.join("\n");
    let wire_results_and_telemetry = serde_json::to_string(
        &peer
            .observation()
            .received
            .iter()
            .filter(|ev| matches!(ev, ClientEvent::ComputerCommandResults { .. } | ClientEvent::TelemetryReport(_)))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(
        peer.observation().received.iter().any(|ev| matches!(ev, ClientEvent::TelemetryReport(_))),
        "expected telemetry reports"
    );

    // Persisted preferences file was never modified by MCP.
    assert_eq!(std::fs::read_to_string(&prefs_path).unwrap(), prefs_json);

    // Audit MCP stdout, stderr logs, and wire results/telemetry for sensitive data leaks.
    for forbidden in [
        TOKEN,
        ACCOUNT,
        "VaultProfile",
        "SYNTHETIC_CUSTOM_SECRET_XYZ",
        "SYNTHETIC_TYPED_PASSWORD_123",
        "saved-secret-zone",
        "SecretPayrollBand",
        "CliPrivateZone",
        "McpBand",
        prefs_path.to_str().unwrap(),
    ] {
        assert!(!stdout.contains(forbidden), "MCP stdout leaked {forbidden:?}: {stdout}");
        assert!(!stderr.contains(forbidden), "stderr leaked {forbidden:?}: {stderr}");
        assert!(
            !wire_results_and_telemetry.contains(forbidden),
            "wire/telemetry leaked {forbidden:?}: {wire_results_and_telemetry}"
        );
    }
    assert!(stderr.contains("[privacy] refused click: masked_region\n"), "expected sanitized stderr audit: {stderr}");

    peer.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn mcp_rejects_conflicting_spotlight_and_unusable_preferences_fail_closed() {
    let config_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(config_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let prefs_path = config_dir.path().join("preferences.json");

    let peer = MockPeer::new();
    let server =
        MockServer::start(MockConfig { answerer: Arc::new(peer.clone()), ..Default::default() }).await.unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_opendyv"))
        .args([
            "mcp",
            "--dry-run",
            "--no-video",
            "--no-ice-servers",
            "--signaling-url",
            &server.signaling_url(),
            "--spotlight",
            "0,0,0.5,1",
        ])
        .env(WORKER_PIPE, STANDALONE)
        .env("OPENDYV_CONFIG_DIR", config_dir.path())
        .env("OPENDYV_ACCESS_TOKEN", TOKEN)
        .env("OPENDYV_ACCOUNT_ID", ACCOUNT)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_SESSION_TYPE")
        .env("RUST_LOG", "warn")
        .env("OPENDYV_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let stdin = child.stdin.as_mut().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"skydive_task",
               "arguments":{"prompt":"widen","privacy":{"spotlight":"0.5,0,0.5,1"}}}}),
    ] {
        stdin.write_all(format!("{request}\n").as_bytes()).await.unwrap();
    }
    let _init = timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap();
    let conflict_line = timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap();
    let conflict: Value = serde_json::from_str(&conflict_line).unwrap();
    assert_eq!(conflict["id"], 2);
    assert_eq!(conflict["result"]["isError"], true);
    assert_eq!(conflict["result"]["structuredContent"]["outcome"], "error");
    assert_eq!(peer.observation().answered, 0, "conflicting MCP spotlight must fail before connecting");

    // Corrupt preferences.json on disk; status and task must fail closed without leaking file contents or path.
    std::fs::write(&prefs_path, r#"{"schema":2,"unknown_secret_key":"SENSITIVE_CORRUPT_MARKER"}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&prefs_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    for (request, expected_id, is_status) in [
        (json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"opendyv_privacy_status"}}), 3, true),
        (
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"skydive_task","arguments":{"prompt":"test"}}}),
            4,
            false,
        ),
    ] {
        stdin.write_all(format!("{request}\n").as_bytes()).await.unwrap();
        let line = timeout(WAIT, lines.next_line()).await.unwrap().unwrap().unwrap();
        assert!(
            !line.contains("SENSITIVE_CORRUPT_MARKER") && !line.contains(prefs_path.to_str().unwrap()),
            "corrupt preferences leaked path or content: {line}"
        );
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["id"], expected_id);
        assert_eq!(msg["result"]["isError"], true);
        if is_status {
            assert_eq!(msg["result"]["structuredContent"]["policy_valid"], false);
            assert_eq!(msg["result"]["structuredContent"]["curtain_active"], true);
            assert_eq!(msg["result"]["structuredContent"]["fail_closed"], true);
        } else {
            assert_eq!(msg["result"]["structuredContent"]["outcome"], "error");
        }
    }
    assert_eq!(peer.observation().answered, 0, "unusable preferences must fail before connecting");

    drop(child.stdin.take());
    assert!(timeout(WAIT, child.wait()).await.unwrap().unwrap().success());
    peer.shutdown().await;
    server.shutdown().await;
}
