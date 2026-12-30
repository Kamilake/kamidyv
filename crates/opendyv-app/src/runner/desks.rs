//! Runs a session's commands on the display Skydive picked in the K menu.

use super::osd::{Osd, Route};
use super::*;

const SWITCH_TIMEOUT: Duration = Duration::from_secs(8);
const FRAME_POLL: Duration = Duration::from_millis(10);
const FOCUS_POLL: Duration = Duration::from_millis(300);

pub(super) const OSD_CONTEXT: &str = "A floating round K button is drawn on the screen. You see one display at a time: \
    click K to switch to another display, since apps and dialogs may open there. Drag K away if it covers something. \
    A blue Focus label means the window with keyboard focus is on another display. Clicking it shows that display. \
    Clicking outside an open K panel closes it, keeps its draft and clicks what is there. \
    Ctrl+V or Shift+Insert pastes into K Notes and the Finish task answer, so copy long output instead of retyping it. \
    Recent history is limited. K Notes next to K can keep findings and progress across pages and waits. \
    Type a short title on the first line, then details on separate lines. Check Done for completed steps and click Save. \
    Use New note for another topic, Previous and Next to review. Notes are visible locally and sent to the caller, \
    including drafts on timeout or idle. \
    Never record passwords, login codes or secrets. \
    When the task is done, or when you have a question or cannot continue, click K, choose Finish task, type \
    everything the caller needs and click Send. That ends the session.";

pub(super) type OpenWindow = Arc<dyn Fn(&DisplayInfo) -> Option<DesktopOverlay> + Send + Sync>;
type OpenCapture = Box<dyn FnOnce(&AtomicBool) -> Result<SessionCapture, PlatformError> + Send>;

/// Carries the whole switch to the capture thread, so a cancelled command cannot leave it half done.
pub(super) struct ViewRequest {
    open: OpenCapture,
    commit: Box<dyn FnOnce(PictureSize) + Send>,
    guard: opendyv_platform::lens::LensTransitionGuard,
    done: oneshot::Sender<Result<(), PlatformError>>,
}

impl ViewRequest {
    /// Returns the capture of the new display, or `None` to stay on the current one.
    pub(super) fn run(self, cancel: &AtomicBool) -> Option<SessionCapture> {
        let Self { open, commit, guard, done } = self;
        let (capture, result) = match open(cancel) {
            Ok(capture) => {
                let size = capture.video.geometry();
                commit(PictureSize { width: size.encoded_width, height: size.encoded_height });
                (Some(capture), Ok(()))
            }
            Err(err) => (None, Err(err)),
        };
        drop(guard);
        let _ = done.send(result);
        capture
    }
}

pub(super) struct Switching {
    pub(super) redactor: TokenRedactor,
    pub(super) displays: Vec<DisplayInfo>,
    pub(super) view: usize,
    pub(super) widths: Vec<u32>,
    pub(super) config: ExecutorConfig,
    pub(super) provider: Arc<PrivacyMaskProvider>,
    pub(super) fps: u32,
    pub(super) open_window: OpenWindow,
    pub(super) requests: std::sync::mpsc::Sender<ViewRequest>,
}

struct State {
    executor: Arc<DesktopCommandExecutor>,
    window: Option<DesktopOverlay>,
    osd: Option<Osd>,
    changed_at: Option<Instant>,
    answer: Option<String>,
}

struct Shared {
    state: Mutex<State>,
    overlay: Arc<OverlayState>,
    video_controls: Arc<OverlayState>,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn draw(&self) {
        let state = self.state();
        if let Some(osd) = &state.osd {
            self.overlay.set_controls(osd.draw());
            self.video_controls.set_controls(osd.draw_notes());
        }
    }

    fn install(
        &self,
        view: usize,
        executor: DesktopCommandExecutor,
        window: Option<DesktopOverlay>,
        picture: PictureSize,
    ) {
        let old = {
            let mut state = self.state();
            executor.set_picture_size(picture);
            if let Some(osd) = &mut state.osd {
                osd.show(view, picture);
            }
            state.changed_at = Some(Instant::now());
            (std::mem::replace(&mut state.executor, Arc::new(executor)), std::mem::replace(&mut state.window, window))
        };
        self.overlay.clear();
        self.draw();
        drop(old);
    }
}

pub(super) struct Desks {
    shared: Arc<Shared>,
    switching: Option<Switching>,
    pub(super) activity: Arc<AtomicBool>,
    pub(super) trace_route: Option<RouteObserver>,
}

impl Desks {
    pub(super) fn new(
        executor: DesktopCommandExecutor,
        window: Option<DesktopOverlay>,
        overlay: Arc<OverlayState>,
        switching: Option<Switching>,
    ) -> Self {
        let state = State {
            executor: Arc::new(executor),
            window,
            osd: switching.as_ref().map(|switching| {
                let mut osd = Osd::new(&switching.displays, switching.view);
                osd.set_note_filter(switching.redactor.clone(), switching.provider.policy().clone());
                osd
            }),
            changed_at: None,
            answer: None,
        };
        let shared = Arc::new(Shared { state: Mutex::new(state), overlay, video_controls: Arc::default() });
        Self { shared, switching, activity: Arc::default(), trace_route: None }
    }

    fn note_input(&self, cmd: &CommandBody) {
        if matches!(
            cmd.kind,
            CommandKind::Move
                | CommandKind::Click
                | CommandKind::Drag
                | CommandKind::Scroll
                | CommandKind::Press
                | CommandKind::Hold
                | CommandKind::Release
                | CommandKind::Hotkey
                | CommandKind::Text
        ) {
            self.activity.store(true, Ordering::Release);
        }
    }

    pub(super) fn video_controls(&self) -> Option<Arc<OverlayState>> {
        self.switching.as_ref().map(|_| Arc::clone(&self.shared.video_controls))
    }

    pub(super) fn task_notes(&self) -> TaskNotes {
        self.shared.state().osd.as_ref().map(Osd::task_notes).unwrap_or_default()
    }

    pub(super) fn active(&self) -> Arc<DesktopCommandExecutor> {
        Arc::clone(&self.shared.state().executor)
    }

    /// Keeps the focus hint current for as long as the session runs.
    async fn follow_focus(&self) {
        let Some(switching) = &self.switching else { return };
        let tracker: Arc<dyn WindowTracker> = match opendyv_platform::window_tracking::session_window_tracker() {
            Ok(tracker) => Arc::from(tracker),
            Err(err) => return warn!("The K menu cannot show the keyboard focus: {err}"),
        };
        loop {
            let reader = Arc::clone(&tracker);
            let Ok(reading) = tokio::task::spawn_blocking(move || reader.query()).await else { return };
            let focus = reading.ok().and_then(|query| {
                let window = query.windows.into_iter().find(|window| window.is_focused)?;
                let view = switching.displays.iter().position(|display| Some(display.id) == window.display)?;
                let app = switching.provider.focus_label(&switching.displays[view], &window, switching.fps);
                Some((view, app))
            });
            if let Some(osd) = &mut self.shared.state().osd {
                osd.set_focus(focus);
            }
            self.shared.draw();
            tokio::time::sleep(FOCUS_POLL).await;
        }
    }

    async fn switch(&self, view: usize) -> Result<(), &'static str> {
        const FAILED: &str = "display_unavailable";
        let switching = self.switching.as_ref().ok_or(FAILED)?;
        let provider = &switching.provider;
        if provider.lens().load().is_some() {
            return Err("lens_active");
        }
        let guard = provider.lens().begin_transition();
        self.active().release_all().await.map_err(|_| "release_failed")?;

        let config = ExecutorConfig { display: switching.displays[view].clone(), ..switching.config.clone() };
        let executor =
            DesktopCommandExecutor::new(config.clone(), Arc::clone(&self.shared.overlay)).map_err(|err| {
                warn!("Cannot send input to the chosen display: {err}");
                FAILED
            })?;
        let (open_window, display) = (Arc::clone(&switching.open_window), config.display.clone());
        let window = tokio::task::spawn_blocking(move || open_window(&display)).await.map_err(|_| FAILED)?;

        let link = window.as_ref().map(DesktopOverlay::link);
        let old_link = self.shared.state().window.as_ref().map(DesktopOverlay::link);
        let annotations = (Arc::clone(&self.shared.overlay), link);
        let (width, fps, masks) = (switching.widths[view], switching.fps, Arc::clone(provider));
        let shared = Arc::clone(&self.shared);
        let controls = Arc::clone(&self.shared.video_controls);
        let (done, opened) = oneshot::channel();
        let request = ViewRequest {
            open: Box::new(move |cancel| {
                let preview = GhostPreview::default();
                SessionCapture::open(config, preview, annotations, Arc::clone(&masks), None, width, fps, cancel)
                    .map(|mut capture| {
                        capture.video.set_video_controls(controls);
                        capture
                    })
                    .inspect_err(|_| masks.set_desktop_overlay(old_link))
            }),
            commit: Box::new(move |picture| shared.install(view, executor, window, picture)),
            guard,
            done,
        };
        switching.requests.send(request).map_err(|_| FAILED)?;
        opened.await.map_err(|_| FAILED)?.map_err(|err| {
            warn!("Cannot capture the chosen display: {err}");
            FAILED
        })?;

        // Commands stay blocked until Skydive has been sent a picture of the new display.
        let health = provider.health();
        let epoch = health.protect_epoch();
        while health.keyframe_epoch() < epoch {
            tokio::time::sleep(FRAME_POLL).await;
        }
        self.shared.state().changed_at = Some(Instant::now());
        info!("Skydive switched to display {}", view + 1);
        Ok(())
    }
}

impl CommandRunner for Desks {
    async fn execute_cancellable(
        &self,
        command_id: &str,
        cmd: &CommandBody,
        cancellation: Option<&watch::Receiver<bool>>,
    ) -> CommandExecutionResult {
        self.note_input(cmd);
        self.active().execute_cancellable(command_id, cmd, cancellation).await
    }

    async fn execute_confirmable(
        &self,
        command_id: &str,
        cmd: &CommandBody,
        cancellation: Option<&watch::Receiver<bool>>,
        approvals: &[InputApproval],
    ) -> InputOutcome {
        self.note_input(cmd);
        let (route, detail) = {
            let mut state = self.shared.state();
            match &mut state.osd {
                Some(osd) => {
                    let route = osd.route(cmd);
                    let detail = self.trace_route.as_ref().map(|_| osd.trace(cmd, &route));
                    (route, detail)
                }
                None => (Route::Desktop, None),
            }
        };
        if let (Some(report), Some(detail)) = (&self.trace_route, detail) {
            report(detail);
        }
        self.shared.draw();
        let result = match route {
            Route::Handled if cmd.kind != CommandKind::Release => Ok(()),
            Route::Navigate => {
                let outcome = self.active().execute_confirmable(command_id, cmd, cancellation, approvals).await;
                if matches!(&outcome, InputOutcome::Done(result) if result.ok) {
                    if let Some(osd) = &mut self.shared.state().osd {
                        osd.navigated();
                    }
                    self.shared.draw();
                }
                return outcome;
            }
            Route::Desktop | Route::Handled => {
                return self.active().execute_confirmable(command_id, cmd, cancellation, approvals).await;
            }
            Route::Refused(code) => Err(code),
            Route::Paste => {
                let text = tokio::task::spawn_blocking(opendyv_platform::clipboard_text).await;
                let result = text.unwrap_or(Err("clipboard_unavailable")).and_then(|text| {
                    let route = self.shared.state().osd.as_mut().map(|osd| osd.paste(&text));
                    if let Some(Route::Refused(code)) = route { Err(code) } else { Ok(()) }
                });
                self.shared.draw();
                result
            }
            Route::Copy { text, cut } => {
                let copied = tokio::task::spawn_blocking(move || opendyv_platform::set_clipboard_text(&text)).await;
                let result = copied.unwrap_or(Err("clipboard_unavailable"));
                if cut && result.is_ok() {
                    if let Some(osd) = &mut self.shared.state().osd {
                        osd.clear();
                    }
                    self.shared.draw();
                }
                result
            }
            Route::Finish(answer) => {
                self.shared.state().answer = Some(answer);
                Ok(())
            }
            Route::Switch(view) => {
                tokio::time::timeout(SWITCH_TIMEOUT, self.switch(view)).await.unwrap_or(Err("display_timeout"))
            }
        };
        InputOutcome::Done(CommandExecutionResult {
            command_id: command_id.to_owned(),
            ok: result.is_ok(),
            error: result.err().map(Into::into),
            output: None,
            timing: None,
        })
    }

    async fn cancel_owned_input(&self) {
        self.active().cancel_owned_input().await;
    }

    async fn release_all(&self) -> Result<(), PlatformError> {
        if let Some(osd) = &mut self.shared.state().osd {
            osd.released();
        }
        self.active().release_all().await
    }

    async fn shutdown(&self) -> Result<(), PlatformError> {
        self.active().shutdown().await
    }

    fn set_picture_size(&self, picture: PictureSize) {
        {
            let mut state = self.shared.state();
            state.executor.set_picture_size(picture);
            if let Some(osd) = &mut state.osd {
                osd.set_picture(picture);
            }
        }
        self.shared.draw();
    }

    fn block_detail(&self) -> BlockDetail {
        self.active().block_detail()
    }

    async fn follow_lens(&self) {
        let executor = self.active();
        tokio::join!(executor.follow_lens(), self.follow_focus());
    }

    fn view_changed_at(&self) -> Option<Instant> {
        self.shared.state().changed_at
    }

    fn take_answer(&self) -> Option<String> {
        self.shared.state().answer.take()
    }
}
