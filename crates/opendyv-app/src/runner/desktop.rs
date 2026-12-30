use super::*;

const POLL: Duration = Duration::from_millis(50);

/// The desktop shown now, if Skydive can see and use it: the session's own (unnamed), or for the
/// service's worker also the UAC prompt.
fn active() -> Result<Option<String>, PlatformError> {
    if let Some(desktop) = opendyv_platform::followed_desktop() {
        return Ok(desktop);
    }
    opendyv_platform::desktop_receives_input()
        .map(|own| own.then(String::new))
        .map_err(|err| PlatformError::Capture(format!("cannot check Windows desktop: {err}")))
}

pub(super) async fn before_start(wait: &watch::Sender<bool>) -> Result<(), PlatformError> {
    while active()?.is_none() {
        if !*wait.borrow() {
            wait.send_replace(true);
        }
        tokio::time::sleep(POLL).await;
    }
    if *wait.borrow() {
        wait.send_replace(false);
    }
    Ok(())
}

pub(super) struct DesktopCapture {
    pub(super) capture: SessionCapture,
    pub(super) desktop_wait: Option<watch::Sender<bool>>,
}

impl ScreenCapturer for DesktopCapture {
    fn sample(&mut self, cancel: &AtomicBool) -> Result<Option<EncodedVideoFrame>, PlatformError> {
        capture_when_active(self.desktop_wait.as_ref(), cancel, |resumed| {
            if resumed {
                self.capture.video.request_keyframe();
            }
            self.capture.sample(cancel)
        })
    }

    fn stop(&mut self) {
        self.capture.stop();
    }
}

pub(super) fn capture_when_active<Output>(
    wait: Option<&watch::Sender<bool>>,
    cancel: &AtomicBool,
    mut capture: impl FnMut(bool) -> Result<Output, PlatformError>,
) -> Result<Output, PlatformError> {
    let Some(wait) = wait else { return capture(false) };
    try_capture(wait, cancel, active, || thread::sleep(POLL), capture)
}

fn try_capture<Output>(
    wait: &watch::Sender<bool>,
    cancel: &AtomicBool,
    mut active: impl FnMut() -> Result<Option<String>, PlatformError>,
    mut poll: impl FnMut(),
    mut capture: impl FnMut(bool) -> Result<Output, PlatformError>,
) -> Result<Output, PlatformError> {
    let mut interrupted = false;
    while !cancel.load(Ordering::Acquire) {
        if let Some(before) = active()? {
            let result = capture(interrupted);
            let after = active()?;
            let switched = after.as_ref() != Some(&before);
            let failed = matches!(result, Err(PlatformError::Capture(_)));
            if after.is_some() && switched && failed {
                poll();
                continue;
            }
            if after.is_some() || !(failed || result.is_ok()) {
                if interrupted && result.is_ok() {
                    wait.send_replace(false);
                }
                return result;
            }
        }
        if !interrupted {
            wait.send_replace(true);
            interrupted = true;
        }
        poll();
    }
    Err(PlatformError::Capture("capture cancelled while waiting for Windows desktop".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_during_capture_discards_the_frame_or_error_until_a_fresh_frame() {
        for first in [Ok(1), Err(PlatformError::Capture("invalid handle".into()))] {
            let (wait, paused) = watch::channel(false);
            let mut checks = [true, false, false, true, true].into_iter();
            let mut frames = [first, Ok(2)].into_iter();
            let frame = try_capture(
                &wait,
                &AtomicBool::new(false),
                || Ok(checks.next().unwrap().then(String::new)),
                || assert!(*paused.borrow()),
                |resumed| {
                    assert_eq!(resumed, *paused.borrow());
                    frames.next().unwrap()
                },
            );
            assert_eq!(frame.unwrap(), 2);
            assert!(!*paused.borrow());
        }
    }

    #[test]
    fn a_copy_that_fails_as_the_uac_prompt_appears_is_retried_without_waiting() {
        let (wait, paused) = watch::channel(false);
        let mut desktops = ["Default", "Winlogon", "Winlogon", "Winlogon"].into_iter();
        let mut frames = [Err(PlatformError::Capture("refused".into())), Ok(2)].into_iter();
        let frame = try_capture(
            &wait,
            &AtomicBool::new(false),
            || Ok(desktops.next().map(str::to_owned)),
            || assert!(!*paused.borrow()),
            |_| frames.next().unwrap(),
        );
        assert_eq!(frame.unwrap(), 2);
        assert!(!paused.has_changed().unwrap());
    }

    #[test]
    fn inactive_start_is_cancellable_without_opening_capture() {
        let (wait, paused) = watch::channel(false);
        let cancel = AtomicBool::new(false);
        let result = try_capture::<()>(
            &wait,
            &cancel,
            || Ok(None),
            || cancel.store(true, Ordering::Release),
            |_| panic!("must not capture"),
        );
        assert!(result.is_err());
        assert!(*paused.borrow());
    }

    #[test]
    fn ordinary_capture_errors_are_not_retried() {
        let (wait, paused) = watch::channel(false);
        let result = try_capture::<()>(
            &wait,
            &AtomicBool::new(false),
            || Ok(Some(String::new())),
            || panic!("must not wait"),
            |_| Err(PlatformError::Capture("invalid handle".into())),
        );
        assert!(matches!(result, Err(PlatformError::Capture(_))));
        assert!(!*paused.borrow());
    }
}
