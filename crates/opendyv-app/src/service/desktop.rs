//! Starts the elevated worker in the signed-in user's session, from the service in session 0.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_QUERY, TokenElevation,
    TokenLinkedToken,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken,
    PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

const POLL: Duration = Duration::from_secs(1);
/// Keeps a worker that fails at once from being restarted in a tight loop.
const RESTART: Duration = Duration::from_secs(10);
const STOP_MILLIS: u32 = 20_000;

/// Keeps one worker in the active session until `stop` receives or closes, then hands it over.
pub(super) fn supervise(stop: &Receiver<()>) -> Option<Worker> {
    let mut worker: Option<Worker> = None;
    let mut last_error = String::new();
    loop {
        let session = active_session();
        if let Some(old) = &worker {
            if !old.is_running() {
                if old.started.elapsed() >= RESTART {
                    warn!(pid = old.pid, "Worker exited");
                    worker = None;
                }
            } else if session.is_some_and(|session| session != old.session) {
                info!(pid = old.pid, "Another session became active");
                old.terminate();
                worker = None;
            }
        }
        if let (None, Some(session)) = (&worker, session) {
            match Worker::start(session) {
                Ok(started) => {
                    info!(pid = started.pid, session, "Started the elevated worker");
                    last_error.clear();
                    worker = Some(started);
                }
                Err(err) => {
                    let err = format!("{err:#}");
                    if err != last_error {
                        warn!(session, "Cannot start the worker: {err}");
                        last_error = err;
                    }
                }
            }
        }
        if !matches!(stop.recv_timeout(POLL), Err(RecvTimeoutError::Timeout)) {
            return worker;
        }
    }
}

pub(super) struct Worker {
    process: OwnedHandle,
    pid: u32,
    session: u32,
    started: Instant,
}

impl Worker {
    fn start(session: u32) -> Result<Self> {
        let token = elevated_token(session)?;
        let exe = std::env::current_exe()?;
        let exe = exe.to_str().context("the service path is not valid Unicode")?;
        let mut command = wide(&format!("\"{exe}\" service worker --service-pid {}", std::process::id()));
        let mut desktop = wide(r"winsta0\default");
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop.as_mut_ptr(),
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        let mut environment = null_mut();
        // SAFETY: every pointer outlives the calls, and both returned handles are owned below.
        unsafe {
            if CreateEnvironmentBlock(&mut environment, token.as_raw_handle(), 0) == 0 {
                return Err(io::Error::last_os_error()).context("cannot read the user environment");
            }
            let created = CreateProcessAsUserW(
                token.as_raw_handle(),
                null(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                environment,
                null(),
                &startup,
                &mut process,
            );
            let error = io::Error::last_os_error();
            DestroyEnvironmentBlock(environment);
            if created == 0 {
                return Err(error).context("cannot create the worker process");
            }
            drop(OwnedHandle::from_raw_handle(process.hThread));
            Ok(Self {
                process: OwnedHandle::from_raw_handle(process.hProcess),
                pid: process.dwProcessId,
                session,
                started: Instant::now(),
            })
        }
    }

    fn wait(&self, millis: u32) -> bool {
        // SAFETY: the handle is owned by `self`.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), millis) == WAIT_OBJECT_0 }
    }

    fn is_running(&self) -> bool {
        !self.wait(0)
    }

    fn terminate(&self) {
        // SAFETY: the handle is owned by `self`.
        unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
    }
}

impl Drop for Worker {
    /// The worker stops itself once the service leaves the running state.
    fn drop(&mut self) {
        if !self.wait(STOP_MILLIS) {
            warn!(pid = self.pid, "Worker did not stop in time");
            self.terminate();
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The session on the console or an RDP connection. Locking keeps it active.
fn active_session() -> Option<u32> {
    let (mut sessions, mut count) = (null_mut(), 0);
    // SAFETY: Windows returns `count` entries, freed after the last read.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut sessions, &mut count) == 0 {
            return None;
        }
        let active = std::slice::from_raw_parts(sessions, count as usize)
            .iter()
            .find(|session| session.State == WTSActive && session.SessionId != 0)
            .map(|session| session.SessionId);
        WTSFreeMemory(sessions.cast());
        active
    }
}

fn token_information<T: Default>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let mut value = T::default();
    let mut length = 0;
    // SAFETY: `value` is writable and its size is passed along.
    let read = unsafe {
        GetTokenInformation(token.as_raw_handle(), class, (&raw mut value).cast(), size_of::<T>() as u32, &mut length)
    };
    if read == 0 { Err(io::Error::last_os_error()) } else { Ok(value) }
}

fn is_elevated(token: &OwnedHandle) -> io::Result<bool> {
    token_information::<TOKEN_ELEVATION>(token, TokenElevation).map(|elevation| elevation.TokenIsElevated != 0)
}

/// The user's administrator token, which UAC links to the limited one they signed in with.
fn elevated_token(session: u32) -> Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: `token` is writable, and the returned handles are owned at once.
    let token = unsafe {
        if WTSQueryUserToken(session, &mut token) == 0 {
            return Err(io::Error::last_os_error()).context("no user is signed in");
        }
        OwnedHandle::from_raw_handle(token)
    };
    if is_elevated(&token)? {
        return Ok(token);
    }
    let linked: TOKEN_LINKED_TOKEN =
        token_information(&token, TokenLinkedToken).context("the signed-in user is not an administrator")?;
    // SAFETY: Windows returned a new handle for the caller to close.
    let linked = unsafe { OwnedHandle::from_raw_handle(linked.LinkedToken) };
    ensure!(is_elevated(&linked)?, "the signed-in user is not an administrator");
    Ok(linked)
}

/// Refuses to serve with the caller's own rights or outside a desktop session.
pub(super) fn ensure_elevated_desktop() -> Result<()> {
    let (mut token, mut session) = (null_mut(), 0);
    // SAFETY: both out-pointers are writable, and the token handle is owned at once.
    let token = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let token = OwnedHandle::from_raw_handle(token);
        if ProcessIdToSessionId(std::process::id(), &mut session) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        token
    };
    ensure!(is_elevated(&token)?, "the worker is not elevated");
    ensure!(session != 0, "the worker is in session 0, which has no desktop");
    info!(session, "Worker is elevated");
    Ok(())
}
