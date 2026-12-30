//! Starts the `LocalSystem` worker in the signed-in user's session, from the service in session 0.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, SecurityImpersonation, SetTokenInformation,
    TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenLinkedToken, TokenPrimary, TokenSessionId, TokenUser, WinLocalSystemSid,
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
                    info!(pid = started.pid, session, "Started the worker");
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
        // The worker gets this user's variables, such as a proxy and the profile folders.
        let user = elevated_token(session)?;
        let token = system_token(session)?;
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
            if CreateEnvironmentBlock(&mut environment, user.as_raw_handle(), 0) == 0 {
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

fn own_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: `token` is writable, and the returned handle is owned at once.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), access, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// The service's own `LocalSystem` token, moved to the user's session so that its process can
/// open that session's desktops, the UAC secure desktop among them.
fn system_token(session: u32) -> Result<OwnedHandle> {
    let own = own_token(TOKEN_DUPLICATE)?;
    let mut copy = null_mut();
    // SAFETY: every pointer outlives the calls, and the new handle is owned at once.
    unsafe {
        let source = own.as_raw_handle();
        if DuplicateTokenEx(source, TOKEN_ALL_ACCESS, null(), SecurityImpersonation, TokenPrimary, &mut copy) == 0 {
            return Err(io::Error::last_os_error()).context("cannot copy the service token");
        }
        let copy = OwnedHandle::from_raw_handle(copy);
        let size = size_of::<u32>() as u32;
        if SetTokenInformation(copy.as_raw_handle(), TokenSessionId, (&raw const session).cast(), size) == 0 {
            return Err(io::Error::last_os_error()).context("cannot move the service token to the user's session");
        }
        Ok(copy)
    }
}

/// The `TOKEN_USER` of this process, on the heap because it points into itself.
fn own_user() -> io::Result<Vec<usize>> {
    let token = own_token(TOKEN_QUERY)?;
    let mut user = vec![0usize; 16];
    let mut length = 0;
    let size = size_of_val(user.as_slice()) as u32;
    // SAFETY: the buffer is writable for its size and aligned for the `TOKEN_USER` Windows writes.
    let read =
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, user.as_mut_ptr().cast(), size, &mut length) };
    if read == 0 { Err(io::Error::last_os_error()) } else { Ok(user) }
}

/// The SID of the user running this process, in its string form.
pub fn user_sid() -> io::Result<String> {
    let user = own_user()?;
    let mut text = null_mut();
    // SAFETY: `user` holds a `TOKEN_USER`, and the string ends in NUL and is freed after the copy.
    unsafe {
        if ConvertSidToStringSidW((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// Refuses to serve as anything but `LocalSystem` on a user's desktop session, since a worker
/// with the caller's own rights would silently lose elevated windows and the UAC prompt.
pub(super) fn ensure_system_on_desktop() -> Result<()> {
    let user = own_user()?;
    let mut session = 0;
    // SAFETY: `session` is writable, and `user` holds a `TOKEN_USER`.
    let system = unsafe {
        if ProcessIdToSessionId(std::process::id(), &mut session) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        IsWellKnownSid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, WinLocalSystemSid) != 0
    };
    ensure!(system, "the worker is not running as LocalSystem");
    ensure!(session != 0, "the worker is in session 0, which has no desktop");
    info!(session, "Worker runs as LocalSystem");
    Ok(())
}
