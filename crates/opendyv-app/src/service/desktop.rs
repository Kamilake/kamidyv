//! Starts the `LocalSystem` worker in the signed-in user's session, from the service in session 0.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, PipeReader, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Output};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, IsWellKnownSid, PSID, SecurityImpersonation, SetTokenInformation,
    TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenLinkedToken, TokenPrimary, TokenSessionId, TokenUser, WinLocalSystemSid,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

const POLL: Duration = Duration::from_secs(1);
/// Keeps a worker that fails at once from being restarted in a tight loop.
const RESTART: Duration = Duration::from_secs(10);
const STOP_MILLIS: u32 = 20_000;
const MAX_OUTPUT: u64 = 65536;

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

/// The token the user signed in with, which UAC limits for an administrator.
fn user_token(session: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: `token` is writable, and the returned handle is owned at once.
    unsafe {
        if WTSQueryUserToken(session, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// The user's administrator token, which UAC links to the limited one they signed in with.
fn elevated_token(session: u32) -> Result<OwnedHandle> {
    let token = user_token(session).context("no user is signed in")?;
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
    // SAFETY: `user` holds a `TOKEN_USER` with a valid SID.
    unsafe { sid_text((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

pub fn is_local_system() -> io::Result<bool> {
    let user = own_user()?;
    // SAFETY: `user` holds a `TOKEN_USER` with a valid SID.
    Ok(unsafe { IsWellKnownSid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, WinLocalSystemSid) } != 0)
}

/// # Safety
/// `sid` must point to a valid SID.
pub unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: the caller vouches for `sid`, and the string ends in NUL and is freed after the copy.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(sid)
    }
}

fn own_session() -> io::Result<u32> {
    let mut session = 0;
    // SAFETY: `session` is writable.
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(session)
}

/// A command that the `LocalSystem` worker runs as the signed-in user, for that user's
/// credentials and so that a program on the user's `PATH` gets no more rights than the user.
pub struct UserProcess {
    process: OwnedHandle,
    stdout: PipeReader,
    stderr: PipeReader,
}

impl UserProcess {
    pub fn start(command: &Command) -> io::Result<Self> {
        Self::start_as(&user_token(own_session()?)?, command)
    }

    fn start_as(token: &OwnedHandle, command: &Command) -> io::Result<Self> {
        let mut line = Vec::new();
        for (index, part) in std::iter::once(command.get_program()).chain(command.get_args()).enumerate() {
            let part: Vec<u16> = part.encode_wide().collect();
            if part.contains(&u16::from(b'"')) || part.ends_with(&[u16::from(b'\\')]) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot quote a command argument"));
            }
            let spaced =
                part.is_empty() || part.iter().any(|&unit| unit == u16::from(b' ') || unit == u16::from(b'\t'));
            let quote = if index == 0 || spaced { "\"" } else { "" };
            line.extend(quote.encode_utf16().chain(part).chain(quote.encode_utf16()).chain([u16::from(b' ')]));
        }
        line.push(0);
        let mut variables: BTreeMap<OsString, OsString> =
            std::env::vars_os().map(|(key, value)| (key.to_ascii_uppercase(), value)).collect();
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => variables.insert(key.to_ascii_uppercase(), value.to_owned()),
                None => variables.remove(&key.to_ascii_uppercase()),
            };
        }
        let mut environment = Vec::new();
        for (key, value) in &variables {
            environment.extend(key.encode_wide().chain([u16::from(b'=')]).chain(value.encode_wide()).chain([0]));
        }
        environment.push(0);
        let mut desktop = wide(r"winsta0\default");
        let stdin = std::fs::File::open("NUL")?;
        let (stdout, child_stdout) = std::io::pipe()?;
        let (stderr, child_stderr) = std::io::pipe()?;
        let handles = [stdin.as_raw_handle(), child_stdout.as_raw_handle(), child_stderr.as_raw_handle()];
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desktop.as_mut_ptr(),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: handles[0],
            hStdOutput: handles[1],
            hStdError: handles[2],
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: every pointer and handle outlives the calls, and both returned handles are owned.
        unsafe {
            for handle in handles {
                if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if CreateProcessAsUserW(
                token.as_raw_handle(),
                null(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                environment.as_ptr().cast(),
                null(),
                &startup,
                &mut process,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            drop(OwnedHandle::from_raw_handle(process.hThread));
            Ok(Self { process: OwnedHandle::from_raw_handle(process.hProcess), stdout, stderr })
        }
    }

    /// Dropping the returned future stops the process.
    pub async fn output(self) -> io::Result<Output> {
        let read = |pipe: PipeReader| {
            tokio::task::spawn_blocking(move || {
                let mut bytes = Vec::new();
                pipe.take(MAX_OUTPUT + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_OUTPUT {
                    return Err(io::Error::other("excessive command output"));
                }
                Ok(bytes)
            })
        };
        let (stdout, stderr) = (read(self.stdout.try_clone()?), read(self.stderr.try_clone()?));
        let (stdout, stderr) = (stdout.await??, stderr.await??);
        let mut code = 0;
        // SAFETY: the handle is owned by `self`, and `code` is writable.
        unsafe {
            while WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_OBJECT_0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if GetExitCodeProcess(self.process.as_raw_handle(), &mut code) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Output { status: ExitStatus::from_raw(code), stdout, stderr })
    }
}

impl Drop for UserProcess {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by `self`. Ending a process that exited does nothing.
        unsafe {
            TerminateProcess(self.process.as_raw_handle(), 1);
            WaitForSingleObject(self.process.as_raw_handle(), 5_000);
        }
    }
}

/// Refuses to serve as anything but `LocalSystem` on a user's desktop session, since a worker
/// with the caller's own rights would silently lose elevated windows and the UAC prompt.
pub(super) fn ensure_system_on_desktop() -> Result<()> {
    let session = own_session()?;
    ensure!(is_local_system()?, "the worker is not running as LocalSystem");
    ensure!(session != 0, "the worker is in session 0, which has no desktop");
    info!(session, "Worker runs as LocalSystem");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_user_process_returns_its_output_and_status_and_sees_changed_variables() {
        let token = own_token(TOKEN_ALL_ACCESS).unwrap();
        let shell = std::env::var_os("ComSpec").unwrap();
        let mut command = Command::new(std::fs::canonicalize(shell).unwrap());
        command.args(["/d", "/c", "echo %KAMIDYV_TEST%& echo problem>&2& exit 3"]).env("kamidyv_test", "set");
        let output = UserProcess::start_as(&token, &command).unwrap().output().await.unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert_eq!((output.stdout.trim_ascii(), output.stderr.trim_ascii()), (&b"set"[..], &b"problem"[..]));
        let missing = UserProcess::start_as(&token, &Command::new("kamidyv-no-such-program"));
        assert_eq!(missing.err().unwrap().kind(), io::ErrorKind::NotFound);
    }
}
