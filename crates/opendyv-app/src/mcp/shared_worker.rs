//! The stdio proxy and the one desktop worker that every proxy shares over a named pipe.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::ptr::null_mut;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Parser;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{error, info};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};

use super::{Desktop, RunOptions};
use crate::{Cli, Commands};

const PIPE: &str = r"\\.\pipe\kamidyv-worker";
/// Names another worker's pipe, or runs standalone if empty. For tests.
const PIPE_ENV: &str = "OPENDYV_WORKER_PIPE";
/// Names the key file of the worker that `PIPE_ENV` names.
const KEY_ENV: &str = "OPENDYV_WORKER_KEY";
const PROTOCOL: u32 = 2;
const WORKER: &[u8] = b"worker";
const CLIENT: &[u8] = b"client";
const KEY_LENGTH: usize = 64;
const MAX_HELLO: u64 = 1 << 20;
const HANDSHAKE: Duration = Duration::from_secs(5);
const WORKER_START: Duration = Duration::from_secs(15);
/// Ends the requests, since a named pipe has no half-close. JSON never holds a raw NUL.
const END: u8 = 0;
/// Lets unelevated proxies read and write the pipe, but not add an instance and pose as the
/// worker. The owner's entry is for a test's worker, which the user runs.
const ACCESS: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
/// Read from the process environment, which every connection to the worker shares.
const SHARED_ENV: [&str; 8] = [
    "OPENDYV_ACCESS_TOKEN",
    "OPENDYV_ACCOUNT_ID",
    "MYDIVE_ACCESS_TOKEN",
    "MYDIVE_ACCOUNT_ID",
    "OPENDYV_CONFIG_DIR",
    "OPENDYV_SIGNALING_URL",
    "OPENDYV_BACKEND_URL",
    "CODEX_HOME",
];

/// The worker answers with a `Result<Challenge, String>`.
#[derive(Serialize, Deserialize)]
struct Greeting {
    protocol: u32,
    #[serde(default)]
    nonce: Uuid,
}

#[derive(Serialize, Deserialize)]
struct Challenge {
    nonce: Uuid,
    proof: Vec<u8>,
}

/// The worker answers with a `Result<(), String>`.
#[derive(Serialize, Deserialize)]
struct Hello {
    proof: Vec<u8>,
    args: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
}

/// What `side` sends to prove that it holds the key, without sending the key.
fn proof(key: &[u8], side: &[u8], client: Uuid, worker: Uuid) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in [side, client.as_bytes().as_slice(), worker.as_bytes().as_slice()] {
        mac.update(part);
    }
    mac
}

fn read_key() -> Result<Vec<u8>> {
    let path = match std::env::var_os(PIPE_ENV) {
        Some(_) => std::env::var_os(KEY_ENV).with_context(|| format!("{PIPE_ENV} needs {KEY_ENV}"))?.into(),
        None => crate::service::key_file()?,
    };
    let key = std::fs::read(&path).with_context(|| {
        format!("cannot read the worker key {}; reinstall the service as the user who runs MCP", path.display())
    })?;
    ensure!(key.len() == KEY_LENGTH, "the worker key {} is damaged; reinstall the service", path.display());
    Ok(key)
}

/// Writes a new key that only administrators and the user with the SID `reader` can read.
pub(crate) fn create_key(path: &Path, reader: &str) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err).context("cannot replace the worker key"),
        _ => {}
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let access = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{reader})");
    let mut file = with_access(&access, |attributes| {
        // SAFETY: `name` ends in NUL, and the returned handle is owned at once.
        unsafe {
            let file =
                CreateFileW(name.as_ptr(), GENERIC_WRITE, 0, attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
            if file == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(std::fs::File::from_raw_handle(file))
        }
    })
    .context("cannot create the worker key")?;
    Ok(write!(file, "{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())?)
}

pub(crate) async fn run(opts: RunOptions) -> Result<()> {
    let pipe = match std::env::var(PIPE_ENV) {
        Ok(name) => (!name.is_empty()).then_some(name),
        Err(_) => crate::service::in_use()?.then(|| PIPE.to_owned()),
    };
    match pipe {
        Some(name) => proxy(&name).await,
        None => super::run(opts).await,
    }
}

async fn proxy(name: &str) -> Result<()> {
    let key = read_key()?;
    let pipe = timeout(WORKER_START, open(name)).await.map_err(|_| {
        anyhow!("no Kamidyv worker is running; sign in to the desktop or check service.log beside the service binary")
    })??;
    let (responses, mut requests) = io::split(pipe);
    let mut responses = BufReader::new(responses);
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| anyhow!("MCP arguments must be valid Unicode")))
        .collect::<Result<_>>()?;
    let env = SHARED_ENV.iter().filter_map(|key| Some(((*key).to_owned(), std::env::var(key).ok()?))).collect();
    let cwd = std::env::current_dir()?;
    let proof = challenge(&mut responses, &mut requests, &key).await?;
    send_line(&mut requests, &Hello { proof, args, cwd, env }).await?;
    read_reply::<()>(&mut responses).await?;
    forward(upload(requests), responses, io::stdout()).await
}

/// Checks that the worker holds the key, and returns the proof that this client does too.
async fn challenge(
    responses: &mut (impl io::AsyncBufRead + Unpin),
    requests: &mut (impl AsyncWrite + Unpin),
    key: &[u8],
) -> Result<Vec<u8>> {
    let nonce = Uuid::new_v4();
    send_line(requests, &Greeting { protocol: PROTOCOL, nonce }).await?;
    let worker: Challenge = read_reply(responses).await?;
    proof(key, WORKER, nonce, worker.nonce)
        .verify_slice(&worker.proof)
        .map_err(|_| anyhow!("the Kamidyv worker does not hold this computer's worker key"))?;
    Ok(proof(key, CLIENT, nonce, worker.nonce).finalize().into_bytes().to_vec())
}

async fn read_reply<T: for<'de> Deserialize<'de>>(responses: &mut (impl io::AsyncBufRead + Unpin)) -> Result<T> {
    read_line::<Result<T, String>>(responses)
        .await
        .context("cannot connect to the Kamidyv worker")?
        .map_err(|err| anyhow!("Kamidyv worker refused the connection: {err}"))
}

async fn open(name: &str) -> io::Result<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(name) {
            Err(err)
                if [ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY]
                    .map(|code| Some(code as i32))
                    .contains(&err.raw_os_error()) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            result => return result,
        }
    }
}

async fn send_line(writer: &mut (impl AsyncWrite + Unpin), message: &impl Serialize) -> Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    Ok(writer.write_all(&line).await?)
}

async fn read_line<T: for<'de> Deserialize<'de>>(reader: &mut (impl io::AsyncBufRead + Unpin)) -> Result<T> {
    let mut line = Vec::new();
    timeout(HANDSHAKE, reader.take(MAX_HELLO).read_until(b'\n', &mut line)).await.context("handshake timed out")??;
    ensure!(line.ends_with(b"\n"), "handshake ended early");
    Ok(serde_json::from_slice(&line)?)
}

/// Reads stdin on its own thread, because Tokio's stdin would keep the process from exiting.
async fn upload(mut requests: impl AsyncWrite + Unpin) -> io::Result<()> {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
    std::thread::Builder::new().name("mcp-stdin".into()).spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut buffer = [0; 8192];
        loop {
            let chunk = match input.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => Ok(buffer[..count].to_vec()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => Err(err),
            };
            let failed = chunk.is_err();
            if sender.blocking_send(chunk).is_err() || failed {
                break;
            }
        }
    })?;
    while let Some(chunk) = receiver.recv().await {
        requests.write_all(&chunk?).await?;
    }
    requests.write_all(&[END]).await
}

async fn forward(
    upload: impl Future<Output = io::Result<()>>,
    mut responses: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let download = async {
        io::copy(&mut responses, &mut output).await?;
        output.flush().await
    };
    tokio::pin!(download);
    tokio::select! {
        biased;
        result = &mut download => {
            result?;
            bail!("the Kamidyv worker closed the connection");
        }
        result = upload => result.context("cannot send requests to the Kamidyv worker")?,
    }
    Ok(download.await?)
}

fn listen(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    with_access(ACCESS, |attributes| {
        // SAFETY: `with_access` passes attributes that are valid during this call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(name, attributes.cast())
        }
    })
}

/// Calls `create` with security attributes made from the SDDL string `access`.
fn with_access<T>(access: &str, create: impl FnOnce(*mut SECURITY_ATTRIBUTES) -> io::Result<T>) -> io::Result<T> {
    let access: Vec<u16> = access.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: `access` ends in NUL, and the descriptor outlives the call that reads it.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            access.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let created = create(&raw mut attributes);
        LocalFree(descriptor);
        created
    }
}

/// Serves every proxy until `stopped`, then waits for their tasks to release the desktop.
pub(crate) async fn work(stopped: impl Future<Output = ()>) -> Result<()> {
    let name = std::env::var(PIPE_ENV).unwrap_or_else(|_| PIPE.into());
    let key: Arc<[u8]> = read_key()?.into();
    let mut listener = listen(&name, true).context("cannot open the worker pipe")?;
    let desktop = Desktop::default();
    let (stop, stopping) = watch::channel(false);
    let mut connections: Vec<std::thread::JoinHandle<()>> = Vec::new();
    info!(pid = std::process::id(), "Worker is ready");
    let replaced = async {
        super::REPLACED.notified().await;
        desktop.lock().await
    };
    tokio::pin!(stopped, replaced);
    let result = loop {
        tokio::select! {
            () = &mut stopped => break Ok(()),
            _idle = &mut replaced => {
                info!("An update replaced the binary; exiting so that the service starts the new one");
                break Ok(());
            }
            connected = listener.connect() => {
                let next = connected.and_then(|()| listen(&name, false));
                let pipe = match next {
                    Ok(next) => std::mem::replace(&mut listener, next),
                    Err(err) => break Err(err.into()),
                };
                connections.retain(|connection| !connection.is_finished());
                let (runtime, key, desktop, stopping) =
                    (tokio::runtime::Handle::current(), key.clone(), desktop.clone(), stopping.clone());
                // MCP sessions are not `Send`, and a `LocalSet` forbids their `block_in_place`.
                connections.push(std::thread::spawn(move || {
                    if let Err(err) = runtime.block_on(connection(pipe, &key, desktop, stopping)) {
                        error!("MCP connection failed: {err:#}");
                    }
                }));
            }
        }
    };
    stop.send_replace(true);
    tokio::task::spawn_blocking(move || {
        for connection in connections {
            let _ = connection.join();
        }
    })
    .await?;
    result
}

async fn connection(
    pipe: NamedPipeServer,
    key: &[u8],
    desktop: Desktop,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    let (requests, mut responses) = io::split(pipe);
    let mut requests = BufReader::new(UntilEnd { inner: requests, ended: false });
    let opts = match admit(&mut requests, &mut responses, key).await.and_then(accept) {
        Ok(opts) => opts,
        Err(err) => {
            send_line(&mut responses, &Err::<(), _>(format!("{err:#}"))).await?;
            return Err(err);
        }
    };
    send_line(&mut responses, &Ok::<(), String>(())).await?;
    let stopped = async move {
        let _ = stopping.wait_for(|stopping| *stopping).await;
        Ok(())
    };
    super::run_on(opts, requests, responses, desktop, stopped).await
}

/// Proves to the client that this worker holds the key, and returns its request once it did too.
async fn admit(
    requests: &mut (impl io::AsyncBufRead + Unpin),
    responses: &mut (impl AsyncWrite + Unpin),
    key: &[u8],
) -> Result<Hello> {
    let client: Greeting = read_line(requests).await?;
    ensure!(
        client.protocol == PROTOCOL,
        "it speaks protocol {PROTOCOL}, not {}; use the same Kamidyv version for the service and MCP",
        client.protocol
    );
    let nonce = Uuid::new_v4();
    let own = proof(key, WORKER, client.nonce, nonce).finalize().into_bytes().to_vec();
    send_line(responses, &Ok::<_, String>(Challenge { nonce, proof: own })).await?;
    let hello: Hello = read_line(requests).await?;
    proof(key, CLIENT, client.nonce, nonce)
        .verify_slice(&hello.proof)
        .map_err(|_| anyhow!("the client does not hold the worker key"))?;
    Ok(hello)
}

fn accept(hello: Hello) -> Result<RunOptions> {
    for (key, value) in &hello.env {
        ensure!(
            std::env::var(key).is_ok_and(|own| own == *value),
            "{key} is set for this MCP client only; the shared worker reads it from the user environment"
        );
    }
    let cli = Cli::try_parse_from(std::iter::once("opendyv".to_owned()).chain(hello.args))?;
    let Commands::Mcp(args) = cli.command else { bail!("only `mcp` can use the worker") };
    let mut opts = RunOptions::from(args);
    opts.context_file = opts.context_file.map(|path| hello.cwd.join(path));
    Ok(opts)
}

struct UntilEnd<R> {
    inner: R,
    ended: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for UntilEnd<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if let Some(at) = buf.filled()[start..].iter().position(|&byte| byte == END) {
            self.ended = true;
            buf.set_filled(start + at);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(args: &[&str], env: &[(&str, &str)]) -> Hello {
        Hello {
            proof: Vec::new(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
            cwd: r"C:\work".into(),
            env: env.iter().map(|(key, value)| ((*key).into(), (*value).into())).collect(),
        }
    }

    #[test]
    fn a_connection_keeps_its_own_flags_and_directory() {
        let opts = accept(hello(&["mcp", "--dry-run", "--context-file", "notes.txt"], &[])).unwrap();
        assert!(opts.dry_run);
        assert_eq!(opts.context_file, Some(r"C:\work\notes.txt".into()));
        assert!(!accept(hello(&["mcp"], &[])).unwrap().dry_run);
        assert!(accept(hello(&["doctor"], &[])).is_err());
    }

    #[tokio::test]
    async fn only_two_sides_with_the_same_key_connect() {
        for (client_key, worker_key) in [("same", "same"), ("one", "other")] {
            let (client, worker) = io::duplex(4096);
            let client = async move {
                let (responses, mut requests) = io::split(client);
                let proof = challenge(&mut BufReader::new(responses), &mut requests, client_key.as_bytes()).await?;
                send_line(&mut requests, &Hello { proof, ..hello(&["mcp"], &[]) }).await
            };
            let worker = async move {
                let (requests, mut responses) = io::split(worker);
                admit(&mut BufReader::new(requests), &mut responses, worker_key.as_bytes()).await
            };
            let (client, worker) = tokio::join!(client, worker);
            assert_eq!(client.is_ok(), client_key == worker_key);
            assert_eq!(worker.is_ok(), client_key == worker_key);
        }
    }

    #[tokio::test]
    async fn the_worker_refuses_a_client_without_the_key_or_with_another_protocol() {
        for (protocol, reason) in [(PROTOCOL, "key"), (PROTOCOL + 1, "protocol")] {
            let (mut client, worker) = io::duplex(4096);
            send_line(&mut client, &Greeting { protocol, nonce: Uuid::new_v4() }).await.unwrap();
            send_line(&mut client, &hello(&["mcp"], &[])).await.unwrap();
            let (requests, mut responses) = io::split(worker);
            let refused = admit(&mut BufReader::new(requests), &mut responses, b"key").await;
            let err = refused.err().unwrap().to_string();
            assert!(err.contains(reason), "{err}");
        }
    }

    #[test]
    fn a_new_key_replaces_the_old_one_and_its_reader_can_read_it() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("worker.key");
        let reader = crate::service::user_sid().unwrap();
        let [first, second] = [(); 2].map(|()| {
            create_key(&path, &reader).unwrap();
            std::fs::read(&path).unwrap()
        });
        assert_eq!(first.len(), KEY_LENGTH);
        assert_ne!(first, second);
        create_key(&path, "SY").unwrap();
        assert_eq!(std::fs::read(&path).unwrap_err().kind(), io::ErrorKind::PermissionDenied, "run unelevated");
    }

    #[test]
    fn a_differing_environment_is_refused_without_its_value() {
        let err = accept(hello(&["mcp"], &[("MYDIVE_ACCESS_TOKEN", "synthetic-secret")])).err().unwrap().to_string();
        assert!(err.contains("MYDIVE_ACCESS_TOKEN") && !err.contains("synthetic-secret"), "{err}");
    }

    #[tokio::test]
    async fn the_end_marker_closes_requests_but_not_responses() {
        let (mut client, server) = io::duplex(64);
        client.write_all(b"request\n\0ignored").await.unwrap();
        let (requests, mut responses) = io::split(server);
        let mut seen = Vec::new();
        UntilEnd { inner: requests, ended: false }.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"request\n");
        responses.write_all(b"final").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"final");
    }
}
