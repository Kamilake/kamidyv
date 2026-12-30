//! The stdio proxy and the one desktop worker that every proxy shares over a named pipe.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::ptr::null_mut;
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{error, info};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

use super::{Desktop, RunOptions};
use crate::{Cli, Commands};

const PIPE: &str = r"\\.\pipe\kamidyv-worker";
/// Names another worker's pipe, or runs standalone if empty. For tests.
const PIPE_ENV: &str = "OPENDYV_WORKER_PIPE";
const PROTOCOL: u32 = 1;
const MAX_HELLO: u64 = 1 << 20;
const HANDSHAKE: Duration = Duration::from_secs(5);
const WORKER_START: Duration = Duration::from_secs(15);
/// Ends the requests, since a named pipe has no half-close. JSON never holds a raw NUL.
const END: u8 = 0;
/// Lets the signed-in user's unelevated proxies reach the elevated worker.
const ACCESS: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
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

#[derive(Serialize, Deserialize)]
struct Hello {
    protocol: u32,
    args: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Welcome {
    error: Option<String>,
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
    let hello = Hello { protocol: PROTOCOL, args, cwd: std::env::current_dir()?, env };
    send_line(&mut requests, &hello).await?;
    let welcome: Welcome = read_line(&mut responses).await.context("cannot connect to the Kamidyv worker")?;
    if let Some(error) = welcome.error {
        bail!("Kamidyv worker refused the connection: {error}");
    }
    forward(upload(requests), responses, io::stdout()).await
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
    let access: Vec<u16> = ACCESS.encode_utf16().chain([0]).collect();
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
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast());
        LocalFree(descriptor);
        pipe
    }
}

/// Serves every proxy until `stopped`, then waits for their tasks to release the desktop.
pub(crate) async fn work(stopped: impl Future<Output = ()>) -> Result<()> {
    let name = std::env::var(PIPE_ENV).unwrap_or_else(|_| PIPE.into());
    let mut listener = listen(&name, true).context("cannot open the worker pipe")?;
    let desktop = Desktop::default();
    let (stop, stopping) = watch::channel(false);
    let mut connections: Vec<std::thread::JoinHandle<()>> = Vec::new();
    info!(pid = std::process::id(), "Worker is ready");
    tokio::pin!(stopped);
    let result = loop {
        tokio::select! {
            () = &mut stopped => break Ok(()),
            connected = listener.connect() => {
                let next = connected.and_then(|()| listen(&name, false));
                let pipe = match next {
                    Ok(next) => std::mem::replace(&mut listener, next),
                    Err(err) => break Err(err.into()),
                };
                connections.retain(|connection| !connection.is_finished());
                let (runtime, desktop, stopping) =
                    (tokio::runtime::Handle::current(), desktop.clone(), stopping.clone());
                // MCP sessions are not `Send`, and a `LocalSet` forbids their `block_in_place`.
                connections.push(std::thread::spawn(move || {
                    if let Err(err) = runtime.block_on(connection(pipe, desktop, stopping)) {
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

async fn connection(pipe: NamedPipeServer, desktop: Desktop, mut stopping: watch::Receiver<bool>) -> Result<()> {
    let (requests, mut responses) = io::split(pipe);
    let mut requests = BufReader::new(UntilEnd { inner: requests, ended: false });
    let opts = match read_line(&mut requests).await.and_then(accept) {
        Ok(opts) => opts,
        Err(err) => {
            send_line(&mut responses, &Welcome { error: Some(format!("{err:#}")) }).await?;
            return Err(err);
        }
    };
    send_line(&mut responses, &Welcome { error: None }).await?;
    let stopped = async move {
        let _ = stopping.wait_for(|stopping| *stopping).await;
        Ok(())
    };
    super::run_on(opts, requests, responses, desktop, stopped).await
}

fn accept(hello: Hello) -> Result<RunOptions> {
    ensure!(
        hello.protocol == PROTOCOL,
        "it speaks protocol {PROTOCOL}, not {}; use the same Kamidyv version for the service and MCP",
        hello.protocol
    );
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
            protocol: PROTOCOL,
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
        assert!(accept(Hello { protocol: PROTOCOL + 1, ..hello(&["mcp"], &[]) }).is_err());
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
