use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::process::Stdio;

use anyhow::{Context, Result, ensure};
use tokio::io::{self, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::process::Command;
use uuid::Uuid;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

use super::RunOptions;

const WORKER: &str = "OPENDYV_INTERNAL_MCP_WORKER";

fn name(id: Uuid, direction: &str) -> String {
    format!(r"\\.\pipe\opendyv-mcp-{id}-{direction}")
}

fn listen(id: Uuid, direction: &str, inbound: bool) -> io::Result<NamedPipeServer> {
    ServerOptions::new()
        .first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true)
        .access_inbound(inbound)
        .access_outbound(!inbound)
        .create(name(id, direction))
}

async fn accept(pipe: &NamedPipeServer, child: u32) -> Result<()> {
    pipe.connect().await?;
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(pid == child, "unexpected MCP pipe client");
    Ok(())
}

fn connect(id: Uuid, direction: &str, read: bool, parent: u32) -> Result<NamedPipeClient> {
    let pipe = ClientOptions::new().read(read).write(!read).open(name(id, direction))?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(pid == parent, "unexpected MCP pipe server");
    Ok(pipe)
}

async fn upload(mut requests: NamedPipeServer) -> io::Result<()> {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
    std::thread::Builder::new().name("mcp-stdin".into()).spawn(move || {
        let mut input = std::io::stdin().lock();
        let mut buffer = [0; 8192];
        loop {
            match input.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if sender.blocking_send(Ok(buffer[..count].to_vec())).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = sender.blocking_send(Err(err));
                    break;
                }
            }
        }
    })?;
    while let Some(chunk) = receiver.recv().await {
        requests.write_all(&chunk?).await?;
    }
    Ok(())
}

pub(crate) async fn run(opts: RunOptions) -> Result<()> {
    if let Some(worker) = std::env::var_os(WORKER) {
        let (parent, id) = worker.to_str().and_then(|value| value.split_once(':')).context("invalid MCP worker")?;
        let (parent, id) = (parent.parse()?, Uuid::parse_str(id)?);
        let requests = connect(id, "in", true, parent)?;
        let responses = connect(id, "out", false, parent)?;
        return super::run_on(opts, requests, responses).await;
    }

    let id = Uuid::new_v4();
    let requests = listen(id, "in", false)?;
    let mut responses = listen(id, "out", true)?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .env(WORKER, format!("{}:{id}", std::process::id()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().context("MCP worker did not start")?;
    tokio::select! {
        status = child.wait() => anyhow::bail!("MCP worker exited before connecting: {}", status?),
        connected = async { tokio::try_join!(accept(&requests, pid), accept(&responses, pid)) } => { connected?; }
    }
    let download = async move {
        let mut stdout = io::stdout();
        io::copy(&mut responses, &mut stdout).await?;
        stdout.flush().await
    };
    let transferred = async {
        tokio::pin!(download);
        tokio::select! {
            result = upload(requests) => {
                result?;
                download.await
            }
            result = &mut download => result,
        }
    }
    .await;
    let status = child.wait().await?;
    transferred?;
    ensure!(status.success(), "MCP worker exited with {status}");
    Ok(())
}
