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

pub(crate) async fn run(local: bool, opts: RunOptions) -> Result<()> {
    if local && let Some(worker) = std::env::var_os(WORKER) {
        let (parent, id) = worker.to_str().and_then(|value| value.split_once(':')).context("invalid MCP worker")?;
        let (parent, id) = (parent.parse()?, Uuid::parse_str(id)?);
        let requests = connect(id, "in", true, parent)?;
        let responses = connect(id, "out", false, parent)?;
        return super::run_on(opts, requests, responses).await;
    }

    let service = if local {
        None
    } else if let Some(connection) = crate::service::connect().await? {
        Some(connection)
    } else {
        return super::run(opts).await;
    };
    proxy(service).await
}

async fn proxy(service: Option<crate::service::Connection>) -> Result<()> {
    let id = Uuid::new_v4();
    let requests = listen(id, "in", false)?;
    let responses = listen(id, "out", true)?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .args(service.is_some().then_some("--local-worker"))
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
    let stopped = async move {
        match service {
            Some(mut connection) => connection.stopped().await,
            None => std::future::pending().await,
        }
    };
    let transferred = forward(upload(requests), stopped, responses, io::stdout()).await;
    let status = child.wait().await?;
    transferred?;
    ensure!(status.success(), "MCP worker exited with {status}");
    Ok(())
}

async fn forward(
    upload: impl Future<Output = io::Result<()>>,
    stopped: impl Future<Output = Result<()>>,
    mut responses: impl io::AsyncRead + Unpin,
    mut output: impl io::AsyncWrite + Unpin,
) -> Result<()> {
    let download = async {
        io::copy(&mut responses, &mut output).await?;
        output.flush().await
    };
    tokio::pin!(download);
    let result = tokio::select! {
        result = upload => result.map_err(anyhow::Error::from),
        result = stopped => result,
        result = &mut download => return Ok(result?),
    };
    download.await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn service_stop_closes_worker_input_before_draining_its_final_response() {
        let (mut requests, mut worker_input) = io::duplex(8);
        let (mut worker_output, responses) = io::duplex(8);
        let (mut stop, mut stopped) = io::duplex(1);
        let mut output = Vec::new();
        let send = async move {
            requests.write_all(b"request").await?;
            std::future::pending().await
        };
        let shutdown = async move {
            stopped.read_u8().await?;
            Ok(())
        };
        let worker = async move {
            let mut buffer = [0; 7];
            worker_input.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"request");
            stop.write_u8(1).await.unwrap();
            assert_eq!(worker_input.read(&mut buffer).await.unwrap(), 0);
            worker_output.write_all(b"cancelled").await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(forward(send, shutdown, responses, &mut output), worker);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(output, b"cancelled");
    }
}
