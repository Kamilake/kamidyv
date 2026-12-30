use std::os::windows::io::AsRawHandle;
use std::time::Duration;

use anyhow::{Result, ensure};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

const HELLO: &[u8] = b"Kamidyv/1\n";

fn name(pid: u32) -> String {
    format!(r"\\.\pipe\kamidyv-control-{pid}")
}

pub(super) fn listen(pid: u32, first: bool) -> io::Result<NamedPipeServer> {
    ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true).create(name(pid))
}

pub(super) async fn serve(mut listener: NamedPipeServer, mut stopped: oneshot::Receiver<()>) -> Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            _ = clients.join_next(), if !clients.is_empty() => {}
            result = listener.connect() => {
                result?;
                let next = listen(std::process::id(), false)?;
                let mut client = std::mem::replace(&mut listener, next);
                clients.spawn(async move {
                    if client.write_all(HELLO).await.is_ok() {
                        let _ = client.read_u8().await;
                    }
                });
            }
        }
    }
    clients.shutdown().await;
    Ok(())
}

pub(crate) struct Connection(NamedPipeClient);

impl Connection {
    pub async fn stopped(&mut self) -> Result<()> {
        let count = self.0.read(&mut [0]).await?;
        ensure!(count == 0, "unexpected Kamidyv service message");
        Ok(())
    }
}

pub(super) async fn connect(pid: u32) -> Result<Connection> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut client = loop {
            match ClientOptions::new().write(false).open(name(pid)) {
                Ok(pipe) => break pipe,
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err.into()),
            }
        };
        let mut server = 0;
        if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut server) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(server == pid, "unexpected Kamidyv service PID");
        let mut hello = [0; HELLO.len()];
        client.read_exact(&mut hello).await?;
        ensure!(hello == HELLO, "incompatible Kamidyv service protocol");
        Ok(Connection(client))
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn service_stop_notifies_all_remaining_clients() {
        let pid = std::process::id();
        let listener = listen(pid, true).unwrap();
        assert!(listen(pid, true).is_err());
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(listener, stopped));
        let (first, mut second) = tokio::try_join!(connect(pid), connect(pid)).unwrap();
        drop(first);
        let mut third = connect(pid).await.unwrap();
        assert!(matches!(second.0.try_read(&mut [0]), Err(err) if err.kind() == io::ErrorKind::WouldBlock));
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(second.stopped(), third.stopped()).unwrap();
        })
        .await
        .unwrap();
        assert!(connect(pid).await.is_err());
    }
}
