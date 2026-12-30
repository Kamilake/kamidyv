use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use windows_service::service::{
    Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;

mod desktop;

pub use desktop::{UserProcess, is_local_system, sid_text, user_sid};

const NAME: &str = "Kamidyv";
const DISPLAY: &str = "Kamidyv Desktop Worker";
const TRANSITION: Duration = Duration::from_secs(30);
const WATCH: Duration = Duration::from_millis(500);

define_windows_service!(dispatch, service_main);

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    #[command(about = "Register this Program Files binary for automatic start and start the service")]
    Install,
    #[command(about = "Stop and unregister the service without deleting files")]
    Uninstall,
    #[command(about = "Start the installed service")]
    Start,
    #[command(about = "Stop the service and its worker, cancelling any task")]
    Stop,
    #[command(about = "Query the Windows service without starting it")]
    Status,
    #[command(hide = true)]
    Worker {
        #[arg(long)]
        service_pid: Option<u32>,
    },
}

/// Where `directories` finds a user's sign-in and settings, as a variable to set, the variable
/// that holds the folder's root, and the path below it.
const USER_FOLDERS: [(&str, &str, &str); 2] =
    [("CODEX_HOME", "USERPROFILE", ".codex"), ("OPENDYV_CONFIG_DIR", "APPDATA", r"opendyv\config")];

/// Points the `LocalSystem` worker at the folders of the user whose environment it was started
/// with, since its own account has a profile of its own. Call before any other thread starts.
pub fn adopt_user_folders(action: Option<&Action>) {
    if !matches!(action, Some(Action::Worker { service_pid: Some(_) })) {
        return;
    }
    for (key, root, path) in USER_FOLDERS {
        if let (None, Some(root)) = (std::env::var_os(key), std::env::var_os(root)) {
            // SAFETY: `main` calls this before it starts a thread.
            unsafe { std::env::set_var(key, PathBuf::from(root).join(path)) };
        }
    }
}

/// The service and its worker have no console, so they log beside the binary.
pub fn log_file(action: Option<&Action>) -> Option<std::fs::File> {
    let name = match action {
        None => "service.log",
        Some(Action::Worker { service_pid: Some(_) }) => "worker.log",
        Some(_) => return None,
    };
    std::fs::File::create(std::env::current_exe().ok()?.with_file_name(name)).ok()
}

fn open(access: ServiceAccess) -> Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(NAME, ServiceAccess::QUERY_STATUS | access) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(err)) if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            Ok(None)
        }
        Err(err) => Err(err).context("cannot open the Kamidyv Windows service"),
    }
}

/// Whether MCP has to use the worker. An installed service that is down is an error, because
/// running with the user's own rights instead would silently lose elevated windows.
pub fn in_use() -> Result<bool> {
    let Some(service) = open(ServiceAccess::empty())? else { return Ok(false) };
    let state = service.query_status()?.current_state;
    ensure!(
        matches!(state, ServiceState::Running | ServiceState::StartPending),
        "the {NAME} service is installed but {state:?}; start it, or uninstall it to run MCP without it"
    );
    Ok(true)
}

async fn worker(service_pid: Option<u32>) -> Result<()> {
    let Some(pid) = service_pid else {
        return crate::mcp::shared_worker::work(std::future::pending()).await;
    };
    desktop::ensure_system_on_desktop()?;
    opendyv_platform::follow_input_desktop();
    let service = open(ServiceAccess::empty())?.context("the service is not installed")?;
    let stopped = async {
        while service.query_status().is_ok_and(|status| status.process_id == Some(pid)) {
            tokio::time::sleep(WATCH).await;
        }
    };
    crate::mcp::shared_worker::work(stopped).await
}

fn registration(exe: PathBuf, program_files: &Path) -> Result<ServiceInfo> {
    ensure!(
        exe.parent() == Some(program_files.join(NAME).as_path()),
        "install from the administrator-managed Kamidyv directory in Program Files"
    );
    Ok(ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["service".into()],
        dependencies: Vec::new(),
        // LocalSystem, the only account that may take a signed-in user's token.
        account_name: None,
        account_password: None,
    })
}

fn program_files() -> Result<PathBuf> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion", KEY_READ | KEY_WOW64_64KEY)?;
    let root: OsString = key.get_value("ProgramFilesDir")?;
    Ok(root.into())
}

/// Whether `exe`, a canonical path, is in the directory that the service is installed from.
pub fn owns(exe: &Path) -> bool {
    program_files().and_then(|root| Ok(root.canonicalize()?)).is_ok_and(|root| exe.parent() == Some(&root.join(NAME)))
}

/// The secret that the worker and MCP clients prove to each other that they hold.
pub fn key_file() -> Result<PathBuf> {
    Ok(program_files()?.join(NAME).join("worker.key"))
}

fn install() -> Result<Service> {
    let info = registration(std::env::current_exe()?.canonicalize()?, &program_files()?.canonicalize()?)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    Ok(manager.create_service(&info, ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::DELETE)?)
}

async fn transition(service: &Service, target: ServiceState) -> Result<()> {
    let state = service.query_status()?.current_state;
    if state == target {
        return Ok(());
    }
    match (state, target) {
        (ServiceState::Stopped, ServiceState::Running) => service.start::<&str>(&[])?,
        (ServiceState::Running, ServiceState::Stopped) => {
            service.stop()?;
        }
        (ServiceState::StartPending, ServiceState::Running) | (ServiceState::StopPending, ServiceState::Stopped) => {}
        _ => anyhow::bail!("cannot change {NAME} from {state:?} to {target:?}"),
    }
    tokio::time::timeout(TRANSITION, async {
        loop {
            let status = service.query_status()?;
            if status.current_state == target {
                return Ok(());
            }
            ensure!(status.current_state != ServiceState::Stopped, "{NAME} startup failed: {:?}", status.exit_code);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {NAME} to reach {target:?}"))?
}

pub async fn run(action: Option<Action>) -> Result<()> {
    let Some(action) = action else {
        return service_dispatcher::start(NAME, dispatch)
            .context("start this service through Windows Service Control Manager");
    };
    let access = match action {
        Action::Status => ServiceAccess::empty(),
        Action::Start => ServiceAccess::START | ServiceAccess::QUERY_CONFIG,
        Action::Stop => ServiceAccess::STOP | ServiceAccess::QUERY_CONFIG,
        Action::Uninstall => ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_CONFIG,
        Action::Install => {
            let service = install()?;
            let started = async {
                crate::mcp::shared_worker::create_key(&key_file()?, &user_sid()?)?;
                transition(&service, ServiceState::Running).await
            };
            if let Err(err) = started.await {
                if service.query_status()?.current_state == ServiceState::Stopped {
                    service.delete()?;
                }
                return Err(err);
            }
            println!("{NAME}: installed and running");
            return Ok(());
        }
        Action::Worker { service_pid } => {
            return worker(service_pid).await.inspect_err(|err| tracing::error!("Worker failed: {err:#}"));
        }
    };
    let Some(service) = open(access)? else {
        ensure!(matches!(action, Action::Status | Action::Uninstall), "{NAME} is not installed");
        println!("{NAME}: not installed");
        return Ok(());
    };
    if !matches!(action, Action::Status) {
        ensure!(service.query_config()?.display_name == DISPLAY, "different service registered as {NAME}");
        let target = if matches!(action, Action::Start) { ServiceState::Running } else { ServiceState::Stopped };
        transition(&service, target).await?;
        if matches!(action, Action::Uninstall) {
            service.delete()?;
            match std::fs::remove_file(key_file()?) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Err(err).context("cannot delete the worker key");
                }
                _ => {}
            }
            println!("{NAME}: marked for removal");
            return Ok(());
        }
    }
    println!("{NAME}: {:?}", service.query_status()?.current_state);
    Ok(())
}

fn status(state: ServiceState, exit_code: ServiceExitCode) -> ServiceStatus {
    let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint: u32::from(pending),
        wait_hint: if pending { TRANSITION } else { Duration::ZERO },
        process_id: None,
    }
}

fn service_main(_: Vec<OsString>) {
    let (stop, stopped) = std::sync::mpsc::channel();
    let handler = move |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else { return };
    let report = |state| {
        if let Err(err) = handle.set_service_status(status(state, ServiceExitCode::Win32(0))) {
            tracing::warn!("Cannot report {state:?}: {err}");
        }
    };
    report(ServiceState::Running);
    let worker = desktop::supervise(&stopped);
    // The worker winds down once it sees this state, and dropping it waits for that.
    report(ServiceState::StopPending);
    drop(worker);
    report(ServiceState::Stopped);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_runs_a_program_files_binary_as_local_system() {
        let root = Path::new(r"C:\Program Files");
        assert!(registration(PathBuf::from(r"C:\Temp\kamidyv.exe"), root).is_err());
        let info = registration(root.join(r"Kamidyv\kamidyv.exe"), root).unwrap();
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
        assert_eq!(info.account_name, None, "LocalSystem");
        assert_eq!(info.launch_arguments, [OsString::from("service")]);
    }

    #[test]
    fn a_worker_that_is_not_local_system_refuses_to_serve() {
        let err = desktop::ensure_system_on_desktop().unwrap_err().to_string();
        assert!(err.contains("LocalSystem"), "{err}");
    }

    #[test]
    fn a_user_folder_is_adopted_only_by_the_services_worker() {
        assert!(USER_FOLDERS.iter().all(|(key, root, _)| key != root && std::env::var_os(root).is_some()));
        adopt_user_folders(Some(&Action::Worker { service_pid: None }));
        adopt_user_folders(Some(&Action::Status));
        assert!(std::env::var_os("OPENDYV_CONFIG_DIR").is_none());
    }

    #[test]
    fn only_running_accepts_stop_and_shutdown() {
        for state in
            [ServiceState::StartPending, ServiceState::Running, ServiceState::StopPending, ServiceState::Stopped]
        {
            let report = status(state, ServiceExitCode::Win32(0));
            assert_eq!(report.controls_accepted.is_empty(), state != ServiceState::Running);
            assert_eq!(report.wait_hint.is_zero(), matches!(state, ServiceState::Running | ServiceState::Stopped));
        }
    }
}
