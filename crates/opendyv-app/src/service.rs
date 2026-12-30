use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::sync::oneshot;
use windows_service::service::{
    Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;

mod control;
pub(crate) use control::Connection;

const NAME: &str = "Kamidyv";
const DISPLAY: &str = "Kamidyv MCP Coordinator";
const TRANSITION: Duration = Duration::from_secs(30);

define_windows_service!(dispatch, service_main);

#[derive(Debug, clap::Subcommand)]
pub enum Action {
    #[command(about = "Register this Program Files binary for automatic start and start the service")]
    Install,
    #[command(about = "Stop and unregister the service without deleting files")]
    Uninstall,
    #[command(about = "Start the installed service")]
    Start,
    #[command(about = "Stop the service and disconnect its workers")]
    Stop,
    #[command(about = "Query the Windows service without starting it")]
    Status,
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

pub async fn connect() -> Result<Option<Connection>> {
    let Some(service) = open(ServiceAccess::empty())? else { return Ok(None) };
    let state = service.query_status()?;
    match state.current_state {
        ServiceState::Stopped => Ok(None),
        ServiceState::Running => {
            let pid = state.process_id.filter(|pid| *pid != 0).context("missing Kamidyv service PID")?;
            let connection = control::connect(pid).await.context("cannot connect to Kamidyv service")?;
            Ok(Some(connection))
        }
        other => anyhow::bail!("Kamidyv service is {other:?}; retry when it is running or stopped"),
    }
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
        account_name: Some(r"NT AUTHORITY\LocalService".into()),
        account_password: None,
    })
}

fn install() -> Result<Service> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion", KEY_READ | KEY_WOW64_64KEY)?;
    let root: OsString = key.get_value("ProgramFilesDir")?;
    let info = registration(std::env::current_exe()?.canonicalize()?, &PathBuf::from(root).canonicalize()?)?;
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
            if let Err(err) = transition(&service, ServiceState::Running).await {
                if service.query_status()?.current_state == ServiceState::Stopped {
                    service.delete()?;
                }
                return Err(err);
            }
            println!("{NAME}: installed and running");
            return Ok(());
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
    let (stop, stopped) = oneshot::channel();
    let mut stop = Some(stop);
    let handler = move |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(stop) = stop.take() {
                let _ = stop.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else { return };
    let report = |state| handle.set_service_status(status(state, ServiceExitCode::Win32(0)));
    let run = || -> Result<()> {
        report(ServiceState::StartPending)?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async {
            let listener = control::listen(std::process::id(), true)?;
            report(ServiceState::Running)?;
            let result = control::serve(listener, stopped).await;
            report(ServiceState::StopPending)?;
            result
        })
    };
    let code = match run() {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(_) => ServiceExitCode::ServiceSpecific(1),
    };
    let _ = handle.set_service_status(status(ServiceState::Stopped, code));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_uses_a_dedicated_local_service_binary() {
        let root = Path::new(r"C:\Program Files");
        assert!(registration(PathBuf::from(r"C:\Temp\kamidyv.exe"), root).is_err());
        let info = registration(root.join(r"Kamidyv\kamidyv.exe"), root).unwrap();
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
        assert_eq!(info.account_name, Some(r"NT AUTHORITY\LocalService".into()));
        assert_eq!(info.launch_arguments, [OsString::from("service")]);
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
