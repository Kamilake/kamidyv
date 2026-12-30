use std::fs::{self, File};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{addr_of_mut, null_mut};

use anyhow::{Context, Result, ensure};
use tempfile::{Builder, NamedTempFile};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GENERIC_EXECUTE, GENERIC_READ, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinCreatorOwnerSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(super) fn winget_owns(exe: &Path) -> io::Result<bool> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    for (hive, view) in [
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
    ] {
        let entries = match RegKey::predef(hive)
            .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Uninstall", KEY_READ | view)
        {
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for name in entries.enum_keys() {
            let entry = entries.open_subkey_with_flags(name?, KEY_READ | view)?;
            if super::install::portable_install(exe, |key| entry.get_value(key))? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(super) fn preflight(dir: &Path, image: &File) -> Result<(File, File)> {
    let directory = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    private(&directory)?;
    private(image)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".opendyv-update.lock"))
        .context("cannot write to the installation directory")?;
    Ok((directory, lock))
}

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const READ_ONLY: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;

/// Refuses a file or directory that anyone but this user, administrators and Windows can change.
pub(super) fn private(file: &File) -> Result<()> {
    let mut token = null_mut();
    let mut user = [0usize; 32];
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    let mut length = 0;
    // The token buffer owns the user SID. GetSecurityInfo owns the other SIDs until LocalFree.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let token = OwnedHandle::from_raw_handle(token);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            std::mem::size_of_val(&user) as u32,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let user_sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let error = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        );
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32).into());
        }
        let trusted = |sid: PSID| {
            EqualSid(sid, user_sid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || crate::service::sid_text(sid).is_ok_and(|sid| sid == TRUSTED_INSTALLER)
        };
        let safe = !owner.is_null()
            && trusted(owner)
            && !acl.is_null()
            && (0..(*acl).AceCount).all(|index| {
                let mut ace = null_mut();
                if GetAce(acl, index.into(), &mut ace) == 0
                    || u32::from((*ace.cast::<ACE_HEADER>()).AceType) != ACCESS_ALLOWED_ACE_TYPE
                {
                    return false;
                }
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                let sid = addr_of_mut!((*ace).SidStart).cast();
                (*ace).Mask & !READ_ONLY == 0 || trusted(sid) || IsWellKnownSid(sid, WinCreatorOwnerSid) != 0
            });
        LocalFree(descriptor);
        ensure!(safe, "update requires a Windows installation that no other user can change, update manually");
    }
    Ok(())
}

#[test]
fn only_a_folder_that_other_users_cannot_change_is_private() {
    let check = |key| {
        let folder = std::env::var_os(key).unwrap();
        private(&File::options().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(folder).unwrap())
    };
    check("ProgramFiles").unwrap();
    assert!(check("PUBLIC").is_err());
}

pub(super) fn stage(dir: &Path) -> io::Result<NamedTempFile> {
    Builder::new().prefix(".opendyv-").suffix(".exe").make_in(dir, |path| {
        File::options()
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_DELETE)
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
            .open(path)
    })
}

pub(super) fn replace(staged: NamedTempFile, target: &Path) -> Result<()> {
    match rename(staged.as_file(), target, true) {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            let previous = target.with_extension(format!("opendyv-recovery-{}", uuid::Uuid::new_v4()));
            swap(target, &previous, || rename(staged.as_file(), target, false))
        }
        result => Ok(result?),
    }
}

fn swap(target: &Path, previous: &Path, publish: impl FnOnce() -> io::Result<()>) -> Result<()> {
    fs::rename(target, previous).context("cannot move the running executable aside")?;
    if let Err(error) = publish() {
        fs::rename(previous, target).with_context(|| {
            format!("installation failed ({error}); restore the previous executable from {}", previous.display())
        })?;
        return Err(error).context("previous installation restored");
    }
    let retired = target.with_extension("opendyv-old");
    if fs::remove_file(previous).is_err() && fs::rename(previous, &retired).is_err() {
        tracing::warn!(path = %previous.display(), "Could not clean up the previous executable");
    }
    Ok(())
}

fn rename(file: &File, target: &Path, overwrite: bool) -> io::Result<()> {
    use std::mem::{offset_of, size_of, size_of_val};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_RENAME_INFO, FileRenameInfoEx, SetFileInformationByHandle};
    use windows_sys::Win32::System::WindowsProgramming::{
        FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
    };

    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let length = size_of_val(name.as_slice());
    let bytes = size_of::<FILE_RENAME_INFO>() + length;
    let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // FILE_RENAME_INFO ends in a variable-length UTF-16 name. The zeroed allocation is pointer-aligned.
    let ok = unsafe {
        (*info).Anonymous.Flags =
            if overwrite { FILE_RENAME_FLAG_POSIX_SEMANTICS | FILE_RENAME_FLAG_REPLACE_IF_EXISTS } else { 0 };
        (*info).FileNameLength = length as u32;
        let dest = info.byte_add(offset_of!(FILE_RENAME_INFO, FileName)).cast::<u16>();
        dest.copy_from_nonoverlapping(name.as_ptr(), name.len());
        SetFileInformationByHandle(file.as_raw_handle(), FileRenameInfoEx, info.cast(), bytes as u32)
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[test]
fn failed_publication_restores_the_executable() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let target = folder.path().join("running.exe");
    let previous = folder.path().join("previous");
    fs::write(&target, b"original")?;
    let result = swap(&target, &previous, || Err(io::ErrorKind::PermissionDenied.into()));
    assert!(result.is_err());
    assert_eq!(fs::read(target)?, b"original");
    assert!(!previous.exists());
    Ok(())
}

#[test]
fn replace_an_executable_while_it_is_running() -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let folder = tempfile::tempdir()?;
    let dir = folder.path().canonicalize()?;
    let target = dir.join("running.exe");
    let sort = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\sort.exe");
    for running in [false, true] {
        std::fs::copy(&sort, &target)?;
        let image = same_file::Handle::from_path(&target)?;
        let _guard = preflight(&dir, image.as_file())?;
        let mut staged = stage(&dir)?;
        staged.write_all(b"new version")?;
        staged.as_file().sync_all()?;
        let child = running.then(|| Command::new(&target).stdin(Stdio::piped()).spawn()).transpose()?;
        let result = replace(staged, &target);
        if let Some(mut child) = child {
            let status = child.try_wait()?;
            child.wait()?;
            assert!(status.is_none());
        }
        result.with_context(|| format!("replace with running={running}"))?;
        assert_eq!(std::fs::read(&target)?, b"new version");
    }
    Ok(())
}

pub(crate) fn has_package_identity() -> Result<bool> {
    use windows_sys::Win32::Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;

    let mut length = 0;
    match unsafe { GetCurrentPackageFullName(&mut length, std::ptr::null_mut()) } {
        APPMODEL_ERROR_NO_PACKAGE => Ok(false),
        ERROR_INSUFFICIENT_BUFFER => Ok(true),
        error => Err(std::io::Error::from_raw_os_error(error as i32).into()),
    }
}
