//! Capabilities required before advertising OSC 7577 to a local process.
#[cfg(unix)]
use base64::Engine;
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn user() -> Option<u32> {
    // SAFETY: these process identity queries take no pointers.
    let (uid, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    (uid != 0 && uid == effective).then_some(uid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn user() -> Option<u32> {
    None
}

#[cfg(unix)]
pub(crate) fn private_snapshot(file: &File) -> bool {
    file.metadata()
        .is_ok_and(|m| m.is_file() && Some(m.uid()) == user() && m.mode() & 0o077 == 0)
}

#[cfg(not(unix))]
pub(crate) fn private_snapshot(_file: &File) -> bool {
    false
}

#[cfg(unix)]
pub(crate) fn token() -> Option<String> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(not(unix))]
pub(crate) fn token() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn owner_uid(pid: u32) -> Option<u32> {
    Some(std::fs::metadata(format!("/proc/{pid}")).ok()?.uid())
}

#[cfg(target_os = "macos")]
use super::macos::process_uid as owner_uid;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn owner_uid(_pid: u32) -> Option<u32> {
    None
}

pub(crate) fn owner_start(shell: u32, pid: u32, uid: u32) -> Option<u64> {
    if shell == 0 || pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let start = super::process_start_token(pid)?;
    if owner_uid(pid)? != uid {
        return None;
    }
    super::live_pane_process_group(shell, pid, start)?;
    Some(start)
}
