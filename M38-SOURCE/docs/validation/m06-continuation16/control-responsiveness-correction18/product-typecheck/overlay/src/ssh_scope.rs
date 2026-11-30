//! A root-private cgroup-v2 ownership boundary for the SSH listener and all of
//! its descendants, including shells which create a different POSIX session.
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant},
};

const PARENT: &str = "/sys/fs/cgroup/aegis-ssh";
const CGROUP2_MAGIC: libc::c_long = 0x63677270;
const MAX_PROCESSES: &str = "512\n";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub token: String,
    pub boot: String,
    pub netns: u64,
    pub device: u64,
    pub inode: u64,
}
fn context(boot: &str, netns: u64) -> Result<()> {
    crate::maintenance::require_appliance()?;
    ensure!(
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim() == boot
            && fs::metadata("/proc/self/ns/net")?.ino() == netns,
        "SSH scope belongs to another boot or network namespace"
    );
    Ok(())
}
fn name(token: &str) -> Result<CString> {
    ensure!(crate::geo::valid_digest(token), "invalid SSH scope token");
    Ok(CString::new(format!("s-{token}"))?)
}
fn checked_directory(file: &File, private: bool) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_dir()
            && meta.uid() == 0
            && meta.gid() == 0
            && (!private || meta.mode() & 0o7777 == 0o700),
        "SSH cgroup directory is not root-private"
    );
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    ensure!(
        unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } == 0,
        "cannot observe SSH cgroup filesystem"
    );
    let info = unsafe { info.assume_init() };
    ensure!(
        info.f_type == CGROUP2_MAGIC,
        "SSH containment requires cgroup v2"
    );
    Ok(())
}
fn parent() -> Result<File> {
    crate::maintenance::require_appliance()?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(PARENT)?;
    checked_directory(&file, true)?;
    Ok(file)
}
fn directory(parent: &File, name: &CString) -> Result<Option<File>> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error.into())
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    checked_directory(&file, true)?;
    ensure!(
        file.metadata()?.dev() == parent.metadata()?.dev(),
        "SSH scope crosses a filesystem boundary"
    );
    Ok(Some(file))
}
fn control(directory: &File, name: &str, write: bool) -> Result<File> {
    let name = CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            if write {
                libc::O_WRONLY
            } else {
                libc::O_RDONLY
            } | libc::O_NOFOLLOW
                | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == 0
            && meta.gid() == 0
            && meta.dev() == directory.metadata()?.dev()
            && meta.mode() & 0o022 == 0,
        "SSH cgroup control is not an owned kernel file"
    );
    Ok(file)
}
fn read(directory: &File, name: &str) -> Result<String> {
    let mut bytes = Vec::new();
    control(directory, name, false)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "SSH cgroup control exceeds its bound");
    Ok(String::from_utf8(bytes)?)
}
fn empty(directory: &File) -> Result<bool> {
    let events = read(directory, "cgroup.events")?;
    let populated = events
        .lines()
        .find_map(|line| line.strip_prefix("populated "))
        .context("SSH scope does not report population")?;
    ensure!(
        matches!(populated, "0" | "1"),
        "invalid SSH cgroup population state"
    );
    Ok(populated == "0" && read(directory, "cgroup.procs")?.trim().is_empty())
}
fn identity(scope: &Scope, directory: &File) -> Result<()> {
    let meta = directory.metadata()?;
    ensure!(
        scope.device != 0
            && scope.inode != 0
            && meta.dev() == scope.device
            && meta.ino() == scope.inode,
        "SSH scope inode identity changed; refusing ownership"
    );
    Ok(())
}
fn remove(parent: &File, name: &CString, opened: &File) -> Result<()> {
    let current = directory(parent, name)?.context("SSH scope disappeared before removal")?;
    let old = opened.metadata()?;
    let now = current.metadata()?;
    ensure!(
        old.dev() == now.dev() && old.ino() == now.ino(),
        "SSH scope path changed before removal"
    );
    ensure!(empty(&current)?, "SSH scope still contains processes");
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
/// Read-only readiness: init owns creation of this private unified hierarchy.
pub fn preflight() -> Result<()> {
    let parent = parent()?;
    control(&parent, "cgroup.kill", true)?;
    ensure!(
        read(&parent, "cgroup.type")?.trim() == "domain",
        "SSH needs a domain cgroup"
    );
    ensure!(
        read(&parent, "cgroup.subtree_control")?
            .split_whitespace()
            .any(|v| v == "pids"),
        "SSH process containment requires the pids controller"
    );
    Ok(())
}
/// Caller must persist the nonce-bound startup intent before calling create,
/// then persist the returned inode-bearing Scope before forking any child.
pub fn create(token: &str, boot: &str, netns: u64) -> Result<Scope> {
    context(boot, netns)?;
    preflight()?;
    let parent = parent()?;
    let name = name(token)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let group = directory(&parent, &name)?.context("created SSH scope is missing")?;
    // No process is admitted until the complete inode receipt is durable.
    // A failed control write leaves an empty scope recoverable by its intent.
    control(&group, "pids.max", true)?.write_all(MAX_PROCESSES.as_bytes())?;
    control(&group, "cgroup.max.descendants", true)?.write_all(b"0\n")?;
    control(&group, "cgroup.max.depth", true)?.write_all(b"0\n")?;
    let meta = group.metadata()?;
    Ok(Scope {
        token: token.into(),
        boot: boot.into(),
        netns,
        device: meta.dev(),
        inode: meta.ino(),
    })
}
pub fn validate(scope: &Scope) -> Result<()> {
    context(&scope.boot, scope.netns)?;
    let parent = parent()?;
    let name = name(&scope.token)?;
    let directory = directory(&parent, &name)?.context("owned SSH scope is missing")?;
    identity(scope, &directory)
}
pub fn entry(scope: &Scope) -> Result<File> {
    context(&scope.boot, scope.netns)?;
    let parent = parent()?;
    let name = name(&scope.token)?;
    let directory = directory(&parent, &name)?.context("owned SSH scope is missing")?;
    identity(scope, &directory)?;
    control(&directory, "cgroup.procs", true)
}
/// Async-signal-safe pre-exec entry. The fixed value 0 names the writing child,
/// never a PID supplied by a caller or a mutable process journal.
pub unsafe fn enter_fd(fd: RawFd) -> std::io::Result<()> {
    loop {
        let written = libc::write(fd, b"0\n".as_ptr().cast(), 2);
        if written == 2 {
            return Ok(());
        }
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Err(std::io::Error::from_raw_os_error(libc::EIO));
    }
}
pub fn contains(scope: &Scope, pid: u32) -> Result<bool> {
    context(&scope.boot, scope.netns)?;
    let parent = parent()?;
    let name = name(&scope.token)?;
    let Some(directory) = directory(&parent, &name)? else {
        return Ok(false);
    };
    identity(scope, &directory)?;
    ensure!(pid > 1, "invalid SSH member PID");
    let value = match crate::storage::read_bounded(
        &Path::new("/proc").join(pid.to_string()).join("cgroup"),
        16384,
    ) {
        Ok(value) => value,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(false)
        }
        Err(error) => return Err(error),
    };
    Ok(std::str::from_utf8(&value)?
        .lines()
        .any(|line| line == format!("0::/aegis-ssh/s-{}", scope.token)))
}
/// Kill the kernel-owned subtree, including detached sessions, without claiming
/// or signaling any PID outside that inode-bound cgroup.
pub fn kill_owned(scope: &Scope) -> Result<()> {
    context(&scope.boot, scope.netns)?;
    let parent = parent()?;
    let name = name(&scope.token)?;
    let Some(directory) = directory(&parent, &name)? else {
        return Ok(());
    };
    identity(scope, &directory)?;
    control(&directory, "cgroup.kill", true)?.write_all(b"1\n")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !empty(&directory)? {
        if Instant::now() >= deadline {
            bail!("owned SSH sessions did not exit within 5 seconds");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    remove(&parent, &name, &directory)
}
/// The only allowed recovery before an inode receipt exists: remove an empty
/// exact-token directory. Unexpected occupants are never adopted or killed.
pub fn remove_empty_intent(token: &str, boot: &str, netns: u64) -> Result<()> {
    context(boot, netns)?;
    let parent = parent()?;
    let name = name(token)?;
    let Some(directory) = directory(&parent, &name)? else {
        return Ok(());
    };
    ensure!(
        empty(&directory)?,
        "unrecorded SSH scope contains processes; refusing adoption"
    );
    remove(&parent, &name, &directory)
}
