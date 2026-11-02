use core::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelStream;
use russh::client::{self, Msg};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, Packet, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::handler::ClientHandler;
use crate::session::within;
use crate::{CancelToken, Result, Session, SshError};

const CHUNK_SIZE: usize = 32 * 1024;
/// Bits of `st_mode` that `chmod` may set.
const MODE_MASK: u32 = 0o7777;
/// A temporary file holding what will replace an existing one.
const PRIVATE_MODE: u32 = 0o600;
const POSIX_RENAME: &str = "posix-rename@openssh.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    /// Permission bits, without the file type.
    pub permissions: Option<u32>,
    /// Seconds since the epoch.
    pub modified: Option<u32>,
    /// The server sent a name no file should have, with a path separator, a control
    /// character, or a Unicode format character that can hide what the name says. A UI must
    /// not use it as a local file name or print it raw. It is listed rather than dropped, so
    /// that the server cannot hide a file by naming it this way. `path` is then empty: no path built from such a name
    /// means what it looks like, and [`SftpClient::download`] refuses an empty one.
    pub unsafe_name: bool,
}

/// Called with bytes done and the total, when known.
pub type ProgressFn<'a> = &'a (dyn Fn(u64, Option<u64>) + Send + Sync);

/// An SFTP subsystem on a [`Session`].
pub struct SftpClient {
    sftp: SftpSession,
    handle: Arc<client::Handle<ClientHandler>>,
    channel_timeout: Duration,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient").finish_non_exhaustive()
    }
}

/// Unicode's `Cf` characters, which draw nothing or reorder what is drawn, and the line and
/// paragraph separators. `a\u{202e}txt.exe` shows as `aexe.txt`, so a name holding one does
/// not say what it is. `char` has no method for these, so this is the table from Unicode 16.
/// The joiners U+200C and U+200D are left out: Persian words and emoji sequences need them, and
/// they cannot reorder a name.
fn is_format_character(character: char) -> bool {
    matches!(
        character as u32,
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B
            | 0x200E..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// One path component that a server could use against this client.
fn is_unsafe_name(name: &str) -> bool {
    name == "."
        || name == ".."
        || name.chars().any(|character| {
            matches!(character, '/' | '\\')
                || character.is_control()
                || is_format_character(character)
        })
}

/// Whether a remote path leaves its directory or hides what it is.
fn is_unsafe_path(path: &str) -> bool {
    path.split('/')
        .filter(|component| !component.is_empty())
        .any(is_unsafe_name)
}

fn entry(name: String, path: String, attributes: &FileAttributes) -> SftpEntry {
    let unsafe_name = is_unsafe_name(&name);
    let path = if unsafe_name { String::new() } else { path };
    let kind = match attributes.file_type() {
        FileType::File => EntryKind::File,
        FileType::Dir => EntryKind::Directory,
        FileType::Symlink => EntryKind::Symlink,
        FileType::Other => EntryKind::Other,
    };
    SftpEntry {
        name,
        path,
        kind,
        size: attributes.size,
        permissions: attributes.permissions.map(|mode| mode & MODE_MASK),
        modified: attributes.mtime,
        unsafe_name,
    }
}

fn base_name(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// What an upload replaces.
struct RemoteTarget {
    path: String,
    /// `None` for a new file. Otherwise the mode to keep, if the server reported one.
    existing: Option<Option<u32>>,
}

/// What a download replaces.
struct LocalTarget {
    path: PathBuf,
    /// The mode to keep. `None` for a new file.
    existing: Option<std::fs::Permissions>,
}

fn no_attributes() -> FileAttributes {
    FileAttributes {
        size: None,
        uid: None,
        user: None,
        gid: None,
        group: None,
        permissions: None,
        atime: None,
        mtime: None,
    }
}

/// What a new file starts as: the source's permission bits, for the receiving side to mask
/// with its umask. The owner keeps read and write so that the copy stays usable, and a source
/// that reports no mode counts as private.
fn new_file_mode(source: Option<u32>) -> u32 {
    source.map_or(PRIVATE_MODE, |mode| (mode & 0o777) | PRIVATE_MODE)
}

#[cfg(unix)]
fn local_mode(metadata: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode())
}

#[cfg(not(unix))]
fn local_mode(_metadata: &std::fs::Metadata) -> Option<u32> {
    None
}

/// The way a transfer fails in a folder that takes no new files. The file itself may well be
/// writable, but a transfer always starts under a temporary name next to it, and it stays that
/// way: writing in place would leave half a file behind on any failure.
fn no_new_files(folder: impl fmt::Display) -> SshError {
    SshError::Sftp(format!(
        "{folder} does not allow new files, which a transfer needs for its temporary file"
    ))
}

fn remote_folder(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(end) => &path[..end],
        None => ".",
    }
}

fn is_not_found(error: &SftpError) -> bool {
    matches!(error, SftpError::Status(status) if status.status_code == StatusCode::NoSuchFile)
}

fn temporary_name() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| SshError::Sftp(error.to_string()))?;
    let random = u64::from_be_bytes(bytes);
    Ok(format!(".netkitty-{random:016x}.tmp"))
}

/// A free name in the same directory, so that renaming into place stays on one filesystem.
fn sibling(path: &str) -> Result<String> {
    let name = temporary_name()?;
    Ok(match path.rfind('/') {
        Some(end) => format!("{}/{name}", &path[..end]),
        None => name,
    })
}

fn local_sibling(path: &Path) -> Result<PathBuf> {
    Ok(path.with_file_name(temporary_name()?))
}

async fn open_subsystem(handle: &client::Handle<ClientHandler>) -> Result<ChannelStream<Msg>> {
    let mut channel = handle.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    crate::shell::await_reply(&mut channel, &mut Vec::new()).await?;
    Ok(channel.into_stream())
}

/// Resolves what a download replaces, following a symlink.
async fn local_target(local: &Path) -> Result<LocalTarget> {
    let found = match tokio::fs::symlink_metadata(local).await {
        Ok(found) => found,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalTarget {
                path: local.to_owned(),
                existing: None,
            });
        }
        Err(error) => return Err(error.into()),
    };
    let (path, found) = if found.is_symlink() {
        let path = tokio::fs::canonicalize(local).await?;
        let found = tokio::fs::metadata(&path).await?;
        (path, found)
    } else {
        (local.to_owned(), found)
    };
    if found.is_dir() {
        return Err(SshError::Sftp(format!("{} is a directory", path.display())));
    }
    Ok(LocalTarget {
        path,
        existing: Some(found.permissions()),
    })
}

/// Writes the download to a new `temporary`. Over an existing file it starts private, since
/// the target may be, and takes the target's mode at the end. A new file starts as
/// `new_mode`, and the umask applies.
async fn receive(
    source: &mut russh_sftp::client::fs::File,
    total: Option<u64>,
    temporary: &Path,
    existing: Option<std::fs::Permissions>,
    new_mode: u32,
    progress: ProgressFn<'_>,
    cancel: &CancelToken,
) -> Result<u64> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(if existing.is_some() {
        PRIVATE_MODE
    } else {
        new_mode
    });
    #[cfg(not(unix))]
    let _ = new_mode;
    let mut target = options.open(temporary).await.map_err(|error| {
        match (error.kind(), temporary.parent()) {
            (std::io::ErrorKind::PermissionDenied, Some(folder)) => no_new_files(folder.display()),
            _ => error.into(),
        }
    })?;
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut done = 0u64;
    progress(0, total);
    loop {
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }
        let read = source
            .read(&mut buffer)
            .await
            .map_err(|error| SshError::Sftp(error.to_string()))?;
        if read == 0 {
            break;
        }
        target.write_all(&buffer[..read]).await?;
        done += read as u64;
        progress(done, total);
    }
    target.flush().await?;
    target.sync_all().await?;
    if let Some(permissions) = existing {
        target.set_permissions(permissions).await?;
    }
    Ok(done)
}

impl Session {
    /// Starts the SFTP subsystem. Fails with [`SshError::ChannelTimeout`] if the server
    /// ignores the request.
    pub async fn open_sftp(&self) -> Result<SftpClient> {
        within(self.channel_timeout, async {
            let stream = open_subsystem(&self.handle).await?;
            Ok(SftpClient {
                sftp: SftpSession::new(stream).await?,
                handle: self.handle.clone(),
                channel_timeout: self.channel_timeout,
            })
        })
        .await
    }
}

impl SftpClient {
    /// The absolute form of a path, typically `.` for the home directory.
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        Ok(self.sftp.canonicalize(path).await?)
    }

    /// Directory entries, sorted by name. `.` and `..` never appear, because russh-sftp
    /// drops them.
    pub async fn list(&self, path: &str) -> Result<Vec<SftpEntry>> {
        let mut entries: Vec<SftpEntry> = self
            .sftp
            .read_dir(path)
            .await?
            .map(|item| entry(item.file_name(), item.path(), &item.metadata()))
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub async fn stat(&self, path: &str) -> Result<SftpEntry> {
        let attributes = self.sftp.metadata(path).await?;
        Ok(entry(base_name(path), path.to_owned(), &attributes))
    }

    pub async fn mkdir(&self, path: &str) -> Result<()> {
        Ok(self.sftp.create_dir(path).await?)
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        Ok(self.sftp.rename(from, to).await?)
    }

    /// Deletes a file, or an empty directory.
    pub async fn delete(&self, path: &str) -> Result<()> {
        if self.sftp.symlink_metadata(path).await?.is_dir() {
            Ok(self.sftp.remove_dir(path).await?)
        } else {
            Ok(self.sftp.remove_file(path).await?)
        }
    }

    pub async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let mut attributes = no_attributes();
        attributes.permissions = Some(mode & MODE_MASK);
        Ok(self.sftp.set_metadata(path, attributes).await?)
    }

    /// Uploads a local file. It goes to a temporary name in the target's directory and is
    /// renamed into place once complete, so on cancellation or failure the target is as it
    /// was and only the temporary file is removed. An existing target keeps its mode, and
    /// a symlink is written through. A new file takes the source's mode, masked by the
    /// server's umask, so a private file stays private.
    ///
    /// Replacing makes a new file, with what that means. Other hard links to the target keep
    /// the old content. The owner becomes the signed-in user, and ACLs and extended
    /// attributes are not carried over. A folder that allows no new files fails with a
    /// message saying so, even if the file itself is writable: writing in place could leave
    /// half a file behind.
    pub async fn upload(
        &self,
        local: &Path,
        remote: &str,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        let mut source = tokio::fs::File::open(local).await?;
        let metadata = source.metadata().await?;
        let total = metadata.len();
        let new_mode = new_file_mode(local_mode(&metadata));
        let target = self.remote_target(remote).await?;
        let temporary = sibling(&target.path)?;
        let result = async {
            let sent = self
                .send(
                    &mut source,
                    total,
                    &temporary,
                    &target,
                    new_mode,
                    progress,
                    cancel,
                )
                .await?;
            self.replace(&temporary, &target).await?;
            Ok(sent)
        }
        .await;
        if result.is_err() {
            let _ = self.sftp.remove_file(&temporary).await;
        }
        result
    }

    /// Resolves what an upload to `remote` replaces. Nothing there is fine, and a directory
    /// is refused here, before anything is written.
    async fn remote_target(&self, remote: &str) -> Result<RemoteTarget> {
        let found = match self.sftp.symlink_metadata(remote).await {
            Ok(found) => found,
            Err(error) if is_not_found(&error) => {
                return Ok(RemoteTarget {
                    path: remote.to_owned(),
                    existing: None,
                });
            }
            Err(error) => return Err(error.into()),
        };
        let (path, found) = if found.is_symlink() {
            let path = self.sftp.canonicalize(remote).await?;
            let found = self.sftp.metadata(path.as_str()).await?;
            (path, found)
        } else {
            (remote.to_owned(), found)
        };
        if found.is_dir() {
            return Err(SshError::Sftp(format!("{path} is a directory")));
        }
        Ok(RemoteTarget {
            path,
            existing: Some(found.permissions.map(|mode| mode & MODE_MASK)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        source: &mut tokio::fs::File,
        total: u64,
        temporary: &str,
        target: &RemoteTarget,
        new_mode: u32,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        // The target's content must not sit in a file more open than the target.
        let mut attributes = no_attributes();
        attributes.permissions = Some(match target.existing {
            Some(_) => PRIVATE_MODE,
            None => new_mode,
        });
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        let mut file = self
            .sftp
            .open_with_flags_and_attributes(temporary, flags, attributes)
            .await
            .map_err(|error| match &error {
                // Over an existing file the folder is there, whatever the server says.
                SftpError::Status(status)
                    if status.status_code == StatusCode::PermissionDenied
                        || (target.existing.is_some()
                            && status.status_code == StatusCode::NoSuchFile) =>
                {
                    no_new_files(remote_folder(temporary))
                }
                _ => error.into(),
            })?;
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut done = 0u64;
        progress(0, Some(total));
        loop {
            if cancel.is_cancelled() {
                let _ = file.shutdown().await;
                return Err(SshError::Cancelled);
            }
            let read = source.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            file.write_all(&buffer[..read])
                .await
                .map_err(|error| SshError::Sftp(error.to_string()))?;
            done += read as u64;
            progress(done, Some(total));
        }
        file.shutdown()
            .await
            .map_err(|error| SshError::Sftp(error.to_string()))?;
        if let Some(Some(mode)) = target.existing {
            let mut attributes = no_attributes();
            attributes.permissions = Some(mode);
            self.sftp.set_metadata(temporary, attributes).await?;
        }
        Ok(done)
    }

    /// Moves a finished temporary file over the target.
    async fn replace(&self, temporary: &str, target: &RemoteTarget) -> Result<()> {
        if target.existing.is_none() {
            return Ok(self.sftp.rename(temporary, target.path.as_str()).await?);
        }
        // Plain SFTP v3 refuses to rename over a file, which is what OpenSSH does too.
        if self.posix_rename(temporary, &target.path).await? {
            return Ok(());
        }
        if self
            .sftp
            .rename(temporary, target.path.as_str())
            .await
            .is_ok()
        {
            return Ok(());
        }
        // The last resort has a moment with no target. The original always exists under
        // one name or the other.
        let aside = sibling(&target.path)?;
        self.sftp
            .rename(target.path.as_str(), aside.as_str())
            .await?;
        if let Err(error) = self.sftp.rename(temporary, target.path.as_str()).await {
            let _ = self.sftp.rename(aside.as_str(), target.path.as_str()).await;
            return Err(error.into());
        }
        let _ = self.sftp.remove_file(aside).await;
        Ok(())
    }

    /// `posix-rename@openssh.com`, which replaces the target atomically. Returns false when
    /// the server does not have it. `SftpSession` cannot send extensions, so this takes a
    /// short-lived raw session on a channel of its own.
    async fn posix_rename(&self, from: &str, to: &str) -> Result<bool> {
        let stream = within(self.channel_timeout, open_subsystem(&self.handle)).await?;
        let raw = RawSftpSession::new(stream);
        let version = raw.init().await?;
        if version.extensions.get(POSIX_RENAME).map(String::as_str) != Some("1") {
            let _ = raw.close_session();
            return Ok(false);
        }
        let mut paths = Vec::with_capacity(from.len() + to.len() + 8);
        for path in [from, to] {
            let length = u32::try_from(path.len())
                .map_err(|_| SshError::Sftp("the path is too long".to_owned()))?;
            paths.extend_from_slice(&length.to_be_bytes());
            paths.extend_from_slice(path.as_bytes());
        }
        let reply = raw.extended(POSIX_RENAME, paths).await?;
        let _ = raw.close_session();
        match reply {
            Packet::Status(status) if status.status_code == StatusCode::Ok => Ok(true),
            Packet::Status(status) => Err(SshError::Sftp(status.error_message)),
            _ => Err(SshError::Sftp("unexpected reply to a rename".to_owned())),
        }
    }

    /// Downloads to a local file. It goes to a temporary name in the target's directory and
    /// is renamed into place once complete, so on cancellation or failure the target is as
    /// it was and only the temporary file is removed. An existing target keeps its mode,
    /// and a symlink is written through. A new file takes the remote file's mode, masked by
    /// the local umask, so a private file stays private. A path with an unsafe component
    /// fails with [`SshError::UnsafeName`].
    ///
    /// Replacing makes a new file, as described at [`Self::upload`].
    pub async fn download(
        &self,
        remote: &str,
        local: &Path,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        if remote.is_empty() || is_unsafe_path(remote) {
            return Err(SshError::UnsafeName(remote.escape_debug().to_string()));
        }
        let found = self.sftp.metadata(remote).await?;
        let total = found.size;
        let new_mode = new_file_mode(found.permissions);
        let mut source = self.sftp.open(remote).await?;
        let target = local_target(local).await?;
        let temporary = local_sibling(&target.path)?;
        let result = async {
            let received = receive(
                &mut source,
                total,
                &temporary,
                target.existing,
                new_mode,
                progress,
                cancel,
            )
            .await?;
            tokio::fs::rename(&temporary, &target.path).await?;
            Ok(received)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&temporary).await;
        }
        result
    }

    pub async fn close(&self) -> Result<()> {
        Ok(self.sftp.close().await?)
    }
}
