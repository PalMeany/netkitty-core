use core::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, FileType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Result, Session, SshError};

const CHUNK_SIZE: usize = 32 * 1024;
/// Bits of `st_mode` that `chmod` may set.
const MODE_MASK: u32 = 0o7777;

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
}

/// Called with bytes done and the total, when known.
pub type ProgressFn<'a> = &'a (dyn Fn(u64, Option<u64>) + Send + Sync);

/// Cancels a transfer. Clones share one flag, so one can be held by the UI.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// An SFTP subsystem on a [`Session`].
pub struct SftpClient {
    sftp: SftpSession,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient").finish_non_exhaustive()
    }
}

fn entry(name: String, path: String, attributes: &FileAttributes) -> SftpEntry {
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
    }
}

fn base_name(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

impl Session {
    /// Starts the SFTP subsystem.
    pub async fn open_sftp(&self) -> Result<SftpClient> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        crate::shell::await_reply(&mut channel, &mut Vec::new()).await?;
        let sftp = SftpSession::new(channel.into_stream()).await?;
        Ok(SftpClient { sftp })
    }
}

impl SftpClient {
    /// The absolute form of a path, typically `.` for the home directory.
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        Ok(self.sftp.canonicalize(path).await?)
    }

    /// Directory entries, without `.` and `..`, sorted by name.
    pub async fn list(&self, path: &str) -> Result<Vec<SftpEntry>> {
        let mut entries: Vec<SftpEntry> = self
            .sftp
            .read_dir(path)
            .await?
            .map(|item| entry(item.file_name(), item.path(), &item.metadata()))
            .filter(|item| item.name != "." && item.name != "..")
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
        let attributes = FileAttributes {
            size: None,
            uid: None,
            user: None,
            gid: None,
            group: None,
            permissions: Some(mode & MODE_MASK),
            atime: None,
            mtime: None,
        };
        Ok(self.sftp.set_metadata(path, attributes).await?)
    }

    /// Uploads a local file. On cancellation or failure the partial remote file is
    /// removed, so a half-written file is never left under the target name.
    pub async fn upload(
        &self,
        local: &Path,
        remote: &str,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        let result = self.upload_inner(local, remote, progress, cancel).await;
        if result.is_err() {
            let _ = self.sftp.remove_file(remote).await;
        }
        result
    }

    async fn upload_inner(
        &self,
        local: &Path,
        remote: &str,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        let mut source = tokio::fs::File::open(local).await?;
        let total = source.metadata().await?.len();
        let mut target = self.sftp.create(remote).await?;
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut done = 0u64;
        progress(0, Some(total));
        loop {
            if cancel.is_cancelled() {
                let _ = target.shutdown().await;
                return Err(SshError::Cancelled);
            }
            let read = source.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            target
                .write_all(&buffer[..read])
                .await
                .map_err(|error| SshError::Sftp(error.to_string()))?;
            done += read as u64;
            progress(done, Some(total));
        }
        target
            .shutdown()
            .await
            .map_err(|error| SshError::Sftp(error.to_string()))?;
        Ok(done)
    }

    /// Downloads to a local file. On cancellation or failure the partial local file is
    /// removed.
    pub async fn download(
        &self,
        remote: &str,
        local: &Path,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        let result = self.download_inner(remote, local, progress, cancel).await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(local).await;
        }
        result
    }

    async fn download_inner(
        &self,
        remote: &str,
        local: &Path,
        progress: ProgressFn<'_>,
        cancel: &CancelToken,
    ) -> Result<u64> {
        let total = self.sftp.metadata(remote).await?.size;
        let mut source = self.sftp.open(remote).await?;
        let mut target = tokio::fs::File::create(local).await?;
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
        Ok(done)
    }

    pub async fn close(&self) -> Result<()> {
        Ok(self.sftp.close().await?)
    }
}
