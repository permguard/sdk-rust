// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A file holding a secret, a private key or a JWT, read as the Permguard CLI reads its own
//! (`req1-iam-community.md` The key is the identity: owner-only).

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::Error;

/// The most a secret's file may hold.
const SECRET_FILE_MAX: u64 = 64 * 1024;

/// The bytes of a secret's file, `what` naming it in a refusal, read as the Permguard CLI reads its
/// own: the reader's own file, named, not linked
/// to, which nobody else may read (`chmod 600`); or a file root owns that its group may only read
/// (`chmod 440`), as an orchestrator mounts a secret for a process that is not root, reached
/// through the mount's own links. The file read is the file checked. On Windows no access list is
/// read: the Rust standard library reads none, and the README says so.
pub(crate) fn read_secret(file: &Path, what: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    use std::io::Read as _;

    let refused = |why: String| Error::Credential(format!("{what} {}: {why}", file.display()));
    let named = std::fs::symlink_metadata(file).map_err(|error| refused(error.to_string()))?;
    let linked = named.file_type().is_symlink();
    let opened_file = std::fs::File::open(file).map_err(|error| refused(error.to_string()))?;
    let opened = opened_file
        .metadata()
        .map_err(|error| refused(error.to_string()))?;
    if !opened.is_file() || opened.len() > SECRET_FILE_MAX {
        return Err(refused("is not a file of at most 64 KiB".to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let reader = rustix::process::getuid().as_raw();
        if let Some(why) = secret_file_refusal(opened.uid(), opened.mode(), reader, linked) {
            return Err(refused(why.to_owned()));
        }
    }
    #[cfg(not(unix))]
    let _ = linked;
    let mut bytes = Zeroizing::new(Vec::new());
    opened_file
        .take(SECRET_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refused(error.to_string()))?;
    Ok(bytes)
}

/// Why a secret's file is refused, by its owner, its mode, the reader's user and whether the path
/// named a link; `None` when it is read. The Permguard CLI's rule and words.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn secret_file_refusal(
    owner: u32,
    mode: u32,
    reader: u32,
    linked: bool,
) -> Option<&'static str> {
    if owner == reader {
        if linked {
            return Some("is a link: name the file itself");
        }
        if mode & 0o077 != 0 {
            return Some("may be read by others than its owner: chmod 600 it");
        }
        return None;
    }
    if owner == 0 {
        if mode & 0o037 != 0 {
            return Some(
                "is root's and may be written by its group or read by others: chmod 440 it",
            );
        }
        return None;
    }
    Some("belongs to another user")
}
