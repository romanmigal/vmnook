use crate::{
    cli::{Failure, Result},
    identity::lower_hex,
    platform,
};
use flate2::read::MultiGzDecoder;
use ring::digest::{Context, SHA256};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const DISK_SIZE: u64 = 4 << 30;

#[derive(Deserialize)]
struct Manifest {
    disk_size_bytes: u64,
    sparse_copy_bytes: u64,
}

pub struct Image {
    pub kernel: PathBuf,
    pub allocated: u64,
    compressed: File,
}

impl Image {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_bundle(path, false)
    }

    pub fn open_bundle(path: &Path, exact_files: bool) -> Result<Self> {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        secure_directory(&directory)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| {
                !["SHA256SUMS", "template.json", "vmlinux", "versions.txt"].contains(name)
            })
            .ok_or_else(|| Failure::refused("Invalid template image path"))?;
        let files = checksums(&directory)?;
        if exact_files {
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if entry.file_type()?.is_file()
                    && name != "SHA256SUMS"
                    && !name.to_str().is_some_and(|name| files.contains_key(name))
                {
                    return Err(Failure::refused(
                        "SHA256SUMS does not list exactly all template files",
                    ));
                }
            }
        }
        let mut descriptors = BTreeMap::new();
        let mut buffer = vec![0_u8; 1 << 20];
        for (name, expected) in files {
            let file = verified_file(&directory, name.as_str(), &expected, &mut buffer)?;
            descriptors.insert(name, file);
        }
        let mut required = |name| {
            descriptors
                .remove(name)
                .ok_or_else(|| Failure::refused(format!("Missing {name} in SHA256SUMS")))
        };
        let manifest = required("template.json")?;
        let manifest: Manifest =
            serde_json::from_slice(&platform::read_bounded(manifest, 64 << 10)?)?;
        if manifest.disk_size_bytes != DISK_SIZE {
            return Err(Failure::refused("Expected a 4 GiB template"));
        }
        if !(1..=DISK_SIZE).contains(&manifest.sparse_copy_bytes) {
            return Err(Failure::refused("Invalid template storage metadata"));
        }
        required("versions.txt")?;
        required("vmlinux")?;
        Ok(Self {
            kernel: directory.join("vmlinux"),
            allocated: manifest.sparse_copy_bytes,
            compressed: required(name)?,
        })
    }

    pub fn expand(self, disk: &Path) -> Result<()> {
        let output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(disk)?;
        expand(self.compressed, output, DISK_SIZE)
    }
}

pub(crate) fn kernel_versions(kernel: &Path) -> Result<String> {
    let directory = kernel
        .parent()
        .ok_or_else(|| Failure::refused("Invalid kernel path"))?;
    if kernel.file_name().is_none_or(|name| name != "vmlinux") {
        return Err(Failure::refused("Kernel is not a template vmlinux"));
    }
    secure_directory(directory)?;
    let sums = checksums(directory)?;
    let mut buffer = vec![0_u8; 1 << 20];
    let mut checked = |name| {
        let expected = sums
            .get(name)
            .ok_or_else(|| Failure::refused(format!("Missing {name} in SHA256SUMS")))?;
        verified_file(directory, name, expected, &mut buffer)
    };
    checked("vmlinux")?;
    let text = platform::read_bounded(checked("versions.txt")?, 64 << 10)?;
    String::from_utf8(text).map_err(|error| io::Error::other(error).into())
}

fn secure_directory(directory: &Path) -> Result<()> {
    for component in directory.ancestors() {
        let metadata = fs::symlink_metadata(component)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(Failure::refused(format!(
                "Unsafe template directory: {}",
                component.display()
            )));
        }
    }
    Ok(())
}

fn checksums(directory: &Path) -> Result<BTreeMap<String, String>> {
    let sums = platform::open_owned(&directory.join("SHA256SUMS"), 0o022, false)?;
    let sums = String::from_utf8(platform::read_bounded(sums, 64 << 10)?)
        .map_err(|_| Failure::refused("Invalid SHA256SUMS"))?;
    let mut files = BTreeMap::new();
    for line in sums.lines() {
        let invalid = || Failure::refused("Invalid or duplicate path in SHA256SUMS");
        let (digest, name) = line
            .split_once("  ")
            .or_else(|| line.split_once(" *"))
            .ok_or_else(invalid)?;
        let digest = digest.to_ascii_lowercase();
        if !lower_hex(&digest, 64)
            || name.is_empty()
            || matches!(name, "." | ".." | "SHA256SUMS")
            || name.contains(['/', '\\'])
            || files.insert(name.to_owned(), digest).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(files)
}

fn verified_file(directory: &Path, name: &str, expected: &str, buffer: &mut [u8]) -> Result<File> {
    let mut file = platform::open_owned(&directory.join(name), 0o022, false)?;
    let mut digest = Context::new(&SHA256);
    loop {
        let read = file.read(buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    if crate::identity::hex(digest.finish().as_ref()) != expected {
        return Err(Failure::refused(format!("SHA256 mismatch: {name}")));
    }
    file.rewind()?;
    Ok(file)
}

fn expand(compressed: impl Read, mut output: File, expected: u64) -> Result<()> {
    let mut source = MultiGzDecoder::new(compressed);
    let mut buffer = [0; 65536];
    let mut total = 0;
    loop {
        let mut filled = 0;
        while filled < buffer.len() {
            match source.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if filled == 0 {
            break;
        }
        total += filled as u64;
        if total > expected {
            return Err(Failure::refused("Template exceeds its declared disk size"));
        }
        let block = &buffer[..filled];
        if block.iter().all(|byte| *byte == 0) {
            output.seek(SeekFrom::Current(filled as i64))?;
        } else {
            output.write_all(block)?;
        }
    }
    if total != expected {
        return Err(Failure::refused(
            "Template does not match its declared disk size",
        ));
    }
    output.set_len(total)?;
    output.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    #[test]
    fn expands_sparse_blocks_and_rejects_bad_size_or_crc() {
        let data = [&b"test"[..], &[0; 65536][..], &[0; 65536][..]].concat();
        let mut payload = GzEncoder::new(Vec::new(), Compression::fast());
        payload.write_all(&data).unwrap();
        let mut payload = payload.finish().unwrap();
        let output = tempfile::tempfile().unwrap();
        expand(
            payload.as_slice(),
            output.try_clone().unwrap(),
            data.len() as u64,
        )
        .unwrap();
        let info = output.metadata().unwrap();
        assert_eq!(info.len(), data.len() as u64);
        assert!(info.blocks() * 512 < info.len());
        let mut result = Vec::new();
        (&output).rewind().unwrap();
        (&output).read_to_end(&mut result).unwrap();
        assert_eq!(result, data);
        assert!(expand(payload.as_slice(), tempfile::tempfile().unwrap(), 1).is_err());
        assert!(
            expand(
                payload.as_slice(),
                tempfile::tempfile().unwrap(),
                data.len() as u64 + 1
            )
            .is_err()
        );
        let length = payload.len();
        payload[length - 8] ^= 0x80;
        assert!(
            expand(
                payload.as_slice(),
                tempfile::tempfile().unwrap(),
                data.len() as u64
            )
            .is_err()
        );
    }
}
