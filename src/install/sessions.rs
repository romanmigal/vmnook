use crate::{
    cli::{Failure, Result},
    platform,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description};

pub fn command() -> Command {
    Command::new("prune-harness-sessions")
        .arg(
            Arg::new("root")
                .long("root")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("age-days")
                .long("age-days")
                .default_value("30")
                .value_parser(value_parser!(f64))
                .allow_negative_numbers(true),
        )
        .arg(
            Arg::new("keep")
                .long("keep")
                .default_value("0")
                .value_parser(value_parser!(i64))
                .allow_negative_numbers(true),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("restore")
                .long("restore")
                .value_name("MANIFEST")
                .value_parser(value_parser!(PathBuf)),
        )
}

#[derive(Serialize)]
struct Entry {
    project: String,
    session: String,
    original: PathBuf,
    mtime: f64,
    size: u64,
    reason: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived: Option<PathBuf>,
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let age = *args.get_one::<f64>("age-days").unwrap();
    let keep = *args.get_one::<i64>("keep").unwrap();
    let dry_run = args.get_flag("dry-run");
    let undo = args.get_one::<PathBuf>("restore");
    if !age.is_finite() || age < 0.0 || keep < 0 || (dry_run && undo.is_some()) {
        let detail = if dry_run && undo.is_some() {
            "--restore and --dry-run cannot be combined"
        } else {
            "--age-days and --keep must be non-negative"
        };
        eprintln!("prune-harness-sessions: error: {detail}");
        return Ok(2);
    }
    let root = expand_home(args.get_one::<PathBuf>("root").unwrap());
    let outcome = (|| {
        let root = root.canonicalize()?;
        if let Some(undo) = undo {
            restore(&root, undo)?;
            println!("Restored sessions from {}", undo.display());
            return Ok(0);
        }
        let mut entries = scan(&root, age, keep as usize)?;
        for entry in &entries {
            println!(
                "{}/{}: {} bytes ({})",
                entry.project,
                entry.session,
                entry.size,
                entry.reason.join(",")
            );
        }
        println!(
            "{} sessions, {} bytes",
            entries.len(),
            entries.iter().map(|item| item.size).sum::<u64>()
        );
        if !entries.is_empty() && !dry_run {
            println!("Manifest: {}", archive(&root, &mut entries)?.display());
        }
        Ok::<u8, Failure>(0)
    })();
    outcome.map_err(|error| Failure::failed(format!("Error: {}", error.message)))
}

fn expand_home(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_owned()
}

fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|info| info.is_dir())
}

fn scan(root: &Path, age: f64, keep: usize) -> Result<Vec<Entry>> {
    let sessions = root.join("sessions");
    if !directory(&sessions) {
        return Err(Failure::failed(format!(
            "Not a session directory: {}",
            sessions.display()
        )));
    }
    let mut entries = Vec::new();
    for project in sessions.read_dir()? {
        let project = project?;
        if !project.file_type()?.is_dir() {
            return Err(Failure::failed(format!(
                "Unexpected project entry: {}",
                project.path().display()
            )));
        }
        for session in project.path().read_dir()? {
            let session = session?;
            if !session.file_type()?.is_dir() {
                return Err(Failure::failed(format!(
                    "Unexpected session entry: {}",
                    session.path().display()
                )));
            }
            let original = session.path();
            let (mtime, size) = tree(&original)?;
            let project = filename(project.file_name())?;
            let session = filename(session.file_name())?;
            entries.push(Entry {
                project,
                session,
                original,
                mtime,
                size,
                reason: Vec::new(),
                archived: None,
            });
        }
    }
    entries.sort_by(|first, second| {
        second
            .mtime
            .total_cmp(&first.mtime)
            .then(first.project.cmp(&second.project))
            .then(first.session.cmp(&second.session))
    });
    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs_f64()
        - age * 86400.0;
    for (index, item) in entries.iter_mut().enumerate() {
        if item.mtime < cutoff {
            item.reason.push("age");
        }
        if keep != 0 && index >= keep {
            item.reason.push("keep");
        }
    }
    entries.retain(|entry| !entry.reason.is_empty());
    Ok(entries)
}

fn filename(name: std::ffi::OsString) -> Result<String> {
    name.into_string()
        .map_err(|_| Failure::failed("Session paths must be UTF-8"))
}

fn tree(path: &Path) -> Result<(f64, u64)> {
    let info = fs::symlink_metadata(path)?;
    let mut newest = info.mtime() as f64 + (info.mtime_nsec() as f64 / 1e9);
    if !info.is_dir() {
        return Ok((newest, info.len()));
    }
    let mut size = 0_u64;
    for entry in path.read_dir()? {
        let (mtime, length) = tree(&entry?.path())?;
        newest = newest.max(mtime);
        size = size
            .checked_add(length)
            .ok_or_else(|| Failure::failed("Session is too large"))?;
    }
    Ok((newest, size))
}

fn archive(root: &Path, entries: &mut [Entry]) -> Result<PathBuf> {
    let base = root.join("archive");
    let sessions = root.join("sessions");
    if base.is_symlink() {
        return Err(Failure::failed("Archive directory must not be a symlink"));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&base)?;
    let device = base.metadata()?.dev();
    if sessions.metadata()?.dev() != device {
        return Err(Failure::failed(
            "Archive and sessions must be on the same filesystem",
        ));
    }
    for entry in entries.iter() {
        if fs::symlink_metadata(&entry.original)?.dev() != device {
            return Err(Failure::failed(
                "Archive and sessions must be on the same filesystem",
            ));
        }
    }
    let now = OffsetDateTime::now_utc();
    let run = base.join(
        now.format(format_description!(
            "[year][month][day]T[hour][minute][second].[subsecond digits:6]Z"
        ))
        .expect("UTC timestamp"),
    );
    fs::DirBuilder::new().mode(0o700).create(&run)?;
    let mut projects = BTreeSet::new();
    for entry in entries.iter_mut() {
        let project = run.join(&entry.project);
        if projects.insert(project.clone()) {
            fs::DirBuilder::new().mode(0o700).create(&project)?;
        }
        entry.archived = Some(project.join(&entry.session));
    }
    let manifest = run.join("manifest.json");
    let created = now
        .format(&Rfc3339)
        .expect("UTC timestamp")
        .replace('Z', "+00:00");
    let data = serde_json::json!({"schema":1,"created":created,"entries":entries});
    platform::create_private_json(&manifest, &data)?;
    File::open(&base)?.sync_all()?;
    for entry in entries.iter() {
        move_session(&entry.original, entry.archived.as_deref().unwrap())?;
    }
    Ok(manifest)
}

fn restore(root: &Path, manifest: &Path) -> Result<()> {
    let data = platform::read_json(manifest)?;
    if data["schema"].as_u64() != Some(1) || !data["entries"].is_array() {
        return Err(Failure::failed("Unsupported manifest"));
    }
    let sessions = root.join("sessions");
    if !directory(&sessions) {
        return Err(Failure::failed("Invalid sessions directory"));
    }
    let archived = manifest.canonicalize()?;
    let run = archived.parent().expect("manifest file has a parent");
    if run.starts_with(&sessions) {
        return Err(Failure::failed("Archive must be outside sessions"));
    }
    let mut pairs = Vec::new();
    let mut seen = BTreeSet::new();
    let segment = |name: Option<&str>| -> Result<String> {
        let name = name.ok_or_else(|| Failure::failed("Invalid manifest entry"))?;
        let mut parts = Path::new(name).components();
        if !matches!(parts.next(), Some(Component::Normal(_)))
            || parts.next().is_some()
            || name.contains('/')
        {
            return Err(Failure::failed("Invalid manifest entry"));
        }
        Ok(name.to_owned())
    };
    for item in data["entries"].as_array().unwrap() {
        let project = segment(item["project"].as_str())?;
        let session = segment(item["session"].as_str())?;
        let original = sessions.join(&project).join(&session);
        let source = run.join(project).join(session);
        if item["original"].as_str().map(Path::new) != Some(&original)
            || item["archived"].as_str().map(Path::new) != Some(&source)
        {
            return Err(Failure::failed(
                "Manifest paths do not match root and archive",
            ));
        }
        if !seen.insert(original.clone()) {
            return Err(Failure::failed("Duplicate manifest entries"));
        }
        let origin = source.parent().unwrap();
        let destination = original.parent().unwrap();
        if !directory(origin) {
            return Err(Failure::failed(format!(
                "Invalid archive project directory: {}",
                origin.display()
            )));
        }
        if !directory(&source) {
            return Err(Failure::failed(source.display().to_string()));
        }
        if fs::symlink_metadata(&original).is_ok() {
            return Err(Failure::failed(original.display().to_string()));
        }
        if !directory(destination) {
            return Err(Failure::failed(format!(
                "Invalid project directory: {}",
                destination.display()
            )));
        }
        if source.metadata()?.dev() != destination.metadata()?.dev() {
            return Err(Failure::failed(
                "Archive and sessions must be on the same filesystem",
            ));
        }
        pairs.push((source, original));
    }
    for (source, destination) in pairs {
        move_session(&source, &destination)?;
    }
    Ok(())
}

fn move_session(source: &Path, destination: &Path) -> io::Result<()> {
    platform::rename_new(source, destination)?;
    File::open(destination.parent().unwrap())?.sync_all()?;
    File::open(source.parent().unwrap())?.sync_all()?;
    Ok(())
}
