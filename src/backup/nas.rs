use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::Host,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use std::io;
use std::path::PathBuf;

pub fn command() -> Command {
    Command::new("backup-to-synology")
        .arg(Arg::new("vms").required(true).num_args(1..))
        .arg(
            Arg::new("store")
                .long("store")
                .default_value("/srv/ssd/backups")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("dest")
                .long("dest")
                .default_value("/mnt/synology-backup")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("keep")
                .long("keep")
                .default_value("5")
                .allow_negative_numbers(true)
                .value_parser(value_parser!(i64)),
        )
        .arg(
            Arg::new("origin")
                .long("origin")
                .value_parser(["manual", "timer", "test"]),
        )
        .arg(
            Arg::new("dry_run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let vms: Vec<_> = args.get_many::<String>("vms").unwrap().collect();
    let dry_run = args.get_flag("dry_run");
    let keep = *args.get_one::<i64>("keep").unwrap();
    if keep < 1 {
        return Err(Failure::usage("--keep must be at least 1"));
    }
    let origin = args
        .get_one::<String>("origin")
        .cloned()
        .or_else(|| {
            std::env::var("BACKUP_ORIGIN")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "manual".into());
    if !matches!(origin.as_str(), "manual" | "timer" | "test") {
        return Err(Failure::usage(
            "BACKUP_ORIGIN must be manual, timer or test",
        ));
    }
    if vms
        .iter()
        .any(|name| !vm_name(name) || name.as_str() == "root")
    {
        return Err(Failure::usage("invalid VM name"));
    }
    let store = args.get_one::<PathBuf>("store").unwrap();
    let dest = args.get_one::<PathBuf>("dest").unwrap().canonicalize()?;
    if !dest.is_dir() {
        return Err(Failure::usage("destination must be a directory"));
    }
    if !dry_run && unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the host"));
    }
    let keep = usize::try_from(keep).unwrap_or(usize::MAX);
    let mut failures = false;
    for vm in vms {
        let target = dest.join(vm);
        let result = (|| {
            let exists = match target.symlink_metadata() {
                Ok(info) if info.is_dir() => true,
                Ok(_) => {
                    return Err(Failure::failed(format!(
                        "unsafe VM destination: {}",
                        target.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            };
            if dry_run {
                println!(
                    "Would copy {vm} from {} to {}",
                    store.display(),
                    dest.display()
                );
                if exists {
                    for path in super::copy::prune_candidates(&target, vm, keep, &[])? {
                        println!("Would delete {}", path.display());
                    }
                }
            } else {
                let actor = if origin == "timer" {
                    "system"
                } else {
                    "operator"
                };
                super::copy::standalone(
                    host,
                    vm,
                    store,
                    &dest,
                    (&origin, Some(keep)),
                    Some(actor),
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("{vm}: {}", error.message);
            failures = true;
        }
    }
    Ok(u8::from(failures))
}
