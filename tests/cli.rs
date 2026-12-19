use serde::Deserialize;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[derive(Deserialize)]
struct Case {
    argv: Vec<String>,
    root: bool,
    code: i32,
    stdout: String,
    stderr: String,
}

#[test]
fn public_help_parsing_and_non_root_contract() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("fixtures/reference/cli.json")).unwrap();
    let mut discrepancies = Vec::new();
    for case in cases.into_iter().filter(|case| !case.root) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmnook"));
        command.args(&case.argv);
        if unsafe { libc::geteuid() } == 0 {
            command.uid(65534).gid(65534);
        }
        let output = command.output().unwrap();
        let same_text =
            output.stdout == case.stdout.as_bytes() && output.stderr == case.stderr.as_bytes();
        if output.status.code() != Some(case.code) || !same_text {
            discrepancies.push(format!(
                "{:?}: expected {} {:?} {:?}, got {} {:?} {:?}",
                case.argv,
                case.code,
                case.stdout,
                case.stderr,
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(discrepancies.is_empty(), "{}", discrepancies.join("\n"));
}

#[test]
fn host_version_without_root() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vmnook"));
    command.arg("--version");
    if unsafe { libc::geteuid() } == 0 {
        command.uid(65534).gid(65534);
    }
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        output.stdout,
        concat!("vmnook ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn internet_requires_one_mode_and_exact_dns_names() {
    let check = |args: &[&str], code, message: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmnook"));
        command.args(["internet", "grant", "demo"]).args(args);
        if unsafe { libc::geteuid() } == 0 {
            command.uid(65534).gid(65534);
        }
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {error}");
        assert!(error.contains(message), "{error}");
    };
    check(&[], 2, "--only");
    check(&["--all", "--except", "example.org"], 2, "--except");
    for bad in [
        "https://example.org",
        "example.org:443",
        "127.1",
        "*.example.org",
    ] {
        check(&["--only", bad], 2, "expected an exact DNS name");
    }
    check(
        &[
            "--only",
            "Example.ORG.",
            "--only",
            "files.example.org",
            "--only",
            "example.org",
        ],
        1,
        "Run vmnook through sudo on the host",
    );
}

#[test]
fn usage_errors_describe_the_selected_command() {
    for (argv, details) in [
        (vec!["host", "harness-gateway"], &["--config", "<name>"][..]),
        (
            vec!["model", "proxy", "unknown"],
            &["unknown", "model proxy"],
        ),
        (vec!["host", "unknown"], &["unknown", "vmnook host"]),
        (vec!["guest", "unknown"], &["unknown", "vmnook guest"]),
        (vec!["admin", "unpair"], &["unpair", "<host>"]),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vmnook"))
            .args(&argv)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{argv:?}: {error}");
        assert!(
            details.iter().all(|detail| error.contains(detail)),
            "{argv:?}: {error}"
        );
    }
}
