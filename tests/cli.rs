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
