use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Output, Stdio};

const FIRST: &str = "11.77.1.10";
const SECOND: &str = "11.77.2.10";
const THIRD: &str = "11.77.3.10";

fn command(args: &[&str]) -> Command {
    let (program, args) = args.split_first().unwrap();
    let mut command = Command::new(program);
    command.args(args);
    command
}

fn checked(args: &[&str]) -> Output {
    let output = command(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while !condition() {
        assert!(Instant::now() < deadline, "test endpoint was not ready");
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn stream(path: &str, address: &str, mode: &str) -> (Process, BufReader<ChildStdout>) {
    let mut p = Process(
        command(&[
            "ip", "netns", "exec", "guest0", "python3", path, "client", address, mode,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap(),
    );
    let mut stdout = BufReader::new(p.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    (p, stdout)
}

fn stream_result((mut p, mut output): (Process, BufReader<ChildStdout>), expected: &str) {
    p.0.stdin.take().unwrap().write_all(b"check\n").unwrap();
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), expected);
}

fn fixture(tap: &str, slot: u8, name: &str) -> Record {
    let address = super::super::addresses(slot).unwrap();
    Record {
        schema: 1,
        name: name.into(),
        class: "member".into(),
        tap: tap.into(),
        slot,
        guest: address["guest"].as_str().unwrap().parse().unwrap(),
        gateway: address["gateway"].as_str().unwrap().parse().unwrap(),
        mac: address["mac"].as_str().unwrap().into(),
        uplink: "uplink0".into(),
    }
}

fn local_gateway(record: &Record, guest: &str, peer: &str) {
    checked(&["ip", "netns", "add", guest]);
    checked(&[
        "ip",
        "link",
        "add",
        &record.tap,
        "type",
        "veth",
        "peer",
        "name",
        peer,
        "netns",
        guest,
    ]);
    checked(&["ip", "-n", guest, "link", "set", "lo", "up"]);
    checked(&["ip", "-n", guest, "link", "set", peer, "up"]);
    checked(&[
        "ip",
        "addr",
        "add",
        &format!("{}/30", record.gateway),
        "dev",
        &record.tap,
    ]);
    checked(&["ip", "link", "set", &record.tap, "up"]);
    checked(&[
        "ip",
        "-n",
        guest,
        "addr",
        "add",
        &format!("{}/30", record.guest),
        "dev",
        peer,
    ]);
    checked(&[
        "ip",
        "-n",
        guest,
        "route",
        "add",
        "default",
        "via",
        &record.gateway.to_string(),
    ]);
    let etc = PathBuf::from(format!("/etc/netns/{guest}"));
    fs::create_dir_all(&etc).unwrap();
    fs::write(
        etc.join("resolv.conf"),
        format!("nameserver {}\n", firewall::DNS_ADDRESS),
    )
    .unwrap();
}

#[test]
#[ignore = "requires root, nftables and an isolated mount/network namespace"]
#[allow(deprecated)]
fn isolated_linux_internet() {
    // Refuse to touch the caller's firewall or resolver.
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        fs::read_link("/proc/1/ns/net").unwrap()
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap(),
        fs::read_link("/proc/1/ns/mnt").unwrap()
    );
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let work = tempfile::tempdir().unwrap();
    let path = work.path().to_str().unwrap();
    let file = work.path().join("endpoints.py");
    fs::write(&file, include_str!("../../../tests/internet_network.py")).unwrap();
    let script = file.to_str().unwrap();
    fs::write(work.path().join("dns-state"), "first").unwrap();
    fs::write(work.path().join("push-state"), "initial").unwrap();
    fs::write(work.path().join("resolv.conf"), "nameserver 127.0.0.2\n").unwrap();
    checked(&["mount", "-t", "tmpfs", "tmpfs", "/run"]);
    fs::create_dir("/run/netns").unwrap();
    fs::create_dir("/run/sshd").unwrap();
    checked(&["mount", "-t", "tmpfs", "tmpfs", "/etc/netns"]);
    checked(&[
        "mount",
        "--bind",
        &format!("{path}/resolv.conf"),
        "/etc/resolv.conf",
    ]);
    checked(&["ip", "link", "set", "lo", "up"]);

    let demo = fixture("tap0", 0, "demo");
    let other = fixture("tap1", 1, "other");
    local_gateway(&demo, "guest0", "eth0");
    local_gateway(&other, "guest1", "eth0");
    checked(&["ip", "netns", "add", "wan"]);
    checked(&[
        "ip", "link", "add", "uplink0", "type", "veth", "peer", "name", "eth0", "netns", "wan",
    ]);
    checked(&["ip", "addr", "add", "172.31.77.1/24", "dev", "uplink0"]);
    checked(&["ip", "addr", "add", "13.77.0.1/24", "dev", "uplink0"]);
    checked(&["ip", "link", "set", "uplink0", "up"]);
    checked(&["ip", "-n", "wan", "link", "set", "lo", "up"]);
    checked(&["ip", "-n", "wan", "link", "set", "eth0", "up"]);
    checked(&[
        "ip",
        "-n",
        "wan",
        "addr",
        "add",
        "172.31.77.2/24",
        "dev",
        "eth0",
    ]);
    checked(&[
        "ip",
        "-n",
        "wan",
        "addr",
        "add",
        "13.77.0.2/24",
        "dev",
        "eth0",
    ]);
    for ip in [FIRST, SECOND, THIRD] {
        checked(&[
            "ip",
            "-n",
            "wan",
            "addr",
            "add",
            &format!("{ip}/32"),
            "dev",
            "lo",
        ]);
        checked(&[
            "ip",
            "route",
            "add",
            &format!("{ip}/32"),
            "via",
            "172.31.77.2",
        ]);
    }

    let origin = format!("{path}/origin.pem");
    checked(&[
        "openssl",
        "req",
        "-x509",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-subj",
        "/CN=allowed.test",
        "-addext",
        "subjectAltName=DNS:allowed.test,DNS:blocked.test,DNS:other.test",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-days",
        "1",
        "-out",
        &origin,
        "-keyout",
        &format!("{path}/origin.key"),
    ]);
    checked(&[
        "mount",
        "--bind",
        &origin,
        "/etc/ssl/certs/ca-certificates.crt",
    ]);
    let _dns = Process(command(&["python3", script, "host", path]).spawn().unwrap());
    let _wan = Process(
        command(&["ip", "netns", "exec", "wan", "python3", script, "wan", path])
            .spawn()
            .unwrap(),
    );
    let _peer = Process(
        command(&[
            "ip", "netns", "exec", "guest1", "python3", script, "peer", path,
        ])
        .spawn()
        .unwrap(),
    );
    wait_for(|| {
        ["host-ready", "wan-ready", "peer-ready"]
            .iter()
            .all(|file| work.path().join(file).exists())
    });
    checked(&["curl", "--noproxy", "*", "-fsS", "http://172.16.0.6/"]);
    let _ssh = Process(
        command(&[
            "ip",
            "netns",
            "exec",
            "wan",
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-o",
            "PidFile=none",
            "-o",
            "ListenAddress=0.0.0.0",
            "-o",
            "PerSourcePenalties=no",
            "-o",
            "LogLevel=ERROR",
        ])
        .spawn()
        .unwrap(),
    );

    let ca = work.path().join("intercept.pem");
    fs::write(&ca, web::ca(work.path(), "demo").unwrap()).unwrap();
    let baseline = [
        Egress {
            kind: "nfs".into(),
            reason: "fixture".into(),
            port: 2049,
            destination: demo.gateway,
        },
        Egress {
            kind: "model-provider".into(),
            reason: "fixture".into(),
            port: 22,
            destination: FIRST.parse().unwrap(),
        },
        Egress {
            kind: "model-proxy".into(),
            reason: "fixture".into(),
            port: 18443,
            destination: demo.gateway,
        },
    ];
    let mut host = Host::default();
    if !host.sysctl.exists() {
        host.sysctl = "/sbin/sysctl".into();
    }
    if !host.ip.exists() {
        host.ip = "/sbin/ip".into();
    }
    let apply = |record: &Record, entries: &[Egress], grant: Option<&Grant>| {
        super::super::apply_with_services(&host, record, entries, grant, || {
            if let Some(grant) = grant {
                firewall::replace(&host, record, Some(grant.mode))
            } else {
                firewall::remove(&record.name)
            }
        })
        .unwrap();
    };
    let curl = |guest: &str, opts: &[&str]| {
        let mut args = vec![
            "ip",
            "netns",
            "exec",
            guest,
            "curl",
            "--noproxy",
            "*",
            "--connect-timeout",
            "0.5",
            "--max-time",
            "2",
            "-fsS",
        ];
        args.extend_from_slice(opts);
        command(&args).output().unwrap()
    };
    let ssh = |guest, ip| {
        command(&[
            "ip",
            "netns",
            "exec",
            guest,
            "ssh-keyscan",
            "-T",
            "1",
            "-t",
            "ed25519",
            ip,
        ])
        .output()
        .unwrap()
    };
    let udp = |guest, ip| {
        command(&[
            "ip", "netns", "exec", guest, "python3", script, "client", ip, "udp",
        ])
        .output()
        .unwrap()
    };
    let isolate = || {
        for target in ["172.16.0.6", "172.31.77.2", "13.77.0.2"] {
            assert!(
                !curl("guest0", &[&format!("http://{target}")])
                    .status
                    .success()
            );
        }
    };
    let worker = |grant: &Grant| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let grant = Arc::new(grant.clone());
        fs::create_dir_all(ready("demo").parent().unwrap()).unwrap();
        if ready("demo").exists() {
            fs::remove_file(ready("demo")).unwrap();
        }
        let state = work.path().to_path_buf();
        let record = fixture("tap0", 0, "demo");
        runtime.spawn(async move { worker(&record, &state, grant, json!({})).await.unwrap() });
        wait_for(|| ready("demo").exists());
        runtime
    };

    let all = Grant {
        mode: Mode::All,
        names: vec![],
    };
    apply(&other, &[], None);
    apply(&demo, &baseline, Some(&all));
    let live_worker = worker(&all);
    wait_for(|| !ssh("guest0", FIRST).stdout.is_empty());
    assert!(ssh("guest1", FIRST).stdout.is_empty());
    assert!(
        curl("guest0", &["--cacert", &origin, "https://allowed.test/"])
            .status
            .success()
    );
    assert!(udp("guest0", FIRST).status.success());
    isolate();
    let outside = stream(script, FIRST, "stream");
    let inbound = stream(script, FIRST, "push");
    let inside = stream(script, "172.16.0.1", "local");

    let only = Grant {
        mode: Mode::Only,
        names: vec!["allowed.test".into()],
    };
    drop(live_worker);
    apply(&demo, &baseline, Some(&only));
    let live_worker = worker(&only);
    stream_result(outside, "closed");
    fs::write(work.path().join("push-state"), "only").unwrap();
    stream_result(inbound, "closed");
    let ca = ca.to_str().unwrap();
    let response = curl("guest0", &["--cacert", ca, "https://allowed.test/"]);
    assert_eq!(
        response.stdout,
        b"allowed.test",
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    assert_eq!(
        curl("guest0", &["http://allowed.test/"]).stdout,
        b"allowed.test"
    );
    assert!(
        !curl("guest0", &[&format!("http://{FIRST}")])
            .status
            .success()
    );
    assert!(
        !curl(
            "guest0",
            &[
                "--cacert",
                ca,
                "--resolve",
                &format!("blocked.test:443:{FIRST}"),
                "https://blocked.test/"
            ]
        )
        .status
        .success()
    );
    assert!(
        !curl(
            "guest0",
            &[
                "--cacert",
                ca,
                "-H",
                "Host: blocked.test",
                "https://allowed.test/"
            ]
        )
        .status
        .success()
    );
    assert!(
        !curl(
            "guest0",
            &[
                "--cacert",
                ca,
                "--resolve",
                &format!("blocked.test:443:{FIRST}"),
                "-L",
                "https://allowed.test/redirect"
            ]
        )
        .status
        .success()
    );
    assert!(ssh("guest0", FIRST).stdout.is_empty());
    let proxy_connection = stream(script, "172.16.0.1", "model");
    isolate();

    let except = Grant {
        mode: Mode::Except,
        names: vec!["blocked.test".into()],
    };
    drop(live_worker);
    apply(&demo, &baseline, Some(&except));
    let live_worker = worker(&except);
    assert!(
        !curl("guest0", &["--cacert", &origin, "https://allowed.test/"])
            .status
            .success()
    );
    assert!(
        !curl(
            "guest0",
            &[
                "--resolve",
                &format!("blocked.test:443:{FIRST}"),
                "--cacert",
                &origin,
                "https://blocked.test/"
            ]
        )
        .status
        .success()
    );
    for ip in [FIRST, THIRD] {
        assert!(ssh("guest0", ip).stdout.is_empty());
    }
    assert!(
        curl("guest0", &["--cacert", &origin, "https://other.test/"])
            .status
            .success()
    );
    assert!(!ssh("guest0", SECOND).stdout.is_empty());
    assert!(udp("guest0", SECOND).status.success());
    isolate();
    let old = stream(script, SECOND, "stream");
    fs::write(work.path().join("dns-state"), "second").unwrap();
    wait_for(|| !ssh("guest0", FIRST).stdout.is_empty());
    stream_result(old, "closed");
    assert!(ssh("guest0", SECOND).stdout.is_empty());
    fs::write(work.path().join("dns-state"), "fail").unwrap();
    wait_for(|| !udp("guest0", FIRST).status.success());
    assert!(ssh("guest0", FIRST).stdout.is_empty());
    fs::write(work.path().join("dns-state"), "first").unwrap();
    wait_for(|| !ssh("guest0", SECOND).stdout.is_empty());
    let old = stream(script, SECOND, "stream");
    let inbound = stream(script, SECOND, "push");

    drop(live_worker);
    apply(&demo, &baseline, None);
    stream_result(old, "closed");
    fs::write(work.path().join("push-state"), "revoked").unwrap();
    stream_result(inbound, "closed");
    stream_result(inside, "continues");
    stream_result(proxy_connection, "continues");
    assert!(ssh("guest1", FIRST).stdout.is_empty());
    assert!(ssh("guest0", SECOND).stdout.is_empty());
    assert!(!ssh("guest0", FIRST).stdout.is_empty());
}
