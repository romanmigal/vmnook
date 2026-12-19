use std::net::TcpListener;
use std::time::Duration;

#[tokio::test]
#[allow(deprecated)]
async fn tls_round_trip_and_reject_untrusted_certificate() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("install the only configured crypto provider");

    let keys = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = keys.cert.pem();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        certificate.as_bytes().to_vec(),
        keys.key_pair.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = axum::Router::new().route("/ready", axum::routing::get(|| async { "ready" }));
    let server = tokio::spawn(
        axum_server::from_tcp_rustls(listener, tls)
            .unwrap()
            .serve(router.into_make_service()),
    );

    let url = format!("https://localhost:{port}/ready");
    let trusted = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .add_root_certificate(reqwest::Certificate::from_pem(certificate.as_bytes()).unwrap())
        .build()
        .unwrap();
    let response = trusted.get(&url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "ready");
    let untrusted = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let error = untrusted.get(&url).send().await.unwrap_err();
    assert!(error.is_connect(), "{error:?}");
    assert!(!error.is_timeout(), "{error:?}");
    server.abort();
}

#[test]
fn gateway_checker_loads_matching_pem_and_refuses_duplicate_users() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let config_dir = temp.path().join("gateway");
    fs::create_dir(&config_dir).unwrap();
    let lifecycle = temp.path().join("lifecycle.json");
    fs::write(
        &lifecycle,
        br#"{"vms":{"fixture":{"ssh":{"identity":"/id","known_hosts":"/hosts"}}}}"#,
    )
    .unwrap();
    let cert = config_dir.join("fixture.crt");
    let key = config_dir.join("fixture.key");
    let keys = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    fs::write(&cert, keys.cert.pem()).unwrap();
    fs::write(&key, keys.key_pair.serialize_pem()).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let gateway = config_dir.join("fixture.json");
    fs::write(
        &gateway,
        serde_json::to_vec(&serde_json::json!({
            "origin":"https://localhost:8443","listen":"127.0.0.1",
            "certificate":cert,"key":key
        }))
        .unwrap(),
    )
    .unwrap();
    let session = config_dir.join("session.key");
    fs::write(&session, [0; 32]).unwrap();
    fs::set_permissions(&session, fs::Permissions::from_mode(0o600)).unwrap();
    let users = config_dir.join("users.yaml");
    let record = format!(
        r#"{{"password_hash":"pbkdf2-sha256$600000${}${}","vms":["fixture"]}}"#,
        "0".repeat(32),
        "0".repeat(64)
    );
    fs::write(&users, format!(r#"{{"fixture":{record}}}"#)).unwrap();
    fs::set_permissions(&users, fs::Permissions::from_mode(0o600)).unwrap();
    let check = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_vmnook"))
            .args(["host", "check-gateway-enrollment", "--config-dir"])
            .arg(&config_dir)
            .arg("--lifecycle")
            .arg(&lifecycle)
            .output()
            .unwrap()
    };
    let correct = check();
    assert!(correct.status.success(), "{correct:?}");
    assert_eq!(correct.stdout, b"gateway enrollment OK: 1 VMs, 1 users\n");
    // Keep the key pair valid so only the SAN or dates can cause a refusal.
    for (name, reason) in [
        ("other.example", "SAN does not cover the origin"),
        ("localhost", "outside its validity period"),
    ] {
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        if name == "localhost" {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        fs::write(&cert, params.self_signed(&keys.key_pair).unwrap().pem()).unwrap();
        let result = check();
        assert_eq!(result.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(reason),
            "{result:?}"
        );
    }
    fs::write(&cert, keys.cert.pem()).unwrap();
    assert!(check().status.success());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(!check().status.success());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let session_link = temp.path().join("second-session-key");
    fs::hard_link(&session, &session_link).unwrap();
    assert!(!check().status.success());
    fs::remove_file(session_link).unwrap();
    let mut oversized = keys.cert.pem();
    oversized.push_str(&" ".repeat(1 << 20));
    fs::write(&cert, oversized).unwrap();
    assert!(!check().status.success());
    fs::write(&cert, keys.cert.pem()).unwrap();
    let real = temp.path().join("original.key");
    fs::rename(&key, &real).unwrap();
    std::os::unix::fs::symlink(&real, &key).unwrap();
    assert!(!check().status.success());
    fs::rename(&real, &key).unwrap();
    assert!(check().status.success());
    let link = temp.path().join("copy.key");
    fs::hard_link(&key, &link).unwrap();
    assert!(!check().status.success());
    fs::remove_file(&link).unwrap();
    fs::set_permissions(&gateway, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!check().status.success());
    fs::set_permissions(&gateway, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(check().status.success());
    fs::write(
        &users,
        format!(r#"{{"fixture":{record},"fixture":{record}}}"#),
    )
    .unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    fs::write(&key, other.key_pair.serialize_pem()).unwrap();
    let refused = check();
    assert_eq!(refused.status.code(), Some(1));
    let errors = String::from_utf8(refused.stderr).unwrap();
    assert!(errors.contains("invalid certificate or key"), "{errors}");
    assert!(
        errors.contains("invalid JSON or identity record"),
        "{errors}"
    );
}
