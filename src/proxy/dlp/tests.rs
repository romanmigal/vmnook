use super::*;
use std::sync::OnceLock;

fn rules() -> &'static scan::Rules {
    static RULES: OnceLock<scan::Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        scan::Rules::new(&["fixture+private".to_owned(), "Internal Only".to_owned()]).unwrap()
    })
}

fn support() -> Profile {
    serde_json::from_value(
        json!({"mask":["email","phone_ru"],"mask_in":["user_text","assistant_text","tool_text"]}),
    )
    .unwrap()
}

fn prompt(content: impl Into<Value>) -> Value {
    json!({"model":"deepseek-flash","messages":[{"role":"user","content":content.into()}]})
}

fn blocked(v: &mut Value) -> Denial {
    payload::inspect(rules(), &support(), v)
        .err()
        .expect("expected a refusal")
}

#[test]
fn rejects_ambiguous_json() {
    for s in [
        r#"{"a":1,"\u0061":2}"#,
        r#"[{"nested":{"k":1,"k":2}}]"#,
        "[] true",
        "NaN",
    ] {
        assert!(payload::strict(s.as_bytes()).is_err());
    }
    for (depth, valid) in [(31, true), (32, true), (33, false)] {
        let data = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(payload::strict(data.as_bytes()).is_ok(), valid);
    }
    for role in ["user", "assistant", "tool", "system"] {
        for text in [
            r#"{"key":"x","key":"\u0065"}"#,
            r#"[  {"x":1,"x":2} ]"#,
            r#"[ "\u123" ]"#,
        ] {
            let mut v = prompt(text);
            v["messages"][0]["role"] = json!(role);
            assert_eq!(blocked(&mut v).error, "invalid_payload");
        }
    }
}

#[test]
fn denies_structured_credentials_and_unreadable_arguments() {
    for key in [
        "api-key",
        "access_token",
        "accessToken",
        "privateKey",
        "clientSecret",
        "password",
        "\u{41f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}",
    ] {
        for val in [json!("x"), json!({"value":["x"]})] {
            let text = json!({key:val}).to_string();
            assert_eq!(blocked(&mut prompt(text.as_str())).rule, "credential");
            let mut v = json!({"messages":[{"role":"assistant","content":null,"tool_calls":[
                {"id":"01","type":"function","function":{"name":"scan","arguments":text}}
            ]}]});
            assert_eq!(blocked(&mut v).rule, "credential");
            v["messages"][0]["tool_calls"][0]["function"]["arguments"] = json!(r#"{"x":1,"x":2}"#);
            assert_eq!(blocked(&mut v).error, "invalid_payload");
        }
    }
    let mut v = prompt("ordinary words");
    v["tools"] = json!([{"type":"function","function":{"name":"f","parameters":{
        "properties":{"password":{"type":"string"}}}}}]);
    payload::inspect(rules(), &support(), &mut v).unwrap();
    v["tools"][0]["function"]["description"] = json!("demo@example.org");
    assert_eq!(blocked(&mut v).source, "tool_schema");
    assert_eq!(
        blocked(&mut prompt(r#"{"log":"{\"apiKey\":\"x\"}"}"#)).rule,
        "credential"
    );
}

#[test]
fn documents_and_secrets_override_masking() {
    for (rule, pattern) in [
        ("credential", "Bearer demo-token-only"),
        ("credential", "https://guest:demo@example.org"),
        ("credential", "-----BEGIN RSA PRIVATE KEY-----"),
        ("credential", "api_key = fixture"),
        ("passport_ru", "01 02 345678"),
        (
            "passport_ru",
            "\u{43f}\u{430}\u{441}\u{43f}\u{43e}\u{440}\u{442} 0102345678",
        ),
        ("inn_ru", "\u{418}\u{41d}\u{41d} 1234567890"),
        ("inn_ru", "1234567894"),
        ("inn_ru", "123456789047"),
        ("snils_ru", "112-233-445 95"),
        ("snils_ru", "11223344595"),
        ("payment_card", "4111 1111 1111 1111"),
        ("dictionary", "FIXTURE+private"),
        ("dictionary", "Internal\u{a0}Only"),
        ("ambiguous_text", "abc\u{200b}def"),
    ] {
        assert_eq!(
            blocked(&mut prompt(format!("demo@example.org, {pattern}"))).rule,
            rule,
            "{pattern}"
        );
    }
    for benign in [
        "order 1234567890",
        "orders 123456789012",
        "password reset",
        "Use the API key option",
        "fixtureXprivate",
        "[EMAIL] [PHONE]",
        "[INFO] 204 No Content",
        r#"{"password":null}"#,
    ] {
        payload::inspect(rules(), &Profile::default(), &mut prompt(benign)).unwrap();
    }
}

#[test]
fn masks_only_plain_text_and_preserves_surrounding_unicode() {
    let mut v = prompt("\u{43f}\u{43e} \"demo@example.org\" +7 (000) 000-00-00 \u{43a}");
    for role in ["assistant", "tool"] {
        v["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role":role,"content":"demo@example.org"}));
    }
    let result = payload::inspect(rules(), &support(), &mut v).unwrap();
    assert_eq!(result.counts["email"], 3);
    assert_eq!(result.counts["phone_ru"], 1);
    assert_eq!(
        v["messages"][0]["content"],
        "\u{43f}\u{43e} \"[EMAIL]\" [PHONE] \u{43a}"
    );
    assert!(
        payload::inspect(rules(), &support(), &mut v)
            .unwrap()
            .counts
            .is_empty()
    );
    assert!(
        payload::inspect(
            rules(),
            &Profile::default(),
            &mut prompt("demo@example.org")
        )
        .is_err()
    );
    assert_eq!(
        blocked(&mut prompt(r#"{"x":"demo\u0040example.org"}"#)).source,
        "structured_text"
    );
    let mut v =
        prompt(json!([{"type":"text","text":"demo@"},{"type":"text","text":"example.org"}]));
    assert_eq!(blocked(&mut v).source, "text_parts");
    assert_eq!(
        blocked(&mut prompt("demo@example.org ".repeat(257))).rule,
        "too_many_matches"
    );
}

#[test]
fn refusals_identify_message_fields_without_echoing_values() {
    for (role, field) in [
        ("user", "name"),
        ("tool", "tool_call_id"),
        ("assistant", "reasoning_content"),
    ] {
        let mut v = json!({"messages":[
            {"role":"system","content":"instructions"},
            {"role":role,"content":"ok",field:"demo@example.org"},
            {"role":"user","content":"password=synthetic"}
        ]});
        let err = blocked(&mut v);
        assert_eq!(err.source, field);
        assert_eq!(err.rule, "email");
        let body = err.body("ref").0;
        assert_eq!(body["message_number"], 2);
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains(field) && message.contains("message 2"));
        assert!(!body.to_string().contains("demo@example.org"));
    }

    let first = blocked(&mut prompt("1234567894"));
    assert_eq!(first.source, "user_text");
    assert_eq!(first.message_number, Some(1));
    let mut malformed = prompt("hi");
    malformed["messages"][0]["name"] = json!(42);
    let invalid = blocked(&mut malformed);
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert!(invalid.body("ref").0.get("message_number").is_none());
}

#[test]
fn reasoning_refusals_only_suggest_a_new_chat_for_assistant_messages() {
    for role in ["system", "developer", "user", "assistant", "tool"] {
        let mut v = json!({"messages":[
            {"role":role, "content":"ok", "reasoning_content":"demo@example.org"}
        ]});
        let err = blocked(&mut v);
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.source, "reasoning_content");
        assert_eq!(err.message_number, Some(1));
        let body = err.body("ref").0;
        let message = body["error"]["message"].as_str().unwrap();
        assert_eq!(
            message.contains("Start a new chat"),
            role == "assistant",
            "{role}"
        );
        assert!(!body.to_string().contains("demo@example.org"));
    }
}

#[test]
fn protected_vm_has_only_local_routes() {
    for class in ["member", "service", "test"] {
        let mut v = json!({"name":"demo","class":class,"managed_model_proxy":true,
            "assignment_generation":null,"slot":null,"egress":[]});
        host::check_vm(&v).unwrap();
        assert!(!host::live_registration(&v));
        v["slot"] = json!(0);
        v["gateway"] = json!("172.16.0.1");
        v["guest"] = json!("172.16.0.2");
        v["assignment_generation"] = json!("a".repeat(32));
        assert!(host::check_vm(&v).is_err());
        v["egress"] = json!([managed::egress(&v["gateway"])]);
        assert!(host::live_registration(&v));
        for mode in ["all", "only", "except"] {
            let mut grant = v.clone();
            grant["internet"] = json!({"mode":mode});
            assert!(host::check_vm(&grant).is_err());
        }
        let mut nfs = v.clone();
        nfs["egress"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"nfs","port":2049,"destination":"172.16.0.1"}));
        assert_eq!(host::check_vm(&nfs).is_ok(), class == "member");
        for kind in ["model-provider", "other", "model-proxy"] {
            let mut bad = v.clone();
            bad["egress"][0]["type"] = json!(kind);
            bad["egress"][0]["destination"] = json!("172.16.0.5");
            assert!(host::check_vm(&bad).is_err());
        }
    }
}

#[test]
fn scans_prefixed_secrets_and_labelled_documents_in_text_and_json() {
    for key in [
        "DB_PASSWORD",
        "DEEPSEEK_API_KEY",
        "bot_token",
        "secret_key",
        "apiToken",
        "token",
        "pass-word",
        "\u{442}\u{43e}\u{43a}\u{435}\u{43d}",
    ] {
        let obj = json!({key: "synthetic"}).to_string();
        assert_eq!(blocked(&mut prompt(obj)).rule, "credential", "{key}");
        assert_eq!(
            blocked(&mut prompt(format!("{key}=synthetic"))).rule,
            "credential",
            "{key}"
        );
    }
    for (text, rule) in [
        (r#"{"inn":"1234567890"}"#, "inn_ru"),
        (r#"{"INN":1234567890}"#, "inn_ru"),
        (r#"{"SNILS":"12345678901"}"#, "snils_ru"),
        (
            "passport \u{441}\u{435}\u{440}\u{438}\u{44f} 4512 \u{43d}\u{43e}\u{43c}\u{435}\u{440} 012345",
            "passport_ru",
        ),
    ] {
        assert_eq!(blocked(&mut prompt(text)).rule, rule);
    }
}

#[test]
fn reads_numeric_log_prefixes_without_skipping_content_or_escaped_json() {
    for sample in [
        "[200] GET /health",
        "[2026-12-20 11:15:00] ready",
        r#"{"max_tokens":20,"key":"value"}"#,
    ] {
        payload::inspect(rules(), &support(), &mut prompt(sample)).unwrap();
    }
    assert_eq!(
        blocked(&mut prompt("[200] GET credential password=fixture")).rule,
        "credential"
    );
    for sample in [
        r#"[200] {"key":"a","key":"b"}"#,
        r#"[200] GET \u0040"#,
        r#"[{"a":1,"a":2}]"#,
    ] {
        assert_eq!(blocked(&mut prompt(sample)).error, "invalid_payload");
    }
    for dash in ['\u{2010}', '\u{2011}', '\u{2013}', '\u{2212}'] {
        let mut v = prompt(format!("Call +7 (000) 000{dash}00{dash}12 today"));
        payload::inspect(rules(), &support(), &mut v).unwrap();
        assert_eq!(v["messages"][0]["content"], "Call [PHONE] today");
    }
}
