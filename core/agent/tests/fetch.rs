//! The generic HTTP helpers of `agent::fetch`: redirects never downgrade, and the §6 error envelope is parsed and
//! sanitised.

/// A redirect that has gone through https never downgrades to another scheme.
#[test]
fn redirects_never_downgrade_from_https() {
    use agent::fetch::redirect_allowed;
    let u = |s: &str| reqwest::Url::parse(s).unwrap();
    for (prev, next, ok) in [
        (
            vec!["https://a.example/api/device/v1/bundle"],
            "https://b.example/x",
            true,
        ),
        (
            vec!["https://a.example/api/device/v1/bundle"],
            "http://a.example/x",
            false,
        ),
        (
            vec![
                "https://a.example/api/device/v1/bundle",
                "https://a.example/y",
            ],
            "http://127.0.0.1/x",
            false,
        ),
        (
            vec!["http://127.0.0.1:1/api/device/v1/bundle"],
            "http://127.0.0.1:1/x",
            true,
        ),
        (
            vec!["http://127.0.0.1:1/api/device/v1/bundle"],
            "https://a.example/x",
            true,
        ),
        (
            vec!["https://a.example/api/device/v1/bundle"],
            "ftp://a.example/x",
            false,
        ),
    ] {
        let prev: Vec<_> = prev.into_iter().map(u).collect();
        assert_eq!(redirect_allowed(&prev, &u(next)), ok, "{prev:?} → {next}");
    }
    // 次数上限与默认策略相同（10 次）
    let many: Vec<_> = (0..10)
        .map(|i| u(&format!("https://a.example/{i}")))
        .collect();
    assert!(!redirect_allowed(&many, &u("https://a.example/z")));
}

#[test]
fn parse_error_body_sanitises() {
    use agent::fetch::parse_error_body;
    let long = "a".repeat(400);
    let b = parse_error_body(
        serde_json::json!({"error": {"code": "c-1_x", "message": format!("h\u{7}i\n{long}")}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(b.code, "c-1_x");
    assert!(b.message.starts_with("hia"));
    assert_eq!(b.message.chars().count(), 300);
    for bad in [
        r#"{"error":{"code":"a b","message":"m"}}"#,
        r#"{"error":{"code":"","message":"m"}}"#,
        r#"{"error":"flat"}"#,
        r#"{"message":"m"}"#,
        "<html></html>",
        "",
    ] {
        assert!(parse_error_body(bad.as_bytes()).is_none(), "{bad}");
    }
    let code65 = format!(
        r#"{{"error":{{"code":"{}","message":"m"}}}}"#,
        "a".repeat(65)
    );
    assert!(parse_error_body(code65.as_bytes()).is_none());
}

#[test]
fn error_body_without_a_usable_message_is_still_parsed() {
    use agent::fetch::parse_error_body;
    for body in [
        r#"{"error":{"code":"not_available","message":null}}"#,
        r#"{"error":{"code":"not_available"}}"#,
        r#"{"error":{"code":"not_available","message":7}}"#,
    ] {
        let b = parse_error_body(body.as_bytes()).expect(body);
        assert_eq!((b.code.as_str(), b.message.as_str()), ("not_available", ""));
    }
}
