//! Phase 4：YubiKey OTP (`type=3`) 与 FIDO2 / WebAuthn (`type=7`) 2FA 协议与回环测试。

use std::io::{Read as _, Write as _};
use std::net::TcpListener;

use super::{
    BitwardenClient, PreloginResponse, TwoFactorCallback, TwoFactorPrompt, TwoFactorProvider,
    TwoFactorSubmission, parse_two_factor_prompt,
};
use crate::CoreError;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "master-pw-phase4";

fn sample_kdf() -> PreloginResponse {
    PreloginResponse { kdf: 0, iterations: 100_000, memory: None, parallelism: None }
}

struct SubmitCallback {
    provider: Option<TwoFactorProvider>,
    token: String,
}

impl TwoFactorCallback for SubmitCallback {
    fn obtain(&self, _prompt: &TwoFactorPrompt) -> Result<String, CoreError> {
        Ok(self.token.clone())
    }

    fn obtain_submission(
        &self,
        prompt: &TwoFactorPrompt,
    ) -> Result<TwoFactorSubmission, CoreError> {
        Ok(TwoFactorSubmission {
            provider: self.provider.unwrap_or(prompt.provider),
            token: self.token.clone(),
        })
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut chunk).expect("read req");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(he) = header_end && buf.len() >= he + content_len {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn spawn_2fa_server(first_body: String) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().expect("accept 1");
        let _ = read_http_request(&mut s1);
        let resp1 = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            first_body.len(),
            first_body
        );
        s1.write_all(resp1.as_bytes()).expect("write 1");

        let (mut s2, _) = listener.accept().expect("accept 2");
        let req2 = read_http_request(&mut s2);
        let body2 = r#"{"error":"invalid_grant"}"#;
        let resp2 = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body2.len(),
            body2
        );
        s2.write_all(resp2.as_bytes()).expect("write 2");
        req2
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn provider_codes_include_yubikey_and_webauthn() {
    assert_eq!(TwoFactorProvider::Authenticator.as_u8(), 0);
    assert_eq!(TwoFactorProvider::Email.as_u8(), 1);
    assert_eq!(TwoFactorProvider::YubiKeyOtp.as_u8(), 3);
    assert_eq!(TwoFactorProvider::WebAuthn.as_u8(), 7);
    assert_eq!(TwoFactorProvider::from_u8(3), Some(TwoFactorProvider::YubiKeyOtp));
    assert_eq!(TwoFactorProvider::from_u8(7), Some(TwoFactorProvider::WebAuthn));
    assert_eq!(TwoFactorProvider::from_u8(2), None);
    assert_eq!(TwoFactorProvider::from_u8(4), None);
    assert_eq!(TwoFactorProvider::from_u8(99), None);
}

#[test]
fn parse_prompt_extracts_priority_email_hint_and_webauthn_challenge() {
    let body = r#"{
        "TwoFactorProviders":["1","7","3","0"],
        "TwoFactorProviders2":{
            "1":{"Email":"a***@example.com"},
            "7":{"challenge":"abc123","rpId":"vault.example.com","allowCredentials":[{"id":"cred1"}]}
        }
    }"#;
    let prompt = parse_two_factor_prompt(body, EMAIL).expect("prompt");
    assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
    assert_eq!(
        prompt.available_providers,
        vec![
            TwoFactorProvider::Authenticator,
            TwoFactorProvider::YubiKeyOtp,
            TwoFactorProvider::WebAuthn,
            TwoFactorProvider::Email,
        ]
    );
    assert_eq!(prompt.email_hint.as_deref(), Some("a***@example.com"));
    assert_eq!(
        prompt.webauthn_challenge.as_ref().and_then(|v| v.get("challenge")).and_then(|v| v.as_str()),
        Some("abc123")
    );

    // Stringified JSON in TwoFactorProviders2["7"]
    let body_str = r#"{
        "TwoFactorProviders":[7],
        "TwoFactorProviders2":{"7":"{\"challenge\":\"xyz\",\"rpId\":\"vault.example.net\"}"}
    }"#;
    let p2 = parse_two_factor_prompt(body_str, EMAIL).expect("prompt stringified");
    assert_eq!(p2.provider, TwoFactorProvider::WebAuthn);
    assert_eq!(
        p2.webauthn_challenge.as_ref().and_then(|v| v.get("rpId")).and_then(|v| v.as_str()),
        Some("vault.example.net")
    );
}

#[test]
fn login_sends_yubikey_otp_provider_3() {
    let (base, server) = spawn_2fa_server(r#"{"TwoFactorProviders":[3]}"#.to_owned());
    let mut client = BitwardenClient::new(&base).expect("client");
    let cb = SubmitCallback {
        provider: None,
        token: "ccccccbcdefghijklnrtuvcbdefghijklnrtuvcbdefg".to_owned(),
    };
    let err = client
        .login_with_password(EMAIL, PASSWORD, &sample_kdf(), Some(&cb))
        .expect_err("mock returns 401");
    assert!(err.to_string().contains("401"), "err={err}");
    let req = server.join().expect("join");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(body.contains("twoFactorProvider=3"), "body={body}");
    assert!(body.contains("twoFactorToken=ccccccbcdefghijklnrtuvcbdefghijklnrtuvcbdefg"), "body={body}");
}

#[test]
fn login_switches_to_webauthn_provider_7_with_json_assertion() {
    let (base, server) = spawn_2fa_server(
        r#"{"TwoFactorProviders":[0,7],"TwoFactorProviders2":{"7":{"challenge":"c1"}}}"#.to_owned(),
    );
    let mut client = BitwardenClient::new(&base).expect("client");
    let assertion = r#"{"id":"cid","type":"public-key"}"#;
    let cb = SubmitCallback {
        provider: Some(TwoFactorProvider::WebAuthn),
        token: assertion.to_owned(),
    };
    let err = client
        .login_with_password(EMAIL, PASSWORD, &sample_kdf(), Some(&cb))
        .expect_err("mock returns 401");
    assert!(err.to_string().contains("401"), "err={err}");
    let req = server.join().expect("join");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(body.contains("twoFactorProvider=7"), "body={body}");
    assert!(body.contains("twoFactorToken=%7B%22id%22%3A%22cid%22"), "body={body}");
}

#[test]
fn parse_comma_string_providers_and_reject_unsupported_switch() {
    let prompt = parse_two_factor_prompt(r#"{"TwoFactorProviders":"0, 7"}"#, EMAIL)
        .expect("comma string providers");
    assert_eq!(
        prompt.available_providers,
        vec![TwoFactorProvider::Authenticator, TwoFactorProvider::WebAuthn]
    );
    assert!(super::has_unsupported_two_factor(r#"{"TwoFactorProviders":[2]}"#));
    assert!(!super::has_unsupported_two_factor(r#"{"error":"invalid_grant"}"#));
}
