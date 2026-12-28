//! `bitwarden::models` 内联测试（Wave 10.1 起拆分为独立文件，行数红线；
//! `#[path]` 挂载为 `models::tests`，`use super::*` 语义不变）。
use super::*;

    /// sync 响应 fixture：profile + 2 文件夹 + 6 条目（登录 TOTP / 笔记 / 卡 /
    /// 身份 / 已删登录 / 组织登录）。密文字段为 EncString 形态字符串——本层
    /// 只解析不解密（真实加密 / 解密断言在 `sync` 模块的动态 fixture 测试）。
    const SYNC_FIXTURE: &str = r#"{
        "profile": { "id": "profile-uuid-1", "email": "alice@example.com", "name": "Alice" },
        "folders": [
            { "id": "f-1", "name": "2.folder-cipher-one" },
            { "id": "f-2", "name": "2.folder-cipher-two" }
        ],
        "ciphers": [
            {
                "id": "c-1", "type": 1, "name": "2.name-cipher",
                "login": {
                    "username": "2.username-cipher",
                    "password": "2.password-cipher",
                    "uris": [ { "uri": "2.uri-cipher" }, { "uri": "2.uri-cipher-2" } ],
                    "totp": "2.totp-cipher"
                },
                "notes": "2.notes-cipher", "favorite": true, "folderId": "f-1",
                "revisionDate": "2026-01-01T00:00:00.000Z"
            },
            {
                "id": "c-2", "type": 2, "name": "2.note-name-cipher",
                "notes": "2.note-text-cipher", "favorite": false
            },
            { "id": "c-3", "type": 3, "name": "2.card-name-cipher", "favorite": true, "folderId": "f-2" },
            { "id": "c-4", "type": 4, "name": "2.identity-name-cipher" },
            {
                "id": "c-5", "type": 1, "name": "2.ghost-cipher",
                "login": { "username": "2.ghost-user", "password": "2.ghost-pass", "uris": null, "totp": null },
                "deleted": true, "deletedDate": "2026-02-02T03:04:05.000Z"
            },
            {
                "id": "c-6", "type": 1, "name": "2.org-cipher",
                "login": { "username": "2.org-user", "password": "2.org-pass" },
                "organizationId": "org-1", "revisionDate": "2026-01-02T00:00:00.000Z"
            }
        ],
        "organizations": [
            { "id": "org-1", "key": "4.rsa-wrapped-org-key" }
        ],
        "collections": [
            { "id": "col-1", "name": "2.collection-name-cipher" }
        ]
    }"#;

    #[test]
    fn parse_sync_response_fixture_fields() {
        let sync = parse_sync_response(SYNC_FIXTURE).expect("解析失败");
        // profile / folders。
        assert_eq!(sync.profile.id, "profile-uuid-1");
        assert_eq!(sync.profile.email, "alice@example.com");
        assert_eq!(sync.profile.name.as_deref(), Some("Alice"));
        assert_eq!(sync.folders.len(), 2);
        assert_eq!(sync.folders[0].name, "2.folder-cipher-one");

        // 登录条目：uris 对象数组 / folderId camelCase / revisionDate。
        let login = sync.ciphers.iter().find(|c| c.id == "c-1").unwrap();
        assert_eq!(login.cipher_type, CIPHER_TYPE_LOGIN);
        let login_data = login.login.as_ref().unwrap();
        assert_eq!(
            login_data.uris.as_ref().unwrap()[..],
            [
                UriDto { uri: Some("2.uri-cipher".to_owned()), match_type: None },
                UriDto { uri: Some("2.uri-cipher-2".to_owned()), match_type: None }
            ]
        );
        assert_eq!(
            login_data.uris.as_deref().unwrap()[1].uri.as_deref(),
            Some("2.uri-cipher-2")
        );
        assert_eq!(login_data.totp.as_deref(), Some("2.totp-cipher"));
        assert!(login.favorite);
        assert_eq!(login.folder_id.as_deref(), Some("f-1"));
        assert_eq!(
            login.revision_date.unwrap().to_rfc3339(),
            "2026-01-01T00:00:00+00:00"
        );
        assert_eq!(login.organization_id, None);
        assert!(!login.deleted);

        // 组织条目：organizationId。
        let org_cipher = sync.ciphers.iter().find(|c| c.id == "c-6").unwrap();
        assert_eq!(org_cipher.organization_id.as_deref(), Some("org-1"));
        assert_eq!(
            org_cipher.revision_date.unwrap().to_rfc3339(),
            "2026-01-02T00:00:00+00:00"
        );

        // organizations / collections 解析（Wave 1 只解析不映射 UI）。
        assert_eq!(sync.organizations.len(), 1);
        assert_eq!(sync.organizations[0].id, "org-1");
        assert_eq!(
            sync.organizations[0].key.as_deref(),
            Some("4.rsa-wrapped-org-key")
        );
        assert_eq!(sync.collections.len(), 1);
        assert_eq!(sync.collections[0].id, "col-1");
        assert_eq!(
            sync.collections[0].name.as_deref(),
            Some("2.collection-name-cipher")
        );

        // 可选字段缺省（无 login / notes 的卡条目）。
        let card = sync.ciphers.iter().find(|c| c.id == "c-3").unwrap();
        assert_eq!(card.cipher_type, CIPHER_TYPE_CARD);
        assert!(card.login.is_none());
        assert!(card.notes.is_none());
        assert!(card.favorite);
        assert!(card.revision_date.is_none());
        assert!(card.deleted_date.is_none());
    }

    #[test]
    fn deleted_semantics_both_fields_modeled() {
        let sync = parse_sync_response(SYNC_FIXTURE).expect("解析失败");
        // c-5：deleted 布尔位与 deletedDate 同时建模。
        let ghost = sync.ciphers.iter().find(|c| c.id == "c-5").unwrap();
        assert!(ghost.deleted);
        assert_eq!(
            ghost.deleted_date.unwrap().to_rfc3339(),
            "2026-02-02T03:04:05+00:00"
        );

        // 只带 deletedDate、不带 deleted 布尔的实现（Vaultwarden 变体）同样解析。
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [
                { "id": "d-1", "type": 1, "name": "2.x", "deletedDate": "2026-03-03T00:00:00.000Z" }
            ],
            "organizations": [],
            "collections": []
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("解析失败");
        let cipher = &parsed.ciphers[0];
        assert!(!cipher.deleted); // 布尔位缺省 false
        assert!(cipher.deleted_date.is_some()); // 但 deletedDate 已解析（软删除语义）
    }

    #[test]
    fn parse_failures_are_format_error() {
        let err = parse_sync_response("不是 JSON").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
        // 缺 profile 字段同样 Format。
        let err = parse_sync_response(r#"{"folders":[],"ciphers":[]}"#).unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
    }

    #[test]
    fn parse_cipher_key_profile_orgs_lossy_uris_and_legacy_uri() {
        let json = serde_json::json!({
            "profile": {
                "id": "p-1",
                "email": "alice@example.com",
                "organizations": [ { "id": "org-p", "key": "3.sha256-wrapped" } ]
            },
            "ciphers": [
                {
                    "id": "c-keyed",
                    "type": 1,
                    "name": "2.name",
                    "key": "2.cipher-key-wrapped",
                    "login": {
                        "uris": [
                            { "uri": null, "match": null },
                            { "uri": "2.ok-uri", "match": 1 },
                            { "uri": 12345, "match": "bad" }
                        ],
                        "uri": "2.legacy-uri"
                    }
                },
                { "id": "c-plain", "type": 2, "name": "2.note" }
            ]
        })
        .to_string();
        let sync = parse_sync_response(&json).expect("解析应容错成功");
        assert_eq!(sync.profile.organizations.len(), 1);
        assert_eq!(sync.profile.organizations[0].id, "org-p");
        assert_eq!(sync.profile.organizations[0].key.as_deref(), Some("3.sha256-wrapped"));
        assert_eq!(sync.ciphers[0].key.as_deref(), Some("2.cipher-key-wrapped"));
        assert_eq!(sync.ciphers[1].key, None);
        let login = sync.ciphers[0].login.as_ref().unwrap();
        assert_eq!(
            login.uris.as_deref().unwrap(),
            &[
                UriDto { uri: None, match_type: None },
                UriDto { uri: Some("2.ok-uri".to_owned()), match_type: Some(1) },
            ]
        );
        assert_eq!(login.uri.as_deref(), Some("2.legacy-uri"));
    }

    #[test]
    fn prelogin_models_roundtrip_and_aliases() {
        // 请求体序列化。
        let request = PreloginRequest {
            email: "alice@example.com".into(),
        };
        assert_eq!(
            serde_json::to_string(&request).expect("序列化失败"),
            r#"{"email":"alice@example.com"}"#
        );
        // 官方 camelCase 形态（kdfIterations / kdfMemory / kdfParallelism）。
        let official = serde_json::json!({
            "kdf": 1,
            "kdfIterations": 600_000,
            "kdfMemory": 64,
            "kdfParallelism": 4
        })
        .to_string();
        let response: PreloginResponse = serde_json::from_str(&official).expect("官方形态解析失败");
        assert_eq!(response.kdf, KdfType::ARGON2ID.0);
        assert_eq!(response.iterations, 600_000);
        assert_eq!(response.memory, Some(64));
        assert_eq!(response.parallelism, Some(4));
        // 简写形态。
        let shorthand = serde_json::json!({ "kdf": 0, "iterations": 100_000 }).to_string();
        let response: PreloginResponse = serde_json::from_str(&shorthand).expect("解析失败");
        assert_eq!(response.kdf, KdfType::PBKDF2_SHA256.0);
        assert_eq!(response.memory, None);
        assert_eq!(response.parallelism, None);
        // KdfType 以纯数字序列化（serde transparent newtype）。
        assert_eq!(
            serde_json::to_string(&KdfType::ARGON2ID).expect("序列化失败"),
            "1"
        );
        let parsed: KdfType = serde_json::from_str("0").expect("解析失败");
        assert_eq!(parsed, KdfType::PBKDF2_SHA256);
    }

    #[test]
    fn transport_urls_are_well_formed() {
        let transport = HttpTransport::new("https://vault.bitwarden.com");
        assert_eq!(
            transport.prelogin_url(),
            "https://vault.bitwarden.com/identity/accounts/prelogin"
        );
        assert_eq!(
            transport.legacy_prelogin_url(),
            "https://vault.bitwarden.com/api/accounts/prelogin"
        );
        assert_eq!(
            transport.login_url(),
            "https://vault.bitwarden.com/identity/connect/token"
        );
        assert_eq!(transport.sync_url(), "https://vault.bitwarden.com/api/sync");
        assert_eq!(
            transport.cipher_url(None),
            "https://vault.bitwarden.com/api/ciphers"
        );
        assert_eq!(
            transport.cipher_url(Some("uuid-1")),
            "https://vault.bitwarden.com/api/ciphers/uuid-1"
        );
        assert_eq!(
            transport.send_base_url(),
            "https://vault.bitwarden.com/api/sends"
        );
        // 自托管 Vaultwarden + 尾部 `/`：拼接时归一。
        let self_hosted = HttpTransport::new("  https://bw.example.com/  ");
        assert_eq!(
            self_hosted.prelogin_url(),
            "https://bw.example.com/identity/accounts/prelogin"
        );
        assert_eq!(self_hosted.sync_url(), "https://bw.example.com/api/sync");
        assert_eq!(
            self_hosted.cipher_url(Some("x")),
            "https://bw.example.com/api/ciphers/x"
        );
        // mock 回环注入（本地假服务器测试用）。
        let mock = HttpTransport::new("http://127.0.0.1:38080");
        assert_eq!(
            mock.prelogin_url(),
            "http://127.0.0.1:38080/identity/accounts/prelogin"
        );
    }

    #[test]
    fn fido2_credentials_deserialize_skips_malformed_elements() {
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [{
                "id": "c-fido",
                "type": 1,
                "name": "2.n",
                "login": {
                    "fido2Credentials": [
                        { "credentialId": "2.ok-1", "rpId": "2.rp" },
                        { "credentialId": 12345, "rpId": "2.bad" },
                        "not-an-object",
                        { "credentialId": "2.ok-2", "creationDate": "2026-01-01T00:00:00Z" }
                    ]
                }
            }]
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("坏元素不应拖垮整份 sync 响应");
        let list = parsed.ciphers[0]
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_deref())
            .expect("应保留合法数组");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].credential_id.as_deref(), Some("2.ok-1"));
        assert_eq!(list[1].credential_id.as_deref(), Some("2.ok-2"));
    }

    #[test]
    fn fido2_credentials_accepts_naive_creation_date_and_integer_counter() {
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [{
                "id": "c-fido-lossy",
                "type": 1,
                "name": "2.n",
                "login": {
                    "fido2Credentials": [
                        {
                            "credentialId": "2.ok-naive",
                            "counter": 0,
                            "creationDate": "2025-04-01T10:20:30.123456"
                        },
                        {
                            "credentialId": "2.ok-bad-date",
                            "counter": 5,
                            "creationDate": "not-a-timestamp"
                        }
                    ]
                }
            }]
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("naive/bad date 与整数 counter 不应丢弃 Passkey");
        let list = parsed.ciphers[0]
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_deref())
            .expect("应保留数组");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].counter.as_deref(), Some("0"));
        assert!(list[0].creation_date.is_some());
        assert_eq!(list[1].counter.as_deref(), Some("5"));
        assert!(list[1].creation_date.is_none());
    }

    /// Wave 10.1 P0-3：`fields` / `passwordHistory` / `domains` 单元素异常
    /// lossy 跳过，不打挂整份 sync（真实 Vaultwarden 曾下发字符串 `type`）。
    #[test]
    fn lossy_fields_history_and_domains_survive_malformed_elements() {
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [{
                "id": "c-1",
                "type": 1,
                "name": "2.n",
                "fields": [
                    { "name": "2.ok", "value": "2.v", "type": 1 },
                    { "name": "2.bad-type", "value": "2.v", "type": "hidden" },
                    "not-an-object"
                ],
                "passwordHistory": [
                    { "password": "2.old", "lastUsedDate": "2026-01-01T00:00:00Z" },
                    { "password": 424242 },
                    "garbage"
                ]
            }],
            "domains": {
                "equivalentDomains": [["ok.com"], "not-a-group", [42, "bad-member"]],
                "globalEquivalentDomains": [
                    { "type": 1, "domains": ["g1.com"], "excluded": false },
                    { "type": "bad-type", "domains": ["x.com"] },
                    "garbage"
                ]
            }
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("单元素异常不得打挂整份 sync");
        let cipher = &parsed.ciphers[0];
        let fields = cipher.fields.as_deref().expect("fields 应保留");
        assert_eq!(fields.len(), 1, "坏 type 字符串元素跳过: {fields:?}");
        assert_eq!(fields[0].name.as_deref(), Some("2.ok"));
        assert_eq!(fields[0].field_type, Some(1));
        let history = cipher.password_history.as_deref().expect("history 应保留");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].password.as_deref(), Some("2.old"));

        let domains = parsed.domains.as_ref().expect("domains 应保留");
        assert_eq!(domains.equivalent_domains, vec![vec!["ok.com".to_owned()]]);
        assert_eq!(domains.global_equivalent_domains.len(), 1);
        assert_eq!(domains.global_equivalent_domains[0].domains, ["g1.com"]);
        assert!(!domains.global_equivalent_domains[0].excluded);

        // domains 整体非对象（如数组）→ 置 None 而非报错。
        let bad = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [],
            "domains": ["unexpected"]
        })
        .to_string();
        let parsed = parse_sync_response(&bad).expect("domains 异常应降级为 None");
        assert!(parsed.domains.is_none());
    }

    /// Wave 10.1：软删除 / 组织创建 / 2FA 重发端点 URL 形态。
    #[test]
    fn wave10_endpoint_urls_are_well_formed() {
        let transport = HttpTransport::new("https://vault.bitwarden.com");
        assert_eq!(
            transport.cipher_delete_url("id-1"),
            "https://vault.bitwarden.com/api/ciphers/id-1/delete",
            "软删除端点（P0-4）"
        );
        assert_eq!(
            transport.cipher_create_admin_url(),
            "https://vault.bitwarden.com/api/ciphers/create",
            "组织条目创建端点（P1-8）"
        );
        assert_eq!(
            transport.send_email_login_url(),
            "https://vault.bitwarden.com/api/two-factor/send-email-login",
            "2FA Email 重发端点（P0-5）"
        );
    }
