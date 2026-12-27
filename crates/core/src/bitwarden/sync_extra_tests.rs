//! `bitwarden::sync_extra` 内联测试（`#[path]` 挂载为 `sync_extra::tests`；
//! `use super::*` 语义不变）。
//!
//! 覆盖：Card / Identity / SshKey / 自定义字段（含 Linked）/ 密码历史
//! （cipher 顶层 `passwordHistory`）/ reprompt / archived / 逐 URI 匹配模式
//! 的**加密往返**，以及 `decrypt_sync` 端到端（type 5 不再跳过、等价域名
//! 进 `DecryptedSync` 与 `apply_sync` 合并）。
use super::*;
use chrono::{DateTime, Utc};

use crate::bitwarden::dto_extra::{
    CardDto, FieldDto, IdentityDto, PasswordHistoryDto, SshKeyDto,
};
use crate::bitwarden::models::{CIPHER_TYPE_LOGIN, CIPHER_TYPE_SSH_KEY};
use crate::bitwarden::sync::decrypt_sync;
use crate::model::{FieldKind, ItemKind, Vault};

fn test_key() -> UserKey {
    UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
}

fn enc(key: &UserKey, plain: &str) -> Option<String> {
    (!plain.is_empty())
        .then(|| key.encrypt_str(plain).expect("加密失败").to_ciphertext())
}

fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
}

/// 解码辅助（容错路径断言用）。
fn dec(key: &UserKey, raw: Option<&str>) -> Option<String> {
    raw.and_then(|raw| {
        super::super::enc::EncString::parse(raw)
            .ok()
            .and_then(|e| key.decrypt_str(&e).ok())
    })
}

#[test]
fn decode_card_full_fields_roundtrip() {
    let key = test_key();
    let dto = CardDto {
        cardholder_name: enc(&key, "张三"),
        number: enc(&key, "6222 0000 1234 5678"),
        brand: enc(&key, "UnionPay"),
        exp_month: enc(&key, "08"),
        exp_year: enc(&key, "2030"),
        code: enc(&key, "123"),
        start_month: enc(&key, "01"),
        start_year: enc(&key, "2024"),
    };
    let card = decode_card(&key, Some(&dto));
    assert_eq!(card.cardholder, "张三");
    assert_eq!(card.number.as_str(), "6222 0000 1234 5678");
    assert_eq!(card.brand, "UnionPay");
    assert_eq!(card.expiry_month, "08");
    assert_eq!(card.expiry_year, "2030");
    assert_eq!(card.cvv.as_str(), "123");
    assert_eq!(card.from_month, "01");
    assert_eq!(card.from_year, "2024");
    // 缺省载荷 / 单字段损坏：逐字段容错（空值，不 panic）。
    assert_eq!(decode_card(&key, None), crate::model::CardData::default());
    let mut corrupt = dto.clone();
    corrupt.number = Some("损坏的密文@@@".to_owned());
    let card = decode_card(&key, Some(&corrupt));
    assert!(card.number.is_empty());
    assert_eq!(card.cardholder, "张三");
}

#[test]
fn decode_identity_composes_full_name_and_all_fields() {
    let key = test_key();
    let dto = IdentityDto {
        title: enc(&key, "Dr."),
        first_name: enc(&key, "San"),
        middle_name: enc(&key, "M"),
        last_name: enc(&key, "Zhang"),
        company: enc(&key, "Acme"),
        ssn: enc(&key, "123-45-6789"),
        username: enc(&key, "szhang"),
        passport_number: enc(&key, "E12345678"),
        license_number: enc(&key, "D998877"),
        email: enc(&key, "san@example.com"),
        phone: enc(&key, "+86 138 0000 0000"),
        address1: enc(&key, "中关村大街 1 号"),
        address2: enc(&key, "3 号楼"),
        address3: None,
        city: enc(&key, "北京"),
        state: enc(&key, "北京"),
        postal_code: enc(&key, "100080"),
        country: enc(&key, "中国"),
    };
    let identity = decode_identity(&key, Some(&dto));
    assert_eq!(identity.full_name, "San Zhang"); // first + " " + last 合成
    assert_eq!(identity.last_name, "Zhang");
    assert_eq!(identity.middle_name, "M");
    assert_eq!(identity.title, "Dr.");
    assert_eq!(identity.company, "Acme");
    assert_eq!(identity.ssn.as_str(), "123-45-6789");
    assert_eq!(identity.passport_number.as_str(), "E12345678");
    assert_eq!(identity.license_number.as_str(), "D998877");
    assert_eq!(identity.email, "san@example.com");
    assert_eq!(identity.phone, "+86 138 0000 0000");
    assert_eq!(identity.address1, "中关村大街 1 号");
    assert_eq!(identity.address2, "3 号楼");
    assert!(identity.address3.is_empty());
    assert_eq!(identity.city, "北京");
    assert_eq!(identity.postal_code, "100080");
    assert_eq!(identity.country, "中国");
    // 只有 last：full_name = last。
    let only_last = IdentityDto {
        last_name: enc(&key, "独姓"),
        ..IdentityDto {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            company: None,
            ssn: None,
            username: None,
            passport_number: None,
            license_number: None,
            email: None,
            phone: None,
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
        }
    };
    assert_eq!(decode_identity(&key, Some(&only_last)).full_name, "独姓");
}

#[test]
fn decode_ssh_key_requires_private_key() {
    let key = test_key();
    let dto = SshKeyDto {
        private_key: enc(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"),
        public_key: enc(&key, "ssh-ed25519 AAAAC3 test@test"),
        key_fingerprint: enc(&key, "SHA256:abcd"),
    };
    let ssh = decode_ssh_key(&key, Some(&dto)).expect("应解码成功");
    assert_eq!(ssh.private_key.as_str(), "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n");
    assert_eq!(ssh.public_key, "ssh-ed25519 AAAAC3 test@test");
    assert_eq!(ssh.fingerprint, "SHA256:abcd");
    // 私钥缺失 / 损坏 → None（整条目跳过信号）。
    assert!(decode_ssh_key(&key, None).is_none());
    let broken = SshKeyDto { private_key: Some("坏密文@@".to_owned()), ..dto.clone() };
    assert!(decode_ssh_key(&key, Some(&broken)).is_none());
}

#[test]
fn decode_fields_all_kinds_and_lossy() {
    let key = test_key();
    let dtos = [
        FieldDto {
            name: enc(&key, "恢复码"),
            value: enc(&key, "9999-8888"),
            field_type: Some(super::super::dto_extra::FIELD_TYPE_HIDDEN),
            linked_id: None,
        },
        FieldDto {
            name: enc(&key, "自动登录"),
            value: enc(&key, "true"),
            field_type: Some(super::super::dto_extra::FIELD_TYPE_BOOLEAN),
            linked_id: None,
        },
        FieldDto {
            name: enc(&key, "关联密码"),
            value: None,
            field_type: Some(super::super::dto_extra::FIELD_TYPE_LINKED),
            linked_id: Some(2),
        },
        FieldDto {
            name: enc(&key, "纯文本"),
            value: enc(&key, "值"),
            field_type: Some(0), // Text（缺省线值）
            linked_id: None,
        },
        // 名与值全空 → 跳过。
        FieldDto { name: enc(&key, ""), value: enc(&key, ""), field_type: Some(0), linked_id: None },
        // 名损坏 → 跳过该字段（不毁其余）。
        FieldDto {
            name: Some("损坏@@".to_owned()),
            value: enc(&key, "x"),
            field_type: Some(0),
            linked_id: None,
        },
        // 未知线值 99 → 宽进按 Text。
        FieldDto {
            name: enc(&key, "未来类型"),
            value: enc(&key, "v"),
            field_type: Some(99),
            linked_id: None,
        },
    ];
    let fields = decode_fields(&key, Some(&dtos));
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0].label, "恢复码");
    assert_eq!(fields[0].value.as_str(), "9999-8888");
    assert_eq!(fields[0].effective_kind(), FieldKind::Hidden);
    assert!(fields[0].hidden, "Hidden 类型应置 legacy hidden 位");
    assert_eq!(fields[1].effective_kind(), FieldKind::Boolean);
    assert_eq!(fields[2].effective_kind(), FieldKind::Linked(2));
    assert_eq!(fields[3].effective_kind(), FieldKind::Text);
    assert_eq!(fields[4].effective_kind(), FieldKind::Text, "未知线值按 Text");
    // Linked 缺 linkedId → 0。
    let orphan = [FieldDto {
        name: enc(&key, "孤儿"),
        value: None,
        field_type: Some(super::super::dto_extra::FIELD_TYPE_LINKED),
        linked_id: None,
    }];
    assert_eq!(
        decode_fields(&key, Some(&orphan))[0].effective_kind(),
        FieldKind::Linked(0)
    );
    assert!(decode_fields(&key, None).is_empty());
}

#[test]
fn decode_password_history_skips_bad_entries() {
    let key = test_key();
    let dtos = [
        PasswordHistoryDto {
            password: enc(&key, "旧密码一号"),
            last_used_date: Some(ts(1_700_000_000)),
        },
        PasswordHistoryDto { password: enc(&key, ""), last_used_date: None }, // 空串跳过
        PasswordHistoryDto {
            password: Some("损坏密文@@".to_owned()),
            last_used_date: Some(ts(1)),
        }, // 解密失败跳过
        PasswordHistoryDto { password: enc(&key, "旧密码二号"), last_used_date: None },
    ];
    let history = decode_password_history(&key, Some(&dtos));
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].password.as_str(), "旧密码一号");
    assert_eq!(history[0].changed_at, ts(1_700_000_000));
    assert_eq!(history[1].password.as_str(), "旧密码二号");
    assert!(decode_password_history(&key, None).is_empty());
}

/// 端到端：type 5 SSH cipher、顶层 `passwordHistory`（主控纠偏后的线位置）、
/// fields、reprompt、archivedDate、uris[].match、domains 一次全量解出。
#[test]
fn decrypt_sync_full_extension_payloads_end_to_end() {
    let key = test_key();
    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-ssh", "type": 5,
                "name": enc(&key, "生产跳板机密钥").unwrap(),
                "sshKey": {
                    "privateKey": enc(&key, "-----BEGIN OPENSSH PRIVATE KEY-----"),
                    "publicKey": enc(&key, "ssh-ed25519 AAAA prod"),
                    "keyFingerprint": enc(&key, "SHA256:prod"),
                },
                "revisionDate": "2026-05-01T00:00:00.000Z"
            },
            {
                "id": "c-login", "type": CIPHER_TYPE_LOGIN,
                "name": enc(&key, "带扩展字段的登录").unwrap(),
                "login": {
                    "username": enc(&key, "alice").unwrap(),
                    "password": enc(&key, "pw").unwrap(),
                    "uris": [
                        { "uri": enc(&key, "https://a.example.com").unwrap(), "match": 1 },
                        { "uri": enc(&key, "https://b.example.com").unwrap() },
                        { "uri": enc(&key, "https://c.example.com").unwrap(), "match": 4 }
                    ]
                },
                "fields": [
                    { "name": enc(&key, "客服 PIN").unwrap(),
                      "value": enc(&key, "4321").unwrap(), "type": 1 },
                    { "name": enc(&key, "关联用户名").unwrap(),
                      "value": null, "type": 3, "linkedId": 1 }
                ],
                // 主控纠偏：passwordHistory 位于 cipher 顶层（与 fields 同级）。
                "passwordHistory": [
                    { "password": enc(&key, "老密码A").unwrap(),
                      "lastUsedDate": "2025-01-01T00:00:00.000Z" }
                ],
                "reprompt": 1,
                "archivedDate": "2026-06-01T12:00:00.000Z"
            }
        ],
        "organizations": [],
        "collections": [],
        "domains": {
            "equivalentDomains": [["example.com", "example.org"]],
            "globalEquivalentDomains": [
                { "type": 1, "domains": ["google.com", "youtube.com"], "excluded": false },
                { "type": 2, "domains": ["被排除.com"], "excluded": true }
            ]
        }
    })
    .to_string();
    let response =
        crate::bitwarden::models::parse_sync_response(&json).expect("解析失败");
    let decrypted = decrypt_sync(&response, &key, &std::collections::BTreeMap::new());

    // SSH type 5 不再跳过。
    let ssh = decrypted.items.iter().find(|i| i.name == "生产跳板机密钥").expect("SSH 条目");
    assert!(matches!(ssh.kind, ItemKind::SshKey(_)));

    // 登录条目扩展字段全量解出。
    let login = decrypted
        .items
        .iter()
        .find(|i| i.name == "带扩展字段的登录")
        .expect("登录条目");
    assert_eq!(login.fields.len(), 2);
    assert_eq!(login.fields[0].label, "客服 PIN");
    assert_eq!(login.fields[0].value.as_str(), "4321");
    assert_eq!(login.fields[0].effective_kind(), FieldKind::Hidden);
    assert_eq!(login.fields[1].effective_kind(), FieldKind::Linked(1));
    assert_eq!(login.password_history.len(), 1);
    assert_eq!(login.password_history[0].password.as_str(), "老密码A");
    assert_eq!(
        login.password_history[0].changed_at.to_rfc3339(),
        "2025-01-01T00:00:00+00:00"
    );
    assert!(login.reprompt, "reprompt=1 应置位");
    assert_eq!(
        login.archived_at.map(|at| at.to_rfc3339()),
        Some("2026-06-01T12:00:00+00:00".to_owned())
    );
    // 逐 URI 匹配模式按解密后明文 url 对齐（密文 key 不可用）。
    assert_eq!(
        login.uri_match_mode("https://a.example.com"),
        Some(1),
        "Host 模式应挂到明文 url"
    );
    assert_eq!(login.uri_match_mode("https://c.example.com"), Some(4));
    assert_eq!(login.uri_match_mode("https://b.example.com"), None);

    // 等价域名：用户组 + 未排除的全局组都进（excluded 组跳过——P0-3）。
    assert_eq!(
        decrypted.equivalent_domains,
        vec![
            vec!["example.com".to_owned(), "example.org".to_owned()],
            vec!["google.com".to_owned(), "youtube.com".to_owned()],
        ]
    );
    assert!(
        !decrypted.equivalent_domains.iter().any(|g| g.contains(&"被排除.com".to_owned())),
        "excluded == true 的全局组不得参与"
    );
    assert!(decrypted.domains_from_remote, "携带 domains 字段应置位");

    // apply_sync：携带 domains 的远端整体替换进 sync_state；
    // 未携带 domains 字段的空载荷（老服务器）不清空本地。
    let mut vault = Vault::default();
    vault.accounts.push(crate::model::Account {
        id: "acc".to_owned(),
        label: "本地".to_owned(),
        kind: crate::model::AccountKind::Local,
        color_seed: 0,
        locked: false,
        created_at: ts(0),
        updated_at: ts(0),
        last_sync_at: None,
    });
    crate::bitwarden::sync::apply_sync(&mut vault, "acc", &decrypted);
    assert_eq!(vault.sync_state.equivalent_domains.len(), 2);
    let empty = crate::bitwarden::sync::DecryptedSync {
        profile_id: "p-1".to_owned(),
        folders: vec![],
        items: vec![],
        mappings: vec![],
        passkeys: vec![],
        equivalent_domains: vec![],
        domains_from_remote: false,
        skipped_ciphers: 0,
    };
    crate::bitwarden::sync::apply_sync(&mut vault, "acc", &empty);
    assert_eq!(
        vault.sync_state.equivalent_domains.len(),
        2,
        "远端未携带 domains 字段（老服务器）→ 保留本地不动"
    );
    // P2：远端携带 domains 字段但为空 → 同步清空（远端权威）。
    let cleared = crate::bitwarden::sync::DecryptedSync {
        profile_id: "p-1".to_owned(),
        folders: vec![],
        items: vec![],
        mappings: vec![],
        passkeys: vec![],
        equivalent_domains: vec![],
        domains_from_remote: true,
        skipped_ciphers: 0,
    };
    crate::bitwarden::sync::apply_sync(&mut vault, "acc", &cleared);
    assert!(
        vault.sync_state.equivalent_domains.is_empty(),
        "远端 domains 为空时应同步清空本地等价域名"
    );
}

/// 非标准旧形态兼容位（可选 fallback 语义说明）：主控纠偏后线位置为
/// cipher 顶层；本用例验证 login 内出现 `passwordHistory` 字段时被
/// **安全忽略**（不 panic、不误读）——顶层权威。
#[test]
fn decrypt_sync_ignores_login_side_password_history_legacy_shape() {
    let key = test_key();
    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [{
            "id": "c-legacy", "type": CIPHER_TYPE_LOGIN,
            "name": enc(&key, "旧形态").unwrap(),
            "login": {
                "username": enc(&key, "u").unwrap(),
                "password": enc(&key, "p").unwrap(),
                "passwordHistory": [
                    { "password": enc(&key, "不应被读取").unwrap() }
                ]
            }
        }],
        "organizations": [],
        "collections": []
    })
    .to_string();
    let response =
        crate::bitwarden::models::parse_sync_response(&json).expect("解析失败");
    let decrypted = decrypt_sync(&response, &key, &std::collections::BTreeMap::new());
    let item = &decrypted.items[0];
    assert!(item.password_history.is_empty(), "login 内旧形态应被忽略");
    // SSH 常量线值完整性。
    assert_eq!(CIPHER_TYPE_SSH_KEY, 5);
}

/// `dec` 辅助自检：加密 → 解密往返（保证 fixture 密文真实可用）。
#[test]
fn encryption_fixture_helper_roundtrip() {
    let key = test_key();
    assert_eq!(dec(&key, enc(&key, "往返").as_deref()), Some("往返".to_owned()));
    assert_eq!(enc(&key, ""), None, "空串应产出 None");
    assert_eq!(dec(&key, None), None);
}
