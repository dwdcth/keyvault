//! 安全占位符展开（Wave 4）：`{USERNAME}` / `{PASSWORD}` / `{TOTP}` / `{URL}` /
//! `{NOTES}` / `{REF:<item_id>:<field>}`，防循环引用（深度上限 [`MAX_DEPTH`]）。
//!
//! 契约见 `lib.rs`「placeholders」节：未知占位符原样保留；`{TOTP}` 无配置 →
//! `Err(Format)`；`{REF}` 目标不存在 → `Err(Format)`；嵌套深度超上限或自引用 →
//! `Err(Format)`。

use crate::error::CoreError;
use crate::model::{Vault, VaultItem};

/// `{REF:...}` 嵌套深度上限。
pub const MAX_DEPTH: usize = 4;

/// 展开模板中的安全占位符。
///
/// `unix_time` 供 `{TOTP}` 计算当前验证码。无占位符 → 原样返回。
pub fn expand(
    template: &str,
    item: &VaultItem,
    vault: &Vault,
    unix_time: u64,
) -> Result<String, CoreError> {
    expand_inner(template, item, vault, unix_time, 0)
}

/// 递归主体：`depth` 为当前模板的嵌套层级（顶层 = 0）。
fn expand_inner(
    template: &str,
    item: &VaultItem,
    vault: &Vault,
    unix_time: u64,
    depth: usize,
) -> Result<String, CoreError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(rel) = after.find('}') else {
            // 未配对的 '{'：剩余原样收尾。
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &after[..rel];
        rest = &after[rel + 1..];
        if name == "USERNAME" {
            out.push_str(&item.username);
        } else if name == "PASSWORD" {
            out.push_str(item.password.as_str());
        } else if name == "URL" {
            out.push_str(item.primary_url().unwrap_or(""));
        } else if name == "NOTES" {
            out.push_str(&item.notes);
        } else if name == "TOTP" {
            let Some(config) = &item.totp else {
                return Err(CoreError::Format(
                    "占位符 {TOTP} 无 TOTP 配置".to_owned(),
                ));
            };
            out.push_str(&crate::totp::code(config, unix_time));
        } else if let Some(spec) = name.strip_prefix("REF:") {
            out.push_str(&expand_ref(spec, item, vault, unix_time, depth)?);
        } else {
            // 未知占位符原样保留（含花括号）。
            out.push('{');
            out.push_str(name);
            out.push('}');
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// 展开 `{REF:<item_id>:<field>}`：取目标条目字段值后递归展开。
///
/// - `field` ∈ username | password | url | totp | notes，非法 → `Err(Format)`；
/// - 目标条目不存在 → `Err(Format)`；
/// - 下一层深度超 [`MAX_DEPTH`] 或目标即当前条目（自引用）→
///   `Err(Format("占位符引用深度超上限"))`。
fn expand_ref(
    spec: &str,
    current: &VaultItem,
    vault: &Vault,
    unix_time: u64,
    depth: usize,
) -> Result<String, CoreError> {
    let mut parts = spec.splitn(2, ':');
    let (Some(target_id), Some(field)) = (parts.next(), parts.next()) else {
        return Err(CoreError::Format(format!(
            "占位符 {{REF}} 参数无效：{spec}"
        )));
    };
    let Some(target) = vault.item(target_id) else {
        return Err(CoreError::Format(format!(
            "占位符 {{REF}} 目标条目不存在：{target_id}"
        )));
    };
    let new_depth = depth + 1;
    if new_depth > MAX_DEPTH || target_id == current.id {
        return Err(CoreError::Format("占位符引用深度超上限".to_owned()));
    }
    match field {
        "username" => expand_inner(&target.username, target, vault, unix_time, new_depth),
        "password" => expand_inner(target.password.as_str(), target, vault, unix_time, new_depth),
        "url" => expand_inner(
            target.primary_url().unwrap_or(""),
            target,
            vault,
            unix_time,
            new_depth,
        ),
        "notes" => expand_inner(&target.notes, target, vault, unix_time, new_depth),
        "totp" => match &target.totp {
            Some(config) => Ok(crate::totp::code(config, unix_time)),
            None => Err(CoreError::Format(format!(
                "占位符 {{REF:{target_id}:totp}} 目标无 TOTP 配置"
            ))),
        },
        _ => Err(CoreError::Format(format!(
            "占位符 {{REF}} 字段名非法：{field}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig};
    use chrono::Utc;

    /// RFC 6238 Appendix B 共享密钥（Base32）：t=59 → 6 位码 "287082"。
    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn totp_config() -> TotpConfig {
        TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: Some("RFC6238".into()),
            account_name: Some("tcotp@tools.ietf.org".into()),
        }
    }

    /// 最小登录条目。
    fn item(id: &str, username: &str, password: &str, notes: &str) -> VaultItem {
        VaultItem {
            id: id.to_owned(),
            account_id: "acc-1".to_owned(),
            name: format!("name-{id}"),
            username: username.to_owned(),
            password: SecretString::new(password),
            urls: vec![],
            totp: None,
            notes: notes.to_owned(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn max_depth_is_four() {
        assert_eq!(MAX_DEPTH, 4);
    }

    #[test]
    fn basic_placeholders_expand() {
        let mut a = item("a", "alice", "s3cret", "工作账号");
        a.urls = vec!["https://example.com".to_owned()];
        let vault = Vault {
            items: vec![a.clone()],
            ..Vault::default()
        };
        assert_eq!(
            expand("u={USERNAME} p={PASSWORD} n={NOTES} l={URL}", &a, &vault, 0).unwrap(),
            "u=alice p=s3cret n=工作账号 l=https://example.com"
        );
        // 无 URL → 空串。
        let b = item("b", "bob", "pw", "");
        let vault = Vault {
            items: vec![b.clone()],
            ..Vault::default()
        };
        assert_eq!(
            expand("[{URL}]", &b, &vault, 0).unwrap(),
            "[]"
        );
        // 无占位符原样返回。
        assert_eq!(
            expand("plain text 普通文本", &b, &vault, 0).unwrap(),
            "plain text 普通文本"
        );
    }

    #[test]
    fn totp_placeholder_and_missing_config() {
        // RFC 向量：t=59 → 287082。
        let mut a = item("a", "alice", "pw", "");
        a.totp = Some(totp_config());
        let vault = Vault {
            items: vec![a.clone()],
            ..Vault::default()
        };
        assert_eq!(expand("{TOTP}", &a, &vault, 59).unwrap(), "287082");
        // 无 TOTP 配置 → Err(Format)。
        let b = item("b", "bob", "pw", "");
        let vault = Vault {
            items: vec![b.clone()],
            ..Vault::default()
        };
        assert!(matches!(
            expand("{TOTP}", &b, &vault, 59),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn ref_basic_and_field_kinds() {
        let a = item("a", "alice", "pw-a", "A 的备注");
        let mut b = item("b", "bob", "pw-b", "B 的备注");
        b.urls = vec!["https://b.example.com".to_owned()];
        b.totp = Some(totp_config());
        let vault = Vault {
            items: vec![a.clone(), b.clone()],
            ..Vault::default()
        };
        assert_eq!(
            expand("{REF:b:username} / {REF:b:password} / {REF:b:url} / {REF:b:notes}", &a, &vault, 0)
                .unwrap(),
            "bob / pw-b / https://b.example.com / B 的备注"
        );
        // {REF:...:totp} → 目标当前验证码。
        assert_eq!(expand("{REF:b:totp}", &a, &vault, 59).unwrap(), "287082");
    }

    #[test]
    fn ref_missing_target_and_bad_field() {
        let a = item("a", "alice", "pw", "");
        let vault = Vault {
            items: vec![a.clone()],
            ..Vault::default()
        };
        assert!(matches!(
            expand("{REF:ghost:username}", &a, &vault, 0),
            Err(CoreError::Format(_))
        ));
        assert!(matches!(
            expand("{REF:a:email}", &a, &vault, 0),
            Err(CoreError::Format(_))
        ));
        // 目标无 TOTP → Err。
        assert!(matches!(
            expand("{REF:a:totp}", &a, &vault, 0),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn ref_chain_recurses() {
        // 模板 {REF:b:username}：目标值再含 {URL} → 以目标条目为上下文递归展开。
        let a = item("a", "alice", "pw", "");
        let mut b = item("b", "bob", "pw", "");
        b.username = "登录于 {URL}".to_owned();
        b.urls = vec!["https://b.example.com".to_owned()];
        let vault = Vault {
            items: vec![a.clone(), b.clone()],
            ..Vault::default()
        };
        assert_eq!(
            expand("{REF:b:username}", &a, &vault, 0).unwrap(),
            "登录于 https://b.example.com"
        );
        // A → B → C 引用链：b.username 引 c.username。
        let c = item("c", "carol", "pw-c", "");
        let b2 = item("b", "{REF:c:username}", "pw", "");
        let vault = Vault {
            items: vec![a.clone(), b2, c],
            ..Vault::default()
        };
        assert_eq!(expand("{REF:b:username}", &a, &vault, 0).unwrap(), "carol");
    }

    #[test]
    fn ref_self_reference_rejected() {
        let a = item("a", "alice", "pw", "{REF:a:notes}");
        let vault = Vault {
            items: vec![a.clone()],
            ..Vault::default()
        };
        let err = expand("{REF:a:username}", &a, &vault, 0).unwrap_err();
        assert!(matches!(err, CoreError::Format(ref msg) if msg.contains("深度超上限")));
    }

    #[test]
    fn ref_cycle_rejected() {
        // A.notes ↔ B.notes 互相引用 → 深度爆表。
        let a = item("a", "alice", "pw", "{REF:b:notes}");
        let b = item("b", "bob", "pw", "{REF:a:notes}");
        let vault = Vault {
            items: vec![a.clone(), b],
            ..Vault::default()
        };
        assert!(matches!(
            expand("{REF:b:notes}", &a, &vault, 0),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn ref_depth_limit_four() {
        // 构造链 r0 → r1 → … → r_hops：notes 引下一跳；末跳 notes = "end"。
        let chain = |hops: usize| -> Vault {
            let mut items = Vec::new();
            for i in 0..=hops {
                let notes = if i == hops {
                    "end".to_owned()
                } else {
                    format!("{{REF:r{}:notes}}", i + 1)
                };
                items.push(item(&format!("r{i}"), "u", "p", &notes));
            }
            Vault {
                items,
                ..Vault::default()
            }
        };
        // 4 跳（模板经 4 次 REF 到达终点）→ 成功。
        let ok_vault = chain(4);
        let head = ok_vault.item("r0").unwrap().clone();
        assert_eq!(
            expand(head.notes.as_str(), &head, &ok_vault, 0).unwrap(),
            "end"
        );
        // 5 跳 → 深度超上限。
        let bad_vault = chain(5);
        let head = bad_vault.item("r0").unwrap().clone();
        let err = expand(head.notes.as_str(), &head, &bad_vault, 0).unwrap_err();
        assert!(matches!(err, CoreError::Format(ref msg) if msg.contains("深度超上限")));
    }

    #[test]
    fn unknown_placeholder_kept_verbatim() {
        let a = item("a", "alice", "pw", "");
        let vault = Vault {
            items: vec![a.clone()],
            ..Vault::default()
        };
        assert_eq!(
            expand("{FOO} {USERNAME} {{not-a-placeholder}}", &a, &vault, 0).unwrap(),
            "{FOO} alice {{not-a-placeholder}}"
        );
        // 未配对 '{' 原样收尾。
        assert_eq!(expand("{USERNAME} {", &a, &vault, 0).unwrap(), "alice {");
    }
}
