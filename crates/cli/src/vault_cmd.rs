//! `vault` 子命令：status / list / search / get / totp。
//!
//! `get` 默认遮蔽密码与 TOTP 密钥（`•••（N 位）`），`--allow-secrets` 才输出
//! 明文；`totp` 命令语义即取码，直接输出当前验证码明文。

use keyvault_core::model::{ItemKind, Vault, VaultItem};
use keyvault_core::search::SearchFilter;
use keyvault_core::{search, totp, SecretString};
use serde_json::{json, Value};

use crate::ctx::{json_pretty, kind_key, mask, unix_now, CliCtx, CliError};
use crate::VaultCmd;

/// dispatch `vault` 子命令，返回待打印文本。
pub fn dispatch(ctx: &CliCtx, cmd: &VaultCmd) -> Result<String, CliError> {
    match cmd {
        VaultCmd::Status => status(ctx),
        VaultCmd::List { json } => list(ctx, *json),
        VaultCmd::Search { query, json } => search_items(ctx, query, *json),
        VaultCmd::Get {
            id_or_name,
            allow_secrets,
        } => get(ctx, id_or_name, *allow_secrets),
        VaultCmd::Totp { id_or_name } => totp_code(ctx, id_or_name),
    }
}

/// 保险库存在性 / 条目统计 / 账户列表。
fn status(ctx: &CliCtx) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    let mut out = format!("保险库：{}\n", ctx.vault_path.display());
    out.push_str(&format!(
        "条目：{} 存活 / {} 回收站 / {} 收藏\n",
        vault.alive_count(),
        vault.trash_count(),
        vault.favorite_count()
    ));
    out.push_str(&format!("账户（{}）：\n", vault.accounts.len()));
    for acc in &vault.accounts {
        out.push_str(&format!(
            "  {}  {}  [{}]  {}\n",
            acc.id,
            acc.label,
            acc.type_label(),
            if acc.locked { "已锁定" } else { "已解锁" }
        ));
    }
    Ok(out)
}

/// 全部存活条目（id / 名称 / 用户名 / 类型 / 更新时间）。
fn list(ctx: &CliCtx, json: bool) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    let items: Vec<&VaultItem> = vault.items.iter().filter(|i| !i.deleted).collect();
    if json {
        return json_pretty(&Value::Array(item_values(&items)));
    }
    if items.is_empty() {
        return Ok("（无条目）\n".to_owned());
    }
    Ok(render_table(&summary_rows(&items)))
}

/// 名称 / 用户名 / URL 模糊匹配。
fn search_items(ctx: &CliCtx, query: &str, json: bool) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    let filter = SearchFilter {
        query: query.to_owned(),
        ..SearchFilter::default()
    };
    let items = search::filter_items(&vault.items, &filter);
    if json {
        return json_pretty(&Value::Array(item_values(&items)));
    }
    if items.is_empty() {
        return Ok("（无匹配条目）\n".to_owned());
    }
    Ok(render_table(&summary_rows(&items)))
}

/// 条目详情；`reveal` = `--allow-secrets`（放行明文）。
fn get(ctx: &CliCtx, id_or_name: &str, allow_secrets: bool) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    let item = find_item(&vault, id_or_name)?;
    let reveal = allow_secrets;

    let mut pairs: Vec<(String, String)> = vec![
        ("名称".into(), item.name.clone()),
        ("ID".into(), item.id.clone()),
        ("类型".into(), item.kind_tag().label().to_owned()),
        ("用户名".into(), placeholder(&item.username)),
        ("密码".into(), secret_or_mask(reveal, &item.password)),
        (
            "URL".into(),
            if item.urls.is_empty() {
                "（无）".into()
            } else {
                item.urls.join("，")
            },
        ),
        (
            "文件夹".into(),
            vault
                .folder_name(item.folder_id.as_deref())
                .unwrap_or("（无）")
                .to_owned(),
        ),
        (
            "标签".into(),
            if item.tags.is_empty() {
                "（无）".into()
            } else {
                item.tags.join("，")
            },
        ),
        ("收藏".into(), yes_no(item.favorite)),
        ("回收站".into(), yes_no(item.deleted)),
    ];
    match &item.totp {
        Some(cfg) => {
            pairs.push((
                "TOTP".into(),
                format!(
                    "已配置（签发方 {} · 账户 {}；{} 位 · {} 秒周期）",
                    cfg.issuer.as_deref().unwrap_or("未填"),
                    cfg.account_name.as_deref().unwrap_or("未填"),
                    cfg.digits,
                    cfg.period
                ),
            ));
            pairs.push(("TOTP 密钥".into(), secret_or_mask(reveal, &cfg.secret)));
        }
        None => pairs.push(("TOTP".into(), "未配置".into())),
    }
    match &item.kind {
        ItemKind::Card(c) => {
            pairs.push(("持卡人".into(), c.cardholder.clone()));
            pairs.push(("卡组织".into(), c.brand.clone()));
            pairs.push((
                "有效期".into(),
                format!("{} / {}", c.expiry_month, c.expiry_year),
            ));
            pairs.push(("卡号".into(), secret_or_mask(reveal, &c.number)));
            pairs.push(("安全码".into(), secret_or_mask(reveal, &c.cvv)));
        }
        ItemKind::Identity(d) => {
            pairs.push(("姓名".into(), d.full_name.clone()));
            pairs.push(("邮箱".into(), d.email.clone()));
            pairs.push(("电话".into(), d.phone.clone()));
            pairs.push(("地址".into(), d.address.clone()));
            pairs.push(("证件号".into(), d.document.clone()));
        }
        ItemKind::SshKey(k) => {
            pairs.push(("算法".into(), k.key_type.clone()));
            pairs.push(("指纹".into(), k.fingerprint.clone()));
            pairs.push(("公钥".into(), k.public_key.clone()));
            pairs.push(("私钥".into(), secret_or_mask(reveal, &k.private_key)));
            if !k.comment.is_empty() {
                pairs.push(("注释".into(), k.comment.clone()));
            }
        }
        ItemKind::Env(e) => {
            for var in &e.variables {
                pairs.push((
                    format!("变量 {}", var.key),
                    secret_or_mask(reveal, &var.value),
                ));
            }
        }
        ItemKind::Login(_) | ItemKind::Note => {}
        // Wave 10 新类型：主秘密字段 + 备注（完整字段展示随 Track B/C 扩展）。
        ItemKind::BankAccount(b) => {
            pairs.push(("银行".into(), b.bank_name.clone()));
            pairs.push(("账号".into(), secret_or_mask(reveal, &b.account_number)));
            pairs.push(("有效期".into(), b.expiry.clone()));
        }
        ItemKind::DriversLicense(d) => {
            pairs.push(("持证人".into(), d.full_name.clone()));
            pairs.push(("驾照号".into(), secret_or_mask(reveal, &d.number)));
            pairs.push(("有效期至".into(), d.expiry_date.clone()));
        }
        ItemKind::Passport(d) => {
            pairs.push(("持证人".into(), d.full_name.clone()));
            pairs.push(("护照号".into(), secret_or_mask(reveal, &d.number)));
            pairs.push(("有效期至".into(), d.expiry_date.clone()));
        }
        ItemKind::GpgKey(g) => {
            pairs.push(("指纹".into(), g.fingerprint.clone()));
            pairs.push(("算法".into(), g.key_type.clone()));
        }
    }
    for field in &item.fields {
        let value = if field.hidden && !reveal {
            mask(&field.value)
        } else {
            field.value.as_str().to_owned()
        };
        pairs.push((
            format!("字段 {}", field.label),
            if field.hidden {
                format!("{value}（隐藏）")
            } else {
                value
            },
        ));
    }
    pairs.push(("备注".into(), placeholder(&item.notes)));
    pairs.push(("附件".into(), item.attachments.len().to_string()));
    pairs.push(("创建".into(), item.created_at.to_rfc3339()));
    pairs.push(("更新".into(), item.updated_at.to_rfc3339()));
    Ok(render_pairs(&pairs))
}

/// 当前 TOTP 验证码（明文——本命令语义即取码）。
fn totp_code(ctx: &CliCtx, id_or_name: &str) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    let item = find_item(&vault, id_or_name)?;
    let config = item
        .totp
        .as_ref()
        .ok_or_else(|| CliError::Message(format!("条目未配置 TOTP：{}", item.name)))?;
    Ok(totp::code(config, unix_now()))
}

/// 按 ID 精确匹配，否则按名称（大小写不敏感、仅存活条目）唯一匹配。
pub fn find_item<'a>(vault: &'a Vault, id_or_name: &str) -> Result<&'a VaultItem, CliError> {
    if let Some(item) = vault.item(id_or_name) {
        return Ok(item);
    }
    let target = id_or_name.to_lowercase();
    let matched: Vec<&VaultItem> = vault
        .items
        .iter()
        .filter(|i| !i.deleted && i.name.to_lowercase() == target)
        .collect();
    match matched.as_slice() {
        [] => Err(CliError::Message(format!(
            "未找到条目：{id_or_name}（用 vault list 查看全部条目）"
        ))),
        [one] => Ok(one),
        _ => Err(CliError::Message(format!(
            "名称 {id_or_name} 匹配到多个条目，请改用 ID"
        ))),
    }
}

// ===== 输出辅助 =====

/// 空字符串占位显示。
fn placeholder(text: &str) -> String {
    if text.is_empty() {
        "（空）".to_owned()
    } else {
        text.to_owned()
    }
}

/// 是 / 否。
fn yes_no(flag: bool) -> String {
    if flag { "是".into() } else { "否".into() }
}

/// 机密按策略输出：明文或遮蔽。
fn secret_or_mask(reveal: bool, secret: &SecretString) -> String {
    if reveal {
        secret.as_str().to_owned()
    } else {
        mask(secret)
    }
}

/// 表格行：id / 名称 / 用户名 / 类型 / 更新时间。
fn summary_rows(items: &[&VaultItem]) -> Vec<Vec<String>> {
    items
        .iter()
        .map(|i| {
            vec![
                i.id.clone(),
                i.name.clone(),
                i.username.clone(),
                i.kind_tag().label().to_owned(),
                i.updated_at.format("%Y-%m-%d %H:%M").to_string(),
            ]
        })
        .collect()
}

/// 表格行的 JSON 形态（`--json`）。
fn item_values(items: &[&VaultItem]) -> Vec<Value> {
    items
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "name": i.name,
                "username": i.username,
                "kind": kind_key(i.kind_tag()),
                "updated_at": i.updated_at.to_rfc3339(),
            })
        })
        .collect()
}

const TABLE_HEADER: [&str; 5] = ["ID", "名称", "用户名", "类型", "更新时间"];

/// 五列表格（按字符数对齐；CJK 宽度不计，人读够用）。
fn render_table(rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = TABLE_HEADER.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(i) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    let header: Vec<String> = TABLE_HEADER
        .iter()
        .enumerate()
        .map(|(i, h)| pad_chars(h, widths[i]))
        .collect();
    out.push_str(&header.join("  "));
    out.push('\n');
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(i, c)| pad_chars(c, widths[i]))
            .collect();
        out.push_str(&cells.join("  "));
        out.push('\n');
    }
    out
}

/// 右侧补空格到指定字符数。
fn pad_chars(text: &str, width: usize) -> String {
    let mut out = text.to_owned();
    for _ in text.chars().count()..width {
        out.push(' ');
    }
    out
}

/// `键：值` 对齐渲染（键按字符数对齐）。
fn render_pairs(pairs: &[(String, String)]) -> String {
    let width = pairs.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
    let mut out = String::new();
    for (key, value) in pairs {
        out.push_str(&pad_chars(key, width));
        out.push('：');
        out.push_str(value);
        out.push('\n');
    }
    out
}
