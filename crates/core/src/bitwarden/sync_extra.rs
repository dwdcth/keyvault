//! Wave 10 Track A：sync 解密侧扩展载荷解码（Card / Identity / SshKey /
//! 自定义字段 / 密码历史 / 逐 URI 匹配模式）。
//!
//! 纪律与 `sync.rs` 一致：全部字段 EncString 密文 → 逐字段容错解密
//! （单字段失败按空值处理，不毁掉整条目）；唯 SSH 私钥解密失败由调用方
//! 跳过整条目（无私钥的 SSH 条目视为损坏数据）。本模块只做纯解码，
//! 不触碰 HTTP 与保险库合并（合并仍在 `sync.rs` 的 `apply_sync`）。

use chrono::Utc;

use crate::model::{
    CardData, CustomField, FieldKind, Folder, IdentityData, ItemKind, PasswordHistoryEntry,
    SecretString, SshKeyData,
};

use super::enc::UserKey;

/// 解密单个可选密文字段（失败 / 缺省 → `None`；调用方决定兜底值）。
fn dec(key: &UserKey, raw: Option<&str>) -> Option<String> {
    raw.and_then(|raw| {
        super::enc::EncString::parse(raw)
            .ok()
            .and_then(|enc| key.decrypt_str(&enc).ok())
    })
}

/// 解密可选字段，失败 / 缺省 / 空串 → 空字符串。
fn dec_str(key: &UserKey, raw: Option<&str>) -> String {
    dec(key, raw).unwrap_or_default()
}

/// 解密可选敏感字段（`SecretString` 承载，失败 / 缺省 → 空）。
fn dec_secret(key: &UserKey, raw: Option<&str>) -> SecretString {
    SecretString::new(dec_str(key, raw))
}

/// 解密支付卡载荷（cipher type 3 的 `card` 对象）→ [`CardData`]。
///
/// 字段映射（官方 camelCase → 本地）：`cardholderName` → `cardholder`、
/// `number`、`brand`、`expMonth` / `expYear` → `expiry_month` / `expiry_year`、
/// `code` → `cvv`、`startMonth` / `startYear` → `from_month` / `from_year`。
pub(crate) fn decode_card(
    key: &UserKey,
    dto: Option<&super::dto_extra::CardDto>,
) -> CardData {
    let Some(dto) = dto else {
        return CardData::default();
    };
    CardData {
        cardholder: dec_str(key, dto.cardholder_name.as_deref()),
        number: dec_secret(key, dto.number.as_deref()),
        brand: dec_str(key, dto.brand.as_deref()),
        expiry_month: dec_str(key, dto.exp_month.as_deref()),
        expiry_year: dec_str(key, dto.exp_year.as_deref()),
        cvv: dec_secret(key, dto.code.as_deref()),
        from_month: dec_str(key, dto.start_month.as_deref()),
        from_year: dec_str(key, dto.start_year.as_deref()),
    }
}

/// 解密身份数据（cipher type 4 的 `identity` 对象）→ [`IdentityData`]。
///
/// 20 字段全量映射；`firstName` + `lastName` 合成 `full_name`
/// （`lastName` 同时独立保留）；本地自由文本 `address` 在 address1 为空时
/// 由编码侧（`client_extra`）折入 `address1`，保证往返不丢。
pub(crate) fn decode_identity(
    key: &UserKey,
    dto: Option<&super::dto_extra::IdentityDto>,
) -> IdentityData {
    let Some(dto) = dto else {
        return IdentityData::default();
    };
    let first = dec_str(key, dto.first_name.as_deref());
    let last = dec_str(key, dto.last_name.as_deref());
    let full_name = match (first.is_empty(), last.is_empty()) {
        (false, false) => format!("{first} {last}"),
        (false, true) => first,
        (true, false) => last.clone(),
        (true, true) => String::new(),
    };
    IdentityData {
        full_name,
        email: dec_str(key, dto.email.as_deref()),
        phone: dec_str(key, dto.phone.as_deref()),
        address: String::new(),
        document: String::new(),
        title: dec_str(key, dto.title.as_deref()),
        middle_name: dec_str(key, dto.middle_name.as_deref()),
        last_name: last,
        company: dec_str(key, dto.company.as_deref()),
        ssn: dec_secret(key, dto.ssn.as_deref()),
        username: dec_str(key, dto.username.as_deref()),
        passport_number: dec_secret(key, dto.passport_number.as_deref()),
        license_number: dec_secret(key, dto.license_number.as_deref()),
        address1: dec_str(key, dto.address1.as_deref()),
        address2: dec_str(key, dto.address2.as_deref()),
        address3: dec_str(key, dto.address3.as_deref()),
        city: dec_str(key, dto.city.as_deref()),
        state: dec_str(key, dto.state.as_deref()),
        postal_code: dec_str(key, dto.postal_code.as_deref()),
        country: dec_str(key, dto.country.as_deref()),
    }
}

/// 解密 SSH 密钥载荷（cipher type 5 的 `sshKey` 对象）→ [`SshKeyData`]。
///
/// 兼容仅含公钥/指纹的 SSH 条目；若 `privateKey` 密文存在但解密失败，或三槽全空，
/// 则返回 `None` 跳过该条目。`publicKey` 存在时自动提取 `key_type` 与 `comment`。
pub(crate) fn decode_ssh_key(
    key: &UserKey,
    dto: Option<&super::dto_extra::SshKeyDto>,
) -> Option<SshKeyData> {
    let dto = dto?;
    let private_key = match dto.private_key.as_deref() {
        None => String::new(),
        Some(raw) if raw.trim().is_empty() => String::new(),
        Some(raw) => dec(key, Some(raw))?,
    };
    let public_key = dec_str(key, dto.public_key.as_deref());
    let fingerprint = dec_str(key, dto.key_fingerprint.as_deref());
    if private_key.is_empty() && public_key.is_empty() && fingerprint.is_empty() {
        return None;
    }
    let (key_type, comment) = parse_openssh_pubkey_meta(&public_key);
    Some(SshKeyData {
        public_key,
        private_key: SecretString::new(private_key),
        key_type,
        fingerprint,
        comment,
        certificate: String::new(),
    })
}

/// 从 OpenSSH 单行公钥 `"<type> <base64>[ <comment>]"` 提取 `(key_type, comment)`。
pub(crate) fn parse_openssh_pubkey_meta(public_key: &str) -> (String, String) {
    let line = public_key.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let mut parts = line.splitn(3, char::is_whitespace).filter(|p| !p.is_empty());
    let Some(first) = parts.next() else {
        return (String::new(), String::new());
    };
    // 确保首段像算法名（ssh-* / ecdsa-* / sk-*），防止把 PEM 头误判为 key_type。
    if !(first.starts_with("ssh-") || first.starts_with("ecdsa-") || first.starts_with("sk-")) {
        return (String::new(), String::new());
    }
    let _blob = parts.next();
    let comment = parts.next().map(str::trim).unwrap_or("").to_owned();
    (first.to_owned(), comment)
}

/// 合并远端与本地的 `ItemKind`，避免远端更新清空 Bitwarden 协议无原生槽位的本地子字段。
pub(crate) fn merge_item_kind(local: &mut ItemKind, remote: &ItemKind) {
    match (local, remote) {
        (ItemKind::SshKey(loc), ItemKind::SshKey(rem)) => {
            if !rem.public_key.is_empty() {
                loc.public_key = rem.public_key.clone();
            }
            if !rem.private_key.is_empty() {
                loc.private_key = rem.private_key.clone();
            }
            if !rem.fingerprint.is_empty() {
                loc.fingerprint = rem.fingerprint.clone();
            }
            if !rem.key_type.is_empty() {
                loc.key_type = rem.key_type.clone();
            }
            if !rem.comment.is_empty() {
                loc.comment = rem.comment.clone();
            }
            // loc.certificate 始终保留本地值。
        }
        (ItemKind::Card(loc), ItemKind::Card(rem)) => {
            loc.cardholder = rem.cardholder.clone();
            loc.number = rem.number.clone();
            loc.brand = rem.brand.clone();
            loc.expiry_month = rem.expiry_month.clone();
            loc.expiry_year = rem.expiry_year.clone();
            loc.cvv = rem.cvv.clone();
            if !rem.from_month.is_empty() {
                loc.from_month = rem.from_month.clone();
            }
            if !rem.from_year.is_empty() {
                loc.from_year = rem.from_year.clone();
            }
        }
        (ItemKind::Identity(loc), ItemKind::Identity(rem)) => {
            let kept_doc = std::mem::take(&mut loc.document);
            let kept_addr = std::mem::take(&mut loc.address);
            *loc = rem.clone();
            loc.document = kept_doc;
            if loc.address.is_empty() {
                loc.address = kept_addr;
            }
        }
        (loc, rem) => *loc = rem.clone(),
    }
}

/// 解密 cipher 附件列表（单附件文件名解密失败则以占位符保留 ID，防 reconcile 误删本地副本）。
pub(crate) fn decode_attachments(
    key: &UserKey,
    dtos: Option<&[super::dto_extra::AttachmentDto]>,
) -> Vec<super::dto_extra::RemoteAttachment> {
    let Some(dtos) = dtos else {
        return Vec::new();
    };
    dtos.iter()
        .filter_map(|dto| {
            let id = dto.id.trim();
            if id.is_empty() {
                return None;
            }
            let (name, name_fallback) = match dec(key, dto.file_name.as_deref()) {
                Some(n) if !n.trim().is_empty() => (n, false),
                _ => (format!("attachment-{id}"), true),
            };
            Some(super::dto_extra::RemoteAttachment {
                id: id.to_owned(),
                name,
                size_bytes: dto.size.unwrap_or(0),
                key_enc: dto.key.clone().filter(|s| !s.trim().is_empty()),
                url: dto.url.clone().filter(|s| !s.trim().is_empty()),
                name_fallback,
            })
        })
        .collect()
}

/// 将 Bitwarden 斜杠约定文件夹名（如 `"工作/服务器"`）还原为本地 `parent_id` 树。
///
/// 仅当父路径在远端文件夹列表中确实存在时才挂载 `parent_id` 并截短末段名；
/// 否则保留原名，不凭空制造虚拟节点。
pub(crate) fn build_folder_hierarchy(folders: &mut [Folder]) {
    let by_full_name: std::collections::HashMap<String, String> = folders
        .iter()
        .map(|f| (f.name.clone(), f.id.clone()))
        .collect();
    let updates: Vec<(usize, String, String)> = folders
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| {
            let (parent_path, leaf) = f.name.rsplit_once('/')?;
            if parent_path.is_empty() || leaf.is_empty() {
                return None;
            }
            let parent_id = by_full_name.get(parent_path)?;
            if parent_id == &f.id {
                return None;
            }
            Some((idx, parent_id.clone(), leaf.to_owned()))
        })
        .collect();
    for (idx, parent_id, leaf) in updates {
        folders[idx].parent_id = Some(parent_id);
        folders[idx].name = leaf;
    }
}

/// 沿 `parent_id` 向上拼出 Bitwarden 斜杠路径（如 `"工作/服务器"`，带 64 跳环防御）。
pub fn full_folder_path(folders: &[Folder], folder_id: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = Some(folder_id);
    let mut hops = 0usize;
    while let Some(id) = cur {
        hops += 1;
        if hops > 64 {
            break;
        }
        let Some(folder) = folders.iter().find(|f| f.id == id) else {
            break;
        };
        if !folder.name.is_empty() {
            parts.push(folder.name.as_str());
        }
        cur = folder.parent_id.as_deref();
    }
    parts.reverse();
    parts.join("/")
}

/// Bitwarden `FieldType` 线值 → [`FieldKind`]（Linked 携带目标属性 ID）。
pub(crate) fn field_kind_from_wire(field_type: u8, linked_id: Option<u32>) -> FieldKind {
    use super::dto_extra::{FIELD_TYPE_BOOLEAN, FIELD_TYPE_HIDDEN, FIELD_TYPE_LINKED};
    match field_type {
        FIELD_TYPE_HIDDEN => FieldKind::Hidden,
        FIELD_TYPE_BOOLEAN => FieldKind::Boolean,
        FIELD_TYPE_LINKED => FieldKind::Linked(linked_id.unwrap_or(0)),
        // Text（0）、缺省与未知线值一律按 Text（宽进：服务器新增类型不毁同步）。
        _ => FieldKind::Text,
    }
}

/// 解密自定义字段数组（`fields`）→ [`CustomField`] 列表。
///
/// Wave 10.1 P1-9：名称 / 值**密文存在但解密失败** → 跳过该字段（不产生
/// 空值字段覆盖本地有效值）；字段名缺失（`name == None`）但值非空 →
/// **保留**（空标签字段，值不丢）；两者皆空 → 跳过。`hidden` 布尔位与
/// `kind` 保持一致（Hidden → `hidden = true`，兼容旧读取路径）。
pub(crate) fn decode_fields(
    key: &UserKey,
    dtos: Option<&[super::dto_extra::FieldDto]>,
) -> Vec<CustomField> {
    let Some(dtos) = dtos else {
        return Vec::new();
    };
    dtos.iter()
        .filter_map(|dto| {
            let label = match dto.name.as_deref() {
                None => String::new(),
                Some(raw) if raw.trim().is_empty() => String::new(),
                Some(raw) => dec(key, Some(raw))?,
            };
            let value = match dto.value.as_deref() {
                None => String::new(),
                Some(raw) if raw.trim().is_empty() => String::new(),
                Some(raw) => dec(key, Some(raw))?,
            };
            if label.is_empty() && value.is_empty() {
                return None;
            }
            let kind = field_kind_from_wire(
                dto.field_type.unwrap_or(super::dto_extra::FIELD_TYPE_TEXT),
                dto.linked_id,
            );
            let hidden = matches!(kind, FieldKind::Hidden);
            Some(CustomField { label, value: SecretString::new(value), hidden, kind })
        })
        .collect()
}

/// 解密密码历史（`login.passwordHistory`）→ [`PasswordHistoryEntry`] 列表。
///
/// 密码解密失败 → 跳过该条；`lastUsedDate` 缺省回退当前时间。
pub(crate) fn decode_password_history(
    key: &UserKey,
    dtos: Option<&[super::dto_extra::PasswordHistoryDto]>,
) -> Vec<PasswordHistoryEntry> {
    let Some(dtos) = dtos else {
        return Vec::new();
    };
    dtos.iter()
        .filter_map(|dto| {
            let password = dec(key, dto.password.as_deref())?;
            if password.is_empty() {
                return None;
            }
            Some(PasswordHistoryEntry {
                password: SecretString::new(password),
                changed_at: dto.last_used_date.unwrap_or_else(Utc::now),
            })
        })
        .collect()
}

/// 解码 Bitwarden FIDO2 私钥（支持 `ECDSA/P-256` PKCS#8 DER 与 `EdDSA/Ed25519`
/// RFC 8410 48B PKCS#8 DER 或 32B 裸种子），返回 `(alg, 私钥编码, COSE 公钥)`。
pub(crate) fn decode_fido2_key_material(
    alg_name: &str,
    curve_name: &str,
    key_der: &[u8],
) -> Option<(crate::passkeys::PasskeyAlg, SecretString, Vec<u8>)> {
    use base64::Engine as _;
    use crate::passkeys::{PasskeyAlg, cose_key_bytes};

    if alg_name.eq_ignore_ascii_case("ECDSA") && curve_name.eq_ignore_ascii_case("P-256") {
        use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, LineEnding};
        let signing_key = p256::ecdsa::SigningKey::from_pkcs8_der(key_der).ok()?;
        let point = signing_key.verifying_key().to_sec1_point(false);
        let encoded = point.as_bytes();
        if encoded.len() != 65 || encoded[0] != 0x04 {
            return None;
        }
        let cose = cose_key_bytes(PasskeyAlg::Es256, &encoded[1..65]).ok()?;
        let pem = signing_key.to_pkcs8_pem(LineEnding::LF).ok()?;
        return Some((PasskeyAlg::Es256, SecretString::new(pem.as_str().to_owned()), cose));
    }
    if alg_name.eq_ignore_ascii_case("EdDSA") && curve_name.eq_ignore_ascii_case("Ed25519") {
        const ED25519_PKCS8_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ];
        let seed_slice: &[u8] = if key_der.len() == 48 && key_der.starts_with(&ED25519_PKCS8_PREFIX) {
            &key_der[16..48]
        } else if key_der.len() == 32 {
            key_der
        } else {
            return None;
        };
        let seed = zeroize::Zeroizing::new(<[u8; 32]>::try_from(seed_slice).ok()?);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing_key.verifying_key().to_bytes();
        let cose = cose_key_bytes(PasskeyAlg::EdDsa, &public).ok()?;
        let b64_seed = base64::engine::general_purpose::STANDARD.encode(*seed);
        return Some((PasskeyAlg::EdDsa, SecretString::new(b64_seed), cose));
    }
    None
}

// 逐 URI 匹配模式（`uris[].match`）的 key 在本地模型中是**解密后的明文
// url**（`VaultItem::uri_match_mode` 按 trim 后明文 key 查询），而 DTO 侧
// 只持有密文——因此下标对齐逻辑内联在 `sync.rs::cipher_to_item`
// （urls 与 raw_uris 依同下标配对），不在本模块提供独立解码函数。

// 内联测试拆分至独立文件（行数红线；`#[path]` 挂载为 `sync_extra::tests`）。
#[cfg(test)]
#[path = "sync_extra_tests.rs"]
mod tests;
