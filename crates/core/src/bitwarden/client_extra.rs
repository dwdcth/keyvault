//! Wave 10 Track A：`BitwardenClient` 扩展方法与独立函数（行数红线拆分；
//! Sends 相关在 `send_extra.rs`）。
//!
//! 内容分组：
//! - **cipher 写回**：`cipher_request_payload` 全量编码（card / identity /
//!   sshKey / fields / passwordHistory / reprompt / archivedDate /
//!   uris[].match / fido2Credentials）+ 未建模类型守卫；`create_cipher` /
//!   `update_cipher` 方法体（组织条目自动改用组织密钥加密，缺组织密钥则
//!   拒绝写回防覆盖远端）；
//! - **2FA 与会话续期**：`request_email_2fa_code`（`send-email-login`）、
//!   `refresh_login`（`grant_type=refresh_token`）；
//! - **文件夹 CRUD 与回收站**：`create_folder` / `rename_folder` /
//!   `delete_folder` / `restore_cipher` / `purge_cipher`（供 Track B / 主控接线）；
//! - **Passkey 回写（P1-22）**：`encode_fido2_credentials`（ES256 全量双向，
//!   非 ES256 / 不可编码凭证跳过并以返回值计数，由调用方提示，不打日志）；
//! - **Sends（P1-21）**：见 `send_extra.rs`（hideEmail / PUT 编辑 /
//!   removePassword / 文件 v2 + multipart）。

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine as _};
use serde::Deserialize;

use crate::error::CoreError;
use crate::model::{
    CardData, CustomField, FieldKind, IdentityData, ItemKind, PasswordHistoryEntry, SecretString,
    SshKeyData, VaultItem,
};
use crate::passkeys::{PasskeyAlg, PasskeyCredential};
use crate::totp::to_otpauth_url;

use super::client::{
    BitwardenClient, CipherRequest, CipherWriteResponse, LoginRequest, UriRequest, device_identifier,
    ensure_success, io_err,
};
use super::dto_extra::{
    CardDto, FieldDto, IdentityDto, PasswordHistoryDto, SshKeyDto, FIELD_TYPE_BOOLEAN,
    FIELD_TYPE_HIDDEN, FIELD_TYPE_LINKED, FIELD_TYPE_TEXT,
};
use super::enc::{MasterKey, UserKey};
use super::models::{
    CIPHER_TYPE_CARD, CIPHER_TYPE_IDENTITY, CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE,
    CIPHER_TYPE_SSH_KEY, Fido2CredentialDto, PreloginResponse,
};

// ===== cipher 写回载荷（全字段编码 + 未建模类型守卫） =====

/// 条目 → 写回载荷（全部敏感字段用 `key` 加密为 EncString；`key` 可以是
/// 用户密钥或组织密钥——组织条目写回由 [`BitwardenClient::update_cipher`]
/// 自动选择）。
///
/// 守卫：未建模类型（Env / BankAccount / DriversLicense / Passport / GpgKey
/// ——本地专属，无 Bitwarden 线形态）创建与更新一律拒绝，防止推空载荷
/// 覆盖远端。
///
/// Wave 10.1 P1-7：`fido2_passthrough` 提供时（本地未托管 Passkey 的条目，
/// 取自最近 sync 缓存的原始密文 DTO），直接透传远端已有密文，防全量
/// `PUT` 清空远端 Passkeys。返回 `(载荷, 跳过的 Passkey 数)`——跳过数由
/// 调用方显式向上回报。
pub(crate) fn cipher_request_payload(
    key: &UserKey,
    item: &VaultItem,
    passkeys: &[PasskeyCredential],
    fido2_passthrough: Option<&[Fido2CredentialDto]>,
) -> Result<(CipherRequest, usize), CoreError> {
    let (cipher_type, card, identity, ssh_key) = match &item.kind {
        ItemKind::Login(_) => (CIPHER_TYPE_LOGIN, None, None, None),
        ItemKind::Note => (CIPHER_TYPE_NOTE, None, None, None),
        ItemKind::Card(data) => {
            (CIPHER_TYPE_CARD, Some(encode_card(key, data)?), None, None)
        }
        ItemKind::Identity(data) => {
            (CIPHER_TYPE_IDENTITY, None, Some(encode_identity(key, data)?), None)
        }
        ItemKind::SshKey(data) => {
            (CIPHER_TYPE_SSH_KEY, None, None, Some(encode_ssh_key(key, data)?))
        }
        ItemKind::Env(_)
        | ItemKind::BankAccount(_)
        | ItemKind::DriversLicense(_)
        | ItemKind::Passport(_)
        | ItemKind::GpgKey(_) => {
            return Err(CoreError::Other(
                "该条目类型不支持 Bitwarden 云端同步（未建模远端载荷）".into(),
            ));
        }
    };
    let name = key.encrypt_str(&item.name)?.to_ciphertext();
    let notes = optional_encrypt_str(key, &item.notes)?;
    let fields = encode_fields(key, &item.fields)?;
    let password_history = encode_password_history(key, &item.password_history)?;
    let (login, skipped_passkeys) = if cipher_type == CIPHER_TYPE_LOGIN {
        Some(login_request(key, item, passkeys, fido2_passthrough)?)
    } else {
        None
    }
    .map(|(login, skipped)| (Some(login), skipped))
    .unwrap_or((None, 0));
    Ok((
        CipherRequest {
            cipher_type,
            name,
            key: None,
            notes,
            favorite: item.favorite,
            folder_id: item.folder_id.clone(),
            login,
            // 组织归属由调用方按组织分支填充（个人路径保持 None）。
            organization_id: None,
            collection_ids: None,
            fields: (!item.fields.is_empty()).then_some(fields),
            card,
            identity,
            ssh_key,
            reprompt: Some(u8::from(item.reprompt)),
            archived_date: item.archived_at,
            password_history: (!item.password_history.is_empty()).then_some(password_history),
        },
        skipped_passkeys,
    ))
}

/// 登录载荷：username / password / totp / uris（带逐条 match）/ Passkeys。
///
/// Passkey 来源二选一：本地凭据编码（`passkeys` 非空），或远端原始密文
/// 透传（`passkeys` 为空且 `fido2_passthrough` 提供时）。
fn login_request(
    key: &UserKey,
    item: &VaultItem,
    passkeys: &[PasskeyCredential],
    fido2_passthrough: Option<&[Fido2CredentialDto]>,
) -> Result<(LoginRequest, usize), CoreError> {
    let totp = item
        .totp
        .as_ref()
        .map(|config| key.encrypt_str(&to_otpauth_url(config)))
        .transpose()?
        .map(|enc| enc.to_ciphertext());
    let uris: Vec<UriRequest> = item
        .urls
        .iter()
        .filter(|url| !url.is_empty())
        .map(|url| {
            Ok(UriRequest {
                uri: key.encrypt_str(url)?.to_ciphertext(),
                match_type: item.uri_match_mode(url),
            })
        })
        .collect::<Result<_, CoreError>>()?;
    let (fido2_credentials, skipped) = if passkeys.is_empty()
        && let Some(passthrough) = fido2_passthrough.filter(|list| !list.is_empty())
    {
        // P1-7：本地未托管 Passkey 的条目 → 透传远端原始密文（不清空）。
        (Some(passthrough.to_vec()), 0)
    } else {
        encode_fido2_credentials(key, passkeys)?
    };
    Ok((
        LoginRequest {
            username: optional_encrypt_str(key, &item.username)?,
            password: if item.password.is_empty() {
                None
            } else {
                Some(key.encrypt_str(item.password.as_str())?.to_ciphertext())
            },
            totp,
            uris: (!uris.is_empty()).then_some(uris),
            fido2_credentials,
        },
        skipped,
    ))
}

/// 空字符串 → `None`，否则加密为 EncString 协议字符串。
fn optional_encrypt_str(key: &UserKey, value: &str) -> Result<Option<String>, CoreError> {
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(key.encrypt_str(value)?.to_ciphertext()))
    }
}

/// 支付卡载荷编码（字段映射与 [`super::sync_extra::decode_card`] 对偶）。
///
/// Wave 10.1 P2：`startMonth` / `startYear` 是非标槽位（官方网页端不识别，
/// 上传 null 会覆盖服务端已有值）→ 不再上传（`CardDto` 侧
/// `skip_serializing_if` 跳过），解码侧保留读取兼容。
fn encode_card(key: &UserKey, data: &CardData) -> Result<CardDto, CoreError> {
    Ok(CardDto {
        cardholder_name: optional_encrypt_str(key, &data.cardholder)?,
        number: optional_encrypt_str(key, data.number.as_str())?,
        brand: optional_encrypt_str(key, &data.brand)?,
        exp_month: optional_encrypt_str(key, &data.expiry_month)?,
        exp_year: optional_encrypt_str(key, &data.expiry_year)?,
        code: optional_encrypt_str(key, data.cvv.as_str())?,
        start_month: None,
        start_year: None,
    })
}

/// 身份载荷编码（与 [`super::sync_extra::decode_identity`] 对偶）。
///
/// `full_name` + `last_name` → firstName / lastName 拆分（full_name 尾部
/// 恰为 last_name 时剥离，避免往返拼接重复）；本地自由文本 `address` 在
/// `address1` 为空时折入 address1（Bitwarden 无独立 address 自由字段）。
fn encode_identity(key: &UserKey, data: &IdentityData) -> Result<IdentityDto, CoreError> {
    let first_name = strip_name_suffix(&data.full_name, &data.last_name);
    let address1 =
        if data.address1.is_empty() { data.address.as_str() } else { data.address1.as_str() };
    Ok(IdentityDto {
        title: optional_encrypt_str(key, &data.title)?,
        first_name: optional_encrypt_str(key, &first_name)?,
        middle_name: optional_encrypt_str(key, &data.middle_name)?,
        last_name: optional_encrypt_str(key, &data.last_name)?,
        company: optional_encrypt_str(key, &data.company)?,
        ssn: optional_encrypt_str(key, data.ssn.as_str())?,
        username: optional_encrypt_str(key, &data.username)?,
        passport_number: optional_encrypt_str(key, data.passport_number.as_str())?,
        license_number: optional_encrypt_str(key, data.license_number.as_str())?,
        email: optional_encrypt_str(key, &data.email)?,
        phone: optional_encrypt_str(key, &data.phone)?,
        address1: optional_encrypt_str(key, address1)?,
        address2: optional_encrypt_str(key, &data.address2)?,
        address3: optional_encrypt_str(key, &data.address3)?,
        city: optional_encrypt_str(key, &data.city)?,
        state: optional_encrypt_str(key, &data.state)?,
        postal_code: optional_encrypt_str(key, &data.postal_code)?,
        country: optional_encrypt_str(key, &data.country)?,
    })
}

/// `full_name` 尾部恰为 `last_name` 时剥离出 first name。
///
/// Wave 10.1 P2：兼容无分隔空格的中文名形态（`"王小明"` + `"明"`）——
/// 带空格后缀剥离失败后按无空格后缀再试一次，防止往返拼接出
/// `"王小明 明"` 式重复。
fn strip_name_suffix(full_name: &str, last_name: &str) -> String {
    if last_name.is_empty() {
        return full_name.trim().to_owned();
    }
    let spaced = format!(" {last_name}");
    let stripped = full_name
        .strip_suffix(&spaced)
        // 无空格形态（中文姓名常见）：仅当剥离结果非空才采用（防 last_name
        // 与全名相等时剥出空串）。
        .or_else(|| {
            full_name
                .strip_suffix(last_name)
                .filter(|rest| !rest.is_empty())
        })
        .unwrap_or(full_name);
    stripped.trim().to_owned()
}

/// SSH 密钥载荷编码（官方三槽：privateKey / publicKey / keyFingerprint；
/// `key_type` / `comment` / `certificate` 为本地专属不上线）。
fn encode_ssh_key(key: &UserKey, data: &SshKeyData) -> Result<SshKeyDto, CoreError> {
    Ok(SshKeyDto {
        private_key: optional_encrypt_str(key, data.private_key.as_str())?,
        public_key: optional_encrypt_str(key, &data.public_key)?,
        key_fingerprint: optional_encrypt_str(key, &data.fingerprint)?,
    })
}

/// 自定义字段编码（`effective_kind` 归一后映射官方 FieldType 线值）。
fn encode_fields(key: &UserKey, fields: &[CustomField]) -> Result<Vec<FieldDto>, CoreError> {
    fields
        .iter()
        .map(|field| {
            let (field_type, linked_id) = match field.effective_kind() {
                FieldKind::Text => (FIELD_TYPE_TEXT, None),
                FieldKind::Hidden => (FIELD_TYPE_HIDDEN, None),
                FieldKind::Boolean => (FIELD_TYPE_BOOLEAN, None),
                FieldKind::Linked(id) => (FIELD_TYPE_LINKED, Some(id)),
            };
            Ok(FieldDto {
                name: optional_encrypt_str(key, &field.label)?,
                value: optional_encrypt_str(key, field.value.as_str())?,
                field_type: Some(field_type),
                linked_id,
            })
        })
        .collect()
}

/// 密码历史编码（**cipher 顶层** `passwordHistory`；Wave 10.1 P2：跳过
/// 空密码项——空项序列化为 null 密文没有语义，徒增服务端噪音）。
fn encode_password_history(
    key: &UserKey,
    history: &[PasswordHistoryEntry],
) -> Result<Vec<PasswordHistoryDto>, CoreError> {
    history
        .iter()
        .filter(|entry| !entry.password.is_empty())
        .map(|entry| {
            Ok(PasswordHistoryDto {
                password: optional_encrypt_str(key, entry.password.as_str())?,
                last_used_date: Some(entry.changed_at),
            })
        })
        .collect()
}

// ===== Passkey 反向编码（P1-22） =====

/// 本地 Passkey → Bitwarden `login.fido2Credentials` 反向编码。
///
/// 仅 **ES256**（ECDSA + P-256）完整双向；EdDsa 等其他算法或私钥不可解析的
/// 凭据**跳过**（P1-22 守卫：宁缺勿错，防止半编码载荷覆盖远端）。
/// 返回 `(编码结果, 跳过数)`——空列表 → `(None, 0)`；跳过数由调用方提示。
pub fn encode_fido2_credentials(
    key: &UserKey,
    credentials: &[PasskeyCredential],
) -> Result<(Option<Vec<Fido2CredentialDto>>, usize), CoreError> {
    use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
    if credentials.is_empty() {
        return Ok((None, 0));
    }
    let mut encoded = Vec::with_capacity(credentials.len());
    let mut skipped = 0_usize;
    for cred in credentials {
        if cred.alg != PasskeyAlg::Es256 {
            skipped += 1;
            continue;
        }
        let signing_key = match p256::ecdsa::SigningKey::from_pkcs8_pem(cred.private_key.as_str())
            .ok()
            .or_else(|| {
                // 兼容 SEC1 PEM 形态（`-----BEGIN EC PRIVATE KEY-----`）。
                p256::SecretKey::from_sec1_pem(cred.private_key.as_str())
                    .ok()
                    .map(p256::ecdsa::SigningKey::from)
            }) {
            Some(signing_key) => signing_key,
            None => {
                skipped += 1;
                continue;
            }
        };
        let der = match signing_key.to_pkcs8_der() {
            Ok(der) => der,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let credential_id = if cred.raw_id.is_empty() {
            cred.id.clone()
        } else {
            // Wave 10.1 P1-7：保留本地 `id` 的原样字符串形态（解密侧对
            // 非 `b64.` 前缀的值按 UUID / 原文字节兜底），保证往返幂等——
            // 重编成 `b64.` 前缀会让下次 sync 视作新凭据（重复 / 墓碑）。
            // 仅当本地 id 为空（不应发生）才回退 raw_id 编码。
            if cred.id.is_empty() {
                format!("b64.{}", B64_URL.encode(&cred.raw_id))
            } else {
                cred.id.clone()
            }
        };
        encoded.push(Fido2CredentialDto {
            credential_id: Some(key.encrypt_str(&credential_id)?.to_ciphertext()),
            key_type: Some(key.encrypt_str("public-key")?.to_ciphertext()),
            key_algorithm: Some(key.encrypt_str("ECDSA")?.to_ciphertext()),
            key_curve: Some(key.encrypt_str("P-256")?.to_ciphertext()),
            key_value: Some(key.encrypt_str(&B64_URL.encode(der.as_bytes()))?.to_ciphertext()),
            rp_id: Some(key.encrypt_str(&cred.rp_id)?.to_ciphertext()),
            rp_name: None,
            user_handle: (!cred.user_id.is_empty())
                .then(|| key.encrypt_str(&B64_URL.encode(&cred.user_id)))
                .transpose()?
                .map(|enc| enc.to_ciphertext()),
            user_name: optional_encrypt_str(key, &cred.user_name)?,
            user_display_name: optional_encrypt_str(key, &cred.user_display_name)?,
            counter: Some(key.encrypt_str(&cred.sign_count.to_string())?.to_ciphertext()),
            creation_date: Some(cred.created_at),
        });
    }
    Ok(((!encoded.is_empty()).then_some(encoded), skipped))
}

// ===== cipher 写回方法（impl 块跨模块拆分；个人 / 组织双路径） =====

impl BitwardenClient {
    /// 解包组织密钥并缓存 sync 响应中的归属/集合/Passkey/条目级密钥元数据。
    pub(crate) fn apply_sync_metadata(
        &mut self,
        sync_response: &super::models::SyncResponse,
    ) -> Result<(), CoreError> {
        let mut org_keys = std::collections::BTreeMap::new();
        let orgs = sync_response.profile.organizations.iter().chain(&sync_response.organizations);
        for organization in orgs {
            if org_keys.contains_key(&organization.id) {
                continue;
            }
            let Some(key_raw) = organization.key.as_deref().map(str::trim).filter(|s| !s.is_empty())
            else {
                continue;
            };
            let wrapped = super::enc::EncString::parse(key_raw)?;
            let private_key = self.private_key.as_ref().ok_or_else(|| {
                CoreError::Other("未登录 Bitwarden 账户（存在组织密钥但缺少 RSA 私钥，无法解包组织密钥）".into())
            })?;
            let raw = zeroize::Zeroizing::new(super::enc::rsa_private_decrypt(private_key, &wrapped)?);
            org_keys.insert(organization.id.clone(), UserKey::from_raw_64(&raw)?);
        }
        self.org_keys = org_keys;
        self.org_cipher_ids = sync_response
            .ciphers
            .iter()
            .filter_map(|c| {
                let org_id = c.organization_id.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
                Some((c.id.clone(), org_id.to_owned()))
            })
            .collect();
        self.cipher_collections = sync_response
            .ciphers
            .iter()
            .filter_map(|c| {
                let ids = c.collection_ids.as_ref().filter(|ids| !ids.is_empty())?;
                Some((c.id.clone(), ids.clone()))
            })
            .collect();
        self.synced_fido2 = sync_response
            .ciphers
            .iter()
            .filter_map(|c| {
                let list = c.login.as_ref()?.fido2_credentials.as_ref().filter(|l| !l.is_empty())?;
                Some((c.id.clone(), list.clone()))
            })
            .collect();
        self.synced_cipher_keys = sync_response
            .ciphers
            .iter()
            .filter_map(|c| {
                let key = c.key.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
                Some((c.id.clone(), key.to_owned()))
            })
            .collect();
        Ok(())
    }

    /// 创建远端条目：`POST /api/ciphers`（Bearer + 全字段 EncString 加密）
    /// → 返回 cipher UUID。个人条目路径（用户密钥加密）。
    pub fn create_cipher(&self, item: &VaultItem) -> Result<String, CoreError> {
        self.create_cipher_with_passkeys(item, &[])
    }

    /// 创建远端条目（带 Passkey 回写：ES256 凭据编入 `fido2Credentials`）。
    pub fn create_cipher_with_passkeys(
        &self,
        item: &VaultItem,
        passkeys: &[PasskeyCredential],
    ) -> Result<String, CoreError> {
        self.create_cipher_with_passkeys_reported(item, passkeys)
            .map(|(id, _)| id)
    }

    /// 创建远端条目并回报被跳过的 Passkey 数（P1-7：非 ES256 / 不可编码
    /// 凭据跳过数，供 UI 层显式提示「N 个 Passkey 未同步」）。
    pub fn create_cipher_with_passkeys_reported(
        &self,
        item: &VaultItem,
        passkeys: &[PasskeyCredential],
    ) -> Result<(String, usize), CoreError> {
        let token = self.require_token()?;
        let user_key = self.require_user_key()?;
        let (payload, skipped) = cipher_request_payload(user_key, item, passkeys, None)?;
        let response = self
            .http
            .post(self.transport.cipher_url(None))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("创建条目", response)?;
        let created: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        Ok((created.id, skipped))
    }

    /// 在组织内创建条目（组织密钥加密 + `collectionIds`）；会话未解包该
    /// 组织密钥 → 明确拒绝。
    ///
    /// Wave 10.1 P1-8：走官方 `POST /api/ciphers/create` 包装形态
    /// `{"cipher": {...}, "collectionIds": [...]}`（直发 `POST /api/ciphers`
    /// 的组织条目会被部分服务器拒绝或丢 collection）。
    pub fn create_cipher_in_org(
        &self,
        org_id: &str,
        collection_ids: &[String],
        item: &VaultItem,
    ) -> Result<String, CoreError> {
        let org_key = self.org_keys.get(org_id).ok_or_else(|| {
            CoreError::Other(format!("组织 {org_id} 密钥未解包，无法创建组织条目"))
        })?;
        let (mut payload, _skipped) = cipher_request_payload(org_key, item, &[], None)?;
        payload.organization_id = Some(org_id.to_owned());
        payload.collection_ids = (!collection_ids.is_empty()).then(|| collection_ids.to_vec());
        let body = serde_json::json!({
            "cipher": serde_json::to_value(&payload)?,
            "collectionIds": collection_ids,
        });
        let token = self.require_token()?;
        let response = self
            .http
            .post(self.transport.cipher_create_admin_url())
            .bearer_auth(token)
            .json(&body)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("创建组织条目", response)?;
        let created: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        Ok(created.id)
    }

    /// 更新远端条目：`PUT /api/ciphers/{id}`。
    ///
    /// **组织条目写回守卫（Wave 10）**：本会话 sync 时记录过该 cipher 的
    /// 组织归属 → 自动改用组织密钥加密并携带 `organizationId`；组织密钥
    /// 缺失（如同步后组织被移除）→ 明确拒绝，**绝不以用户密钥密文覆盖
    /// 远端组织条目**。未知归属（该会话未 sync 过此条目）→ 用户密钥
    /// （与既有个人条目行为一致）。
    pub fn update_cipher(&self, cipher_id: &str, item: &VaultItem) -> Result<(), CoreError> {
        self.update_cipher_with_passkeys(cipher_id, item, &[])
    }

    /// 更新远端条目（带 Passkey 回写）。
    pub fn update_cipher_with_passkeys(
        &self,
        cipher_id: &str,
        item: &VaultItem,
        passkeys: &[PasskeyCredential],
    ) -> Result<(), CoreError> {
        self.update_cipher_with_passkeys_reported(cipher_id, item, passkeys)
            .map(|_| ())
    }

    /// 更新远端条目并回报被跳过的 Passkey 数（P1-7）。
    ///
    /// Passkey 保护：本地 `passkeys` 为空但最近 sync 见过该条目的
    /// `fido2Credentials` → **透传远端原始密文**（不重加密、不清空）；
    /// 本地凭据编码时非 ES256 / 不可解析项跳过并计入返回值。
    /// 组织条目同时回传 sync 记录的 `collectionIds`（P1-8 防丢 collection）。
    pub fn update_cipher_with_passkeys_reported(
        &self,
        cipher_id: &str,
        item: &VaultItem,
        passkeys: &[PasskeyCredential],
    ) -> Result<usize, CoreError> {
        let passthrough = if passkeys.is_empty() {
            self.synced_fido2.get(cipher_id).map(Vec::as_slice)
        } else {
            None
        };
        let (base_key, org_id) = match self.org_cipher_ids.get(cipher_id) {
            Some(org_id) => {
                let org_key = self.org_keys.get(org_id).ok_or_else(|| {
                    CoreError::Other(format!(
                        "组织 {org_id} 的密钥未解包，已拒绝更新组织条目（防用户密钥密文覆盖远端）"
                    ))
                })?;
                (org_key, Some(org_id))
            }
            None => (self.require_user_key()?, None),
        };
        let (mut payload, skipped) = match self.synced_cipher_keys.get(cipher_id) {
            Some(wrapped_key) => {
                let enc = super::enc::EncString::parse(wrapped_key)?;
                let raw = zeroize::Zeroizing::new(base_key.decrypt(&enc)?);
                let cipher_key = UserKey::from_raw_64(&raw)?;
                let (mut payload, skipped) =
                    cipher_request_payload(&cipher_key, item, passkeys, passthrough)?;
                payload.key = Some(wrapped_key.clone());
                (payload, skipped)
            }
            None => cipher_request_payload(base_key, item, passkeys, passthrough)?,
        };
        if let Some(org_id) = org_id {
            payload.organization_id = Some(org_id.clone());
            // P1-8：回传 sync 记录的集合归属（无记录时不带字段）。
            if let Some(collections) = self.cipher_collections.get(cipher_id) {
                payload.collection_ids = Some(collections.clone());
            }
        }
        let token = self.require_token()?;
        let response = self
            .http
            .put(self.transport.cipher_url(Some(cipher_id)))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("更新条目", response)?;
        let updated: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        if updated.id != cipher_id {
            return Err(CoreError::Other(format!(
                "PUT 响应 id 与请求不一致：期望 {cipher_id}，实际 {}",
                updated.id
            )));
        }
        Ok(skipped)
    }

    // ===== 2FA 与会话续期 =====

    /// 2FA Email 提供方「重发验证码邮件」：`POST /api/two-factor/
    /// send-email-login`（Wave 10.1 P0-5 纠偏：api 域端点 + 携带
    /// `deviceIdentifier`，与登录路径同一稳定设备 ID——部分服务器按设备
    /// 限流 / 判定信任）。
    ///
    /// 服务器在登录尝试被 2FA 拦截时已自动发过一封；本端点供邮件未送达时
    /// 用户主动重发。`MasterKey::derive` 与登录路径同参派生 auth hash。
    pub fn request_email_2fa_code(
        &self,
        email: &str,
        password: &str,
        kdf: &PreloginResponse,
    ) -> Result<(), CoreError> {
        let email = email.trim();
        let master = MasterKey::derive(email, password, kdf)?;
        let auth_hash = master.auth_hash_b64(password);
        let payload = serde_json::json!({
            "email": email,
            "masterPasswordHash": auth_hash,
            "deviceIdentifier": device_identifier(&self.transport.base_url, email),
        });
        let response = self
            .http
            .post(self.transport.send_email_login_url())
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("重发两步验证邮件", response)?;
        Ok(())
    }

    /// 会话续期：`POST /identity/connect/token`（form：`grant_type=
    /// refresh_token`）→ 轮换 `access_token`（服务器轮换 `refresh_token`
    /// 时一并更新），免整账户重登。会话缺 refresh_token → 明确报错。
    ///
    /// Wave 10.1 P2 加固：响应缺 / 空 `access_token` → 报错且**不覆盖**
    /// 既有会话（半吊子续期会让后续请求带空 Bearer）；新 `refresh_token`
    /// 为空 / 缺失时保留旧值（部分服务器不轮换 refresh_token）。
    pub fn refresh_login(&mut self) -> Result<(), CoreError> {
        #[derive(Deserialize)]
        struct RefreshResponse {
            #[serde(default, alias = "accessToken")]
            access_token: Option<String>,
            #[serde(default, alias = "refreshToken")]
            refresh_token: Option<String>,
        }
        let refresh = self
            .refresh_token
            .as_ref()
            .map(SecretString::as_str)
            .ok_or_else(|| {
                CoreError::Other("会话缺少 refresh_token，无法续期（请重新登录）".into())
            })?
            .to_owned();
        let form: Vec<(&str, String)> = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh),
            ("scope", "api offline_access".to_owned()),
            ("client_id", "cli".to_owned()),
        ];
        let response = self
            .http
            .post(self.transport.login_url())
            .form(&form)
            .send()
            .map_err(|e| {
                CoreError::Other(format!("续期会话的网络请求失败: {}", io_err(e)))
            })?;
        let text = ensure_success("续期会话", response)?;
        let parsed: RefreshResponse =
            serde_json::from_str(&text).map_err(CoreError::from)?;
        let new_access = parsed
            .access_token
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                CoreError::Other("续期响应缺少 access_token（会话未变更，请重试或重新登录）".into())
            })?;
        self.access_token = Some(SecretString::new(new_access));
        if let Some(rotated) = parsed.refresh_token.filter(|token| !token.is_empty()) {
            self.refresh_token = Some(SecretString::new(rotated));
        }
        Ok(())
    }

    // ===== 文件夹 CRUD 与回收站（P1-7 远端部分） =====

    /// 创建远端文件夹：`POST /api/folders`（名称用户密钥加密）→ 文件夹 UUID。
    pub fn create_folder(&self, name: &str) -> Result<String, CoreError> {
        let token = self.require_token()?;
        let user_key = self.require_user_key()?;
        let payload =
            serde_json::json!({ "name": user_key.encrypt_str(name)?.to_ciphertext() });
        let response = self
            .http
            .post(self.transport.folder_url(None))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("创建文件夹", response)?;
        let created: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        Ok(created.id)
    }

    /// 重命名远端文件夹：`PUT /api/folders/{id}`（新名称用户密钥加密）。
    pub fn rename_folder(&self, folder_id: &str, new_name: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let user_key = self.require_user_key()?;
        let payload =
            serde_json::json!({ "name": user_key.encrypt_str(new_name)?.to_ciphertext() });
        let response = self
            .http
            .put(self.transport.folder_url(Some(folder_id)))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("重命名文件夹", response)?;
        Ok(())
    }

    /// 删除远端文件夹：`DELETE /api/folders/{id}`（其下条目移回根目录，
    /// 条目本体不删——与官方语义一致）。
    pub fn delete_folder(&self, folder_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .delete(self.transport.folder_url(Some(folder_id)))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("删除文件夹", response)?;
        Ok(())
    }

    /// 从回收站还原条目：`PUT /api/ciphers/{id}/restore`。
    pub fn restore_cipher(&self, cipher_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .put(self.transport.cipher_restore_url(cipher_id))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("还原条目", response)?;
        Ok(())
    }

    /// 永久删除条目（清出回收站）：`DELETE /api/ciphers/{id}`。
    ///
    /// 注：既有 [`BitwardenClient::trash_cipher`] 使用同一 HTTP 端点（本仓库
    /// mock 与 Vaultwarden 的 DELETE 均为删除语义）；本方法为 Track B /
    /// 主控提供的显式命名入口，语义上强调**不可恢复**。
    pub fn purge_cipher(&self, cipher_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .delete(self.transport.cipher_url(Some(cipher_id)))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("永久删除条目", response)?;
        Ok(())
    }
}

// P0-1：`refresh_token()` / `base_url()` / `restore_refresh_session()` / `retry_on_401()`。
#[path = "client_refresh.rs"]
mod client_refresh;

// 内联测试拆分至独立文件（行数红线；`#[path]` 挂载为 `client_extra::tests`）。
#[cfg(test)]
#[path = "client_extra_tests.rs"]
mod tests;

