//! 玄钥 5 类本地专属条目 ↔ Bitwarden `SecureNote`（`type: 2`）+ 自定义字段双向编解码。
//!
//! 协议约定：
//! - 标记字段：`label = "kv:type"`，`kind = FieldKind::Text`，值取 `"bank_account"` /
//!   `"env"` / `"drivers_license"` / `"passport"` / `"gpg_key"`；
//! - 敏感值（账号 / 驾照号 / 护照号 / 私钥 / 环境变量值）一律用 `FieldKind::Hidden`；
//! - 用户附加的普通自定义字段原样保留在类型化字段之后。

use crate::model::{
    BankAccountData, CustomField, DriversLicenseData, EnvData, EnvVar, FieldKind, GpgKeyData,
    ItemKind, PassportData, SecretString,
};

const TYPE_MARKER: &str = "kv:type";
const TYPE_BANK: &str = "bank_account";
const TYPE_ENV: &str = "env";
const TYPE_DL: &str = "drivers_license";
const TYPE_PASSPORT: &str = "passport";
const TYPE_GPG: &str = "gpg_key";
const ENV_PREFIX: &str = "env:";

const F_BANK_NAME: &str = "银行名称";
const F_ACCOUNT_TYPE: &str = "账户类型";
const F_ACCOUNT_NUM: &str = "账号";
const F_ROUTING: &str = "路由号 / SWIFT / IBAN";
const F_EXPIRY: &str = "有效期";
const F_HOLDER: &str = "持证人";
const F_DL_NUM: &str = "驾照号";
const F_PASSPORT_NUM: &str = "护照号";
const F_COUNTRY: &str = "签发国家";
const F_NATIONALITY: &str = "国籍";
const F_GPG_ALG: &str = "算法";
const F_GPG_FP: &str = "指纹";
const F_GPG_PUB: &str = "公钥";
const F_GPG_PRIV: &str = "私钥";

fn text_field(label: &str, value: &str) -> Option<CustomField> {
    (!value.is_empty()).then(|| CustomField {
        label: label.to_owned(),
        value: SecretString::new(value),
        hidden: false,
        kind: FieldKind::Text,
    })
}

fn hidden_field(label: &str, value: &str) -> Option<CustomField> {
    (!value.is_empty()).then(|| CustomField {
        label: label.to_owned(),
        value: SecretString::new(value),
        hidden: true,
        kind: FieldKind::Hidden,
    })
}

/// 将 5 类玄钥专属条目编码为 Bitwarden `SecureNote` 的自定义字段列表。
///
/// 对 Login / Note / Card / Identity / SshKey 返回 `None`（走原生 Bitwarden 类型）。
pub(crate) fn encode_local_kind_fields(
    kind: &ItemKind,
    extra_fields: &[CustomField],
) -> Option<Vec<CustomField>> {
    let type_tag = match kind {
        ItemKind::BankAccount(_) => TYPE_BANK,
        ItemKind::Env(_) => TYPE_ENV,
        ItemKind::DriversLicense(_) => TYPE_DL,
        ItemKind::Passport(_) => TYPE_PASSPORT,
        ItemKind::GpgKey(_) => TYPE_GPG,
        _ => return None,
    };
    let mut out = vec![CustomField {
        label: TYPE_MARKER.to_owned(),
        value: SecretString::new(type_tag),
        hidden: false,
        kind: FieldKind::Text,
    }];
    match kind {
        ItemKind::BankAccount(d) => {
            out.extend(text_field(F_BANK_NAME, &d.bank_name));
            out.extend(text_field(F_ACCOUNT_TYPE, &d.account_type));
            out.extend(hidden_field(F_ACCOUNT_NUM, d.account_number.as_str()));
            out.extend(text_field(F_ROUTING, &d.routing_number));
            out.extend(text_field(F_EXPIRY, &d.expiry));
        }
        ItemKind::Env(d) => {
            for var in &d.variables {
                if var.key.is_empty() && var.value.is_empty() {
                    continue;
                }
                out.push(CustomField {
                    label: format!("{ENV_PREFIX}{}", var.key),
                    value: var.value.clone(),
                    hidden: true,
                    kind: FieldKind::Hidden,
                });
            }
        }
        ItemKind::DriversLicense(d) => {
            out.extend(text_field(F_HOLDER, &d.full_name));
            out.extend(hidden_field(F_DL_NUM, d.number.as_str()));
            out.extend(text_field(F_COUNTRY, &d.issuing_country));
            out.extend(text_field(F_EXPIRY, &d.expiry_date));
        }
        ItemKind::Passport(d) => {
            out.extend(text_field(F_HOLDER, &d.full_name));
            out.extend(hidden_field(F_PASSPORT_NUM, d.number.as_str()));
            out.extend(text_field(F_COUNTRY, &d.issuing_country));
            out.extend(text_field(F_NATIONALITY, &d.nationality));
            out.extend(text_field(F_EXPIRY, &d.expiry_date));
        }
        ItemKind::GpgKey(d) => {
            out.extend(text_field(F_GPG_ALG, &d.key_type));
            out.extend(text_field(F_GPG_FP, &d.fingerprint));
            out.extend(text_field(F_GPG_PUB, &d.public_pem));
            out.extend(hidden_field(F_GPG_PRIV, d.private_pem.as_str()));
        }
        _ => unreachable!(),
    }
    out.extend(extra_fields.iter().cloned());
    Some(out)
}

/// 取出首个匹配 `label` 的字段值并从列表中移除（重复标签保留后续作为用户自定义字段）。
fn take_first(fields: &mut Vec<CustomField>, consumed: &mut Vec<bool>, label: &str) -> String {
    if let Some((idx, _)) = fields
        .iter()
        .enumerate()
        .find(|(i, f)| !consumed[*i] && f.label == label)
    {
        consumed[idx] = true;
        return fields[idx].value.as_str().to_owned();
    }
    String::new()
}

/// 从 Bitwarden `SecureNote` 自定义字段还原 5 类玄钥专属类型。
///
/// 无合法 `kv:type` 标记时原样返回 `(ItemKind::Note, fields)`。
pub(crate) fn decode_local_kind_from_note(mut fields: Vec<CustomField>) -> (ItemKind, Vec<CustomField>) {
    let Some(marker_idx) = fields.iter().position(|f| f.label == TYPE_MARKER) else {
        return (ItemKind::Note, fields);
    };
    let type_tag = fields[marker_idx].value.as_str().trim().to_owned();
    if !matches!(
        type_tag.as_str(),
        TYPE_BANK | TYPE_ENV | TYPE_DL | TYPE_PASSPORT | TYPE_GPG
    ) {
        return (ItemKind::Note, fields);
    }

    let mut consumed = vec![false; fields.len()];
    consumed[marker_idx] = true;

    let kind = match type_tag.as_str() {
        TYPE_BANK => ItemKind::BankAccount(BankAccountData {
            bank_name: take_first(&mut fields, &mut consumed, F_BANK_NAME),
            account_type: take_first(&mut fields, &mut consumed, F_ACCOUNT_TYPE),
            account_number: SecretString::new(take_first(&mut fields, &mut consumed, F_ACCOUNT_NUM)),
            routing_number: take_first(&mut fields, &mut consumed, F_ROUTING),
            expiry: take_first(&mut fields, &mut consumed, F_EXPIRY),
        }),
        TYPE_ENV => {
            let mut variables = Vec::new();
            for (idx, field) in fields.iter().enumerate() {
                if consumed[idx] {
                    continue;
                }
                if let Some(key) = field.label.strip_prefix(ENV_PREFIX) {
                    consumed[idx] = true;
                    variables.push(EnvVar {
                        key: key.to_owned(),
                        value: field.value.clone(),
                    });
                }
            }
            ItemKind::Env(EnvData { variables })
        }
        TYPE_DL => ItemKind::DriversLicense(DriversLicenseData {
            full_name: take_first(&mut fields, &mut consumed, F_HOLDER),
            number: SecretString::new(take_first(&mut fields, &mut consumed, F_DL_NUM)),
            issuing_country: take_first(&mut fields, &mut consumed, F_COUNTRY),
            expiry_date: take_first(&mut fields, &mut consumed, F_EXPIRY),
        }),
        TYPE_PASSPORT => ItemKind::Passport(PassportData {
            full_name: take_first(&mut fields, &mut consumed, F_HOLDER),
            number: SecretString::new(take_first(&mut fields, &mut consumed, F_PASSPORT_NUM)),
            issuing_country: take_first(&mut fields, &mut consumed, F_COUNTRY),
            nationality: take_first(&mut fields, &mut consumed, F_NATIONALITY),
            expiry_date: take_first(&mut fields, &mut consumed, F_EXPIRY),
        }),
        TYPE_GPG => ItemKind::GpgKey(GpgKeyData {
            key_type: take_first(&mut fields, &mut consumed, F_GPG_ALG),
            fingerprint: take_first(&mut fields, &mut consumed, F_GPG_FP),
            public_pem: take_first(&mut fields, &mut consumed, F_GPG_PUB),
            private_pem: SecretString::new(take_first(&mut fields, &mut consumed, F_GPG_PRIV)),
        }),
        _ => unreachable!(),
    };

    let remaining = fields
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (!consumed[idx]).then_some(f))
        .collect();
    (kind, remaining)
}
