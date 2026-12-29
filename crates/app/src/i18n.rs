//! i18n 双语引擎（Wave 10 / Wave D P1-27）：`zh-CN` / `en-US` 全量词典。
//!
//! 设计（gettext 式）：**字典键即中文原文**——`tr("密码库")` 在 `en-US` 下返回
//! `"Vault"`，在 `zh-CN` 下原样返回键；词条存储在 [`i18n_en.tsv`]（TSV：`zh\ten`，
//! 忽略空行与 `#` 注释），启动首次查找时加载进 `OnceLock<HashMap<&'static str, &'static str>>`，
//! 实现 O(1) 零分配查找；未收录键安全回退中文原文。

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

const LANG_ZH: u8 = 0;
const LANG_EN: u8 = 1;

const DICT_EN_TSV: &str = include_str!("i18n_en.tsv");

static LANG: AtomicU8 = AtomicU8::new(LANG_ZH);
static DICT_EN_MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();

fn dict_en() -> &'static HashMap<&'static str, &'static str> {
    DICT_EN_MAP.get_or_init(|| {
        let mut map = HashMap::new();
        for raw in DICT_EN_TSV.lines() {
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((zh, en)) = line.split_once('\t')
                && !zh.is_empty()
                && !en.is_empty()
            {
                map.entry(zh).or_insert(en);
            }
        }
        map
    })
}

/// 设置当前语言（`"en-US"` / `"en_US"` / `"en"` → 英文，其余一律 `zh-CN`）。
pub fn set_lang(tag: &str) {
    let code = match tag.trim() {
        "en-US" | "en_US" | "en" => LANG_EN,
        _ => LANG_ZH,
    };
    LANG.store(code, Ordering::Relaxed);
}

/// 当前语言是否为英文。
#[inline]
pub fn is_en() -> bool {
    LANG.load(Ordering::Relaxed) == LANG_EN
}

/// 当前语言标签（配置持久化用的规范名）。
#[cfg_attr(not(test), allow(dead_code))]
pub fn lang() -> &'static str {
    if is_en() { "en-US" } else { "zh-CN" }
}

/// 静态键翻译查找：英文下 O(1) 查 [`dict_en`]，未命中或中文下返回键本身。
#[inline]
pub fn tr(key: &'static str) -> &'static str {
    tr_lang(LANG.load(Ordering::Relaxed), key)
}

/// 动态键翻译查找（适用于运行时拼接或非 `'static` 键）。
pub fn tr_dyn(key: &str) -> Cow<'_, str> {
    if is_en()
        && let Some(&en) = dict_en().get(key)
    {
        return Cow::Borrowed(en);
    }
    Cow::Borrowed(key)
}

fn tr_lang(lang: u8, key: &'static str) -> &'static str {
    if lang == LANG_EN
        && let Some(&en) = dict_en().get(key)
    {
        return en;
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsv_has_no_malformed_duplicate_or_empty_entries() {
        let mut seen = std::collections::HashSet::new();
        for (idx, raw) in DICT_EN_TSV.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (zh, en) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("i18n_en.tsv:{}: 缺少制表符分隔: {line:?}", idx + 1));
            assert!(!zh.is_empty(), "i18n_en.tsv:{}: 空中文键", idx + 1);
            assert!(!en.is_empty(), "i18n_en.tsv:{}: 空英文译文 ({zh:?})", idx + 1);
            assert!(!en.contains('\t'), "i18n_en.tsv:{}: 译文含多余制表符 ({zh:?})", idx + 1);
            assert!(seen.insert(zh), "i18n_en.tsv:{}: 重复键 {zh:?}", idx + 1);
        }
        assert!(seen.len() >= 100, "词典条目数异常偏少: {}", seen.len());
    }

    #[test]
    fn lookup_hit_miss_and_fallback() {
        assert_eq!(tr_lang(LANG_EN, "密码库"), "Vault");
        assert_eq!(tr_lang(LANG_EN, "不存在的键"), "不存在的键");
        assert_eq!(tr_lang(LANG_ZH, "密码库"), "密码库");
        assert_eq!(
            tr_lang(LANG_EN, "统一密码库 · 跨账户合并视图"),
            "Unified vault · merged multi-account view"
        );
    }

    #[test]
    fn all_tr_calls_in_app_src_exist_in_tsv() {
        let map = dict_en();
        let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src_root];
        let mut missing = Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
                if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "tests.rs" {
                    continue;
                }
                let Ok(full) = std::fs::read_to_string(&p) else { continue };
                let body = full.split("\n#[cfg(test)]\nmod tests").next().unwrap_or(&full);
                let bytes = body.as_bytes();
                let mut i = 0usize;
                while i + 4 < bytes.len() {
                    if &bytes[i..i + 4] == b"tr(\""
                        && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
                    {
                        i += 4;
                        let mut key = String::new();
                        let mut closed = false;
                        while i < bytes.len() {
                            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                                let esc = bytes[i + 1];
                                match esc {
                                    b'"' => key.push('"'),
                                    b'\\' => key.push('\\'),
                                    b'n' => key.push('\n'),
                                    b't' => key.push('\t'),
                                    other => {
                                        key.push('\\');
                                        key.push(other as char);
                                    }
                                }
                                i += 2;
                                continue;
                            }
                            if bytes[i] == b'"' {
                                closed = true;
                                i += 1;
                                break;
                            }
                            let ch = body[i..].chars().next().unwrap();
                            key.push(ch);
                            i += ch.len_utf8();
                        }
                        if closed && !key.is_empty() && !map.contains_key(key.as_str()) {
                            missing.push(format!("{}: {key:?}", p.display()));
                        }
                        continue;
                    }
                    i += 1;
                }
            }
        }
        assert!(
            missing.is_empty(),
            "以下 tr(\"...\") 键缺失于 i18n_en.tsv:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn set_lang_and_tr_dyn_roundtrip() {
        set_lang("en-US");
        assert!(is_en());
        assert_eq!(lang(), "en-US");
        assert_eq!(tr("设置"), "Settings");
        assert_eq!(tr_dyn("设置"), Cow::Borrowed("Settings"));
        assert_eq!(tr_dyn("未知词条"), Cow::Borrowed("未知词条"));
        set_lang("zh-CN");
        assert!(!is_en());
        assert_eq!(lang(), "zh-CN");
        assert_eq!(tr("设置"), "设置");
        set_lang("fr-FR");
        assert_eq!(lang(), "zh-CN");
        set_lang("en");
        assert_eq!(lang(), "en-US");
        set_lang("zh-CN");
    }

    #[test]
    fn dynamic_kind_and_main_field_labels_exist_in_tsv() {
        use keyvault_core::model::ItemKindTag;
        let map = dict_en();
        let kind_tags = [
            ItemKindTag::All,
            ItemKindTag::Login,
            ItemKindTag::Card,
            ItemKindTag::Identity,
            ItemKindTag::Note,
            ItemKindTag::SshKey,
            ItemKindTag::Env,
            ItemKindTag::BankAccount,
            ItemKindTag::DriversLicense,
            ItemKindTag::Passport,
            ItemKindTag::GpgKey,
        ];
        for tag in kind_tags {
            assert!(
                map.contains_key(tag.label()),
                "ItemKindTag label 缺失于 i18n_en.tsv: {:?}",
                tag.label()
            );
        }
        for label in [
            "密码", "卡号", "备注", "账号", "姓名", "邮箱", "公钥", "变量值", "驾照号", "护照号",
            "指纹",
        ] {
            assert!(
                map.contains_key(label),
                "main_field label 缺失于 i18n_en.tsv: {label:?}"
            );
        }
    }
}
