//! 安全体检引擎（Watchtower）：对保险库条目做多维检查并给出 0..=100 健康分。
//!
//! Wave 10 Track C 起为 14 维（8 原有 + 6 新增），并引入 [`ScanExtras`]：
//! 目录索引（2fa / passkeys / HIBP 网站级泄露）、检查开关、忽略名单与
//! PIN 豁免经 `scan_with` 注入——`scan`（4 字段 [`WatchtowerOptions`] 契约
//! 冻结不动）退化为空 extras 委托，无目录数据时 MissingTfa / Passkey /
//! WebsitePwned 自动跳过（消除 Wave 9 前对全部无 TOTP 登录的误报）。
//!
//! 检查维度（只扫描**非回收站且不在忽略名单**的条目）：
//! 1. [`Check::WeakPassword`] 弱密码（zxcvbn 评分 <= 阈值；可选纯数字 PIN 豁免）
//! 2. [`Check::DuplicatePassword`] 重复密码（同明文密码被多个条目共用）
//! 3. [`Check::MissingTfa`] 未开 2FA（**需 2fa.directory 索引**：域名命中且
//!    站点支持 TOTP 而条目未配 TOTP；无索引跳过）
//! 4. [`Check::InsecureUrl`] 不安全链接（明文 `http://` 或无法解析的 URL）
//! 5. [`Check::ExpiringSoon`] 即将过期（`expires_at` + 支付卡 / 银行卡 /
//!    驾照 / 护照的到期字段）
//! 6. [`Check::DuplicateItem`] 重复条目（同 `name` + `username`）
//! 7. [`Check::Incomplete`] 信息不全（登录条目缺用户名 / 密码 / URL）
//! 8. [`Check::Compromised`] 已泄露（离线 SHA-1 前缀 / 在线 HIBP 命中集）
//! 9. [`Check::WebsitePwned`] 网站级泄露（**需 HIBP breaches 索引**）
//! 10. [`Check::DuplicateUris`] 同条目重复 URI（同 host 出现 >= 2 次）
//! 11. [`Check::BroadUri`] 过宽 URI（前缀匹配模式 + 裸主机地址，字符串前缀
//!     会命中 `example.com.evil.net` 一类的仿冒域名）
//! 12. [`Check::TotpUnusable`] TOTP 密钥不可用（密钥为空 / 解码为 0 字节）
//! 13. [`Check::WeakSshKey`] 弱 SSH 密钥（DSA / RSA < 3072 位）
//! 14. [`Check::PasskeyAvailable`] 可用 Passkey（**需 passkeys.directory 索引**：
//!     站点支持 Passkey 登录且保险库尚未为其保存 Passkey）
//!
//! 健康分 = 100 饱和减去发现数 ×5（0 分封底）。
//!
//! 测试整体拆分至独立文件（行数红线；`#[path]` 挂载为 `watchtower::tests`）。

#[path = "watchtower_extra.rs"]
pub mod extra;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{Duration, NaiveDate, Utc};
use sha1::{Digest, Sha1};
use url::Url;

use crate::generator::zxcvbn_score;
use crate::model::{BankAccountData, CardData, DriversLicenseData, ItemKind, PassportData, VaultItem};

/// 检查维度（14 类；app 视图层用 `==` 比较，故派生 `PartialEq`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// 弱密码。
    WeakPassword,
    /// 重复密码。
    DuplicatePassword,
    /// 未开 2FA。
    MissingTfa,
    /// 不安全链接。
    InsecureUrl,
    /// 即将过期。
    ExpiringSoon,
    /// 重复条目。
    DuplicateItem,
    /// 信息不全。
    Incomplete,
    /// 已泄露。
    Compromised,
    /// 网站级泄露（HIBP Breaches 域名命中）。
    WebsitePwned,
    /// 同条目重复 URI。
    DuplicateUris,
    /// 过宽 URI（前缀匹配 + 裸主机）。
    BroadUri,
    /// TOTP 密钥不可用。
    TotpUnusable,
    /// 弱 SSH 密钥。
    WeakSshKey,
    /// 可用 Passkey 的站点。
    PasskeyAvailable,
}

impl Check {
    /// 中文标签（与 app 视图展示一一对应）。
    pub fn label(self) -> &'static str {
        match self {
            Self::WeakPassword => "弱密码",
            Self::DuplicatePassword => "重复密码",
            Self::MissingTfa => "未开2FA",
            Self::InsecureUrl => "不安全链接",
            Self::ExpiringSoon => "即将过期",
            Self::DuplicateItem => "重复条目",
            Self::Incomplete => "信息不全",
            Self::Compromised => "已泄露",
            Self::WebsitePwned => "网站泄露",
            Self::DuplicateUris => "重复URI",
            Self::BroadUri => "过宽URI",
            Self::TotpUnusable => "TOTP失效",
            Self::WeakSshKey => "弱SSH密钥",
            Self::PasskeyAvailable => "可用Passkey",
        }
    }
}

/// 体检选项（4 字段契约自 Wave 1 冻结，**严禁增删**——`app.rs` 穷尽构造；
/// 新增能力一律走 [`ScanExtras`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerOptions {
    /// zxcvbn 评分 <= 该值视为弱密码（默认 2）。
    pub weak_score_max: u8,
    /// 距今多少天内到期算"即将过期"（默认 14 天）。
    pub expiring_days: u64,
    /// HIBP 泄露库 SHA-1 前缀（5 位 hex，大小写不敏感，统一按大写比较）——
    /// 离线前缀模式。
    pub compromised_prefixes: HashSet<String>,
    /// 在线 HIBP k-Anonymity 命中的条目 ID 集（`hibp::compromised_item_ids`
    /// 回写，Wave 1）——在线模式。
    pub compromised_items: HashSet<String>,
}

impl Default for WatchtowerOptions {
    /// 弱密码阈值 2、14 天过期窗口、空前缀集、空条目集。
    fn default() -> Self {
        Self {
            weak_score_max: 2,
            expiring_days: 14,
            compromised_prefixes: HashSet::new(),
            compromised_items: HashSet::new(),
        }
    }
}

/// 扩展扫描上下文（Wave 10 Track C）：目录索引 / 检查开关 / 忽略名单。
///
/// 所有字段可缺省（[`Default`]）——缺目录数据时相应检查自动跳过，
/// 决不凭空产生发现（红线 10）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanExtras {
    /// 2fa.directory 域名索引（**空 = 跳过 MissingTfa**；经
    /// `extra::update_tfa_index` 拉取或测试注入）。
    pub tfa_domains: BTreeSet<String>,
    /// passkeys.directory 域名索引（空 = 跳过 PasskeyAvailable）。
    pub passkey_domains: BTreeSet<String>,
    /// HIBP 网站级泄露索引（空 = 跳过 WebsitePwned）。
    pub website_breaches: BTreeMap<String, extra::BreachInfo>,
    /// 保险库已有 Passkey 的 RP ID 集（这些站点不再建议添加）。
    pub passkey_rp_ids: BTreeSet<String>,
    /// 弱密码豁免：纯数字短码（PIN 型，<= 12 位）不计弱。
    pub skip_pin_passwords: bool,
    /// 忽略名单（条目 ID：命中即跳过全部检查）。
    pub ignored_item_ids: BTreeSet<String>,
    /// 禁用的检查项集合（缺省全开）。
    pub disabled_checks: BTreeSet<Check>,
}

/// 单条体检发现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerFinding {
    /// 检查维度。
    pub check: Check,
    /// 条目 ID。
    pub item_id: String,
    /// 人读细节（中文，含具体值）。
    pub detail: String,
}

/// 体检报告：发现列表 + 0..=100 健康分。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerReport {
    /// 全部发现（按检查维度分组、组内按条目输入顺序）。
    pub findings: Vec<WatchtowerFinding>,
    /// 健康分：`100 - findings × 5`（饱和减到 0）。
    pub score: u32,
}

impl WatchtowerReport {
    /// 某类检查的发现条数。
    pub fn count(&self, check: Check) -> usize {
        self.findings.iter().filter(|f| f.check == check).count()
    }

    /// 某类检查受影响的条目 ID（按发现顺序）。
    pub fn affected_ids(&self, check: Check) -> Vec<String> {
        self.findings
            .iter()
            .filter(|f| f.check == check)
            .map(|f| f.item_id.clone())
            .collect()
    }
}

/// 对全部（非回收站）条目跑检查（空 extras：目录依赖检查自动跳过）。
pub fn scan(items: &[VaultItem], opts: &WatchtowerOptions) -> WatchtowerReport {
    scan_with(items, opts, &ScanExtras::default())
}

/// 全维扫描（Wave 10）：在 [`scan`] 基础上注入目录索引与开关上下文。
pub fn scan_with(
    items: &[VaultItem],
    opts: &WatchtowerOptions,
    extras: &ScanExtras,
) -> WatchtowerReport {
    let now = Utc::now();
    let today = now.date_naive();
    // expiring_days 为 u64 天数，远小于 i64::MAX，转换安全
    let expire_limit = today + Duration::days(opts.expiring_days as i64);
    let alive: Vec<&VaultItem> = items
        .iter()
        .filter(|item| !item.deleted && !extras.ignored_item_ids.contains(&item.id))
        .collect();
    let mut findings: Vec<WatchtowerFinding> = Vec::new();
    let on = |check: Check| !extras.disabled_checks.contains(&check);

    // === 1. 弱密码（可选纯数字 PIN 短码豁免） ===
    if on(Check::WeakPassword) {
        for item in &alive {
            if item.password.is_empty() {
                continue;
            }
            if extras.skip_pin_passwords && is_pin_like(item.password.as_str()) {
                continue;
            }
            let score = zxcvbn_score(item.password.as_str());
            if score <= opts.weak_score_max {
                findings.push(WatchtowerFinding {
                    check: Check::WeakPassword,
                    item_id: item.id.clone(),
                    detail: format!("zxcvbn 评分 {score}/4"),
                });
            }
        }
    }

    // === 2. 重复密码（同一明文密码 >= 2 个条目，每个涉及条目一条发现） ===
    if on(Check::DuplicatePassword) {
        let mut by_password: HashMap<&str, Vec<&VaultItem>> = HashMap::new();
        for item in &alive {
            if item.password.is_empty() {
                continue;
            }
            by_password
                .entry(item.password.as_str())
                .or_default()
                .push(*item);
        }
        for item in &alive {
            if item.password.is_empty() {
                continue;
            }
            let Some(group) = by_password.get(item.password.as_str()) else {
                continue;
            };
            if group.len() < 2 {
                continue;
            }
            // 组内首个"其他条目"作为参照（按输入顺序，结果确定）
            let Some(other) = group.iter().find(|entry| entry.id != item.id) else {
                continue;
            };
            findings.push(WatchtowerFinding {
                check: Check::DuplicatePassword,
                item_id: item.id.clone(),
                detail: format!("与「{}」共用密码", other.name),
            });
        }
    }

    // === 3. 未开 2FA（需 2fa.directory 索引：无数据整体跳过，不误报） ===
    if on(Check::MissingTfa) && !extras.tfa_domains.is_empty() {
        for item in &alive {
            if !matches!(item.kind, ItemKind::Login(_)) || item.totp.is_some() {
                continue;
            }
            // P1-9：检查**全部** URL——任一 URL 的 host 命中目录即提示
            //（此前只看第一条可解析 URL，多 URL 条目漏报）。
            let hit = item.urls.iter().any(|u| {
                extra::url_host(u).is_some_and(|h| extra::host_in_index(&extras.tfa_domains, &h))
            });
            if hit {
                findings.push(WatchtowerFinding {
                    check: Check::MissingTfa,
                    item_id: item.id.clone(),
                    detail: "该站点支持 TOTP 两步验证，条目未配置 TOTP".into(),
                });
            }
        }
    }

    // === 4. 不安全链接（明文 http:// 或解析失败的非空 URL；一址一条、最多一条） ===
    if on(Check::InsecureUrl) {
        for item in &alive {
            for url in &item.urls {
                if url.is_empty() {
                    continue;
                }
                // P1-9：按**解析后**的 scheme 判定（`parsed.scheme() == "http"`），
                // 防前导空白绕过（`  http://x` 解析为 http 但字符串前缀判不出来）。
                match Url::parse(url) {
                    Ok(parsed) if parsed.scheme() == "http" => {
                        findings.push(WatchtowerFinding {
                            check: Check::InsecureUrl,
                            item_id: item.id.clone(),
                            detail: format!("使用明文 HTTP 链接: {url}"),
                        });
                        break;
                    }
                    Err(_) => {
                        findings.push(WatchtowerFinding {
                            check: Check::InsecureUrl,
                            item_id: item.id.clone(),
                            detail: format!("URL 无法解析: {url}"),
                        });
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    // === 5. 即将过期（expires_at 窗口期 + 卡 / 证类到期字段，已过期一并提示） ===
    if on(Check::ExpiringSoon) {
        let now_dt = now;
        let limit_dt = now + Duration::days(opts.expiring_days as i64);
        for item in &alive {
            // P1-9：**已过期**（expires_at < now）同样计入——到期未处理的条目
            // 比即将到期更需要提示（此前窗口下界把过期条目排除了）。
            if let Some(expires_at) = item.expires_at
                && expires_at <= limit_dt
            {
                let detail = if expires_at < now_dt {
                    format!("已于 {} 过期", expires_at.format("%Y-%m-%d"))
                } else {
                    format!("将于 {} 到期", expires_at.format("%Y-%m-%d"))
                };
                findings.push(WatchtowerFinding {
                    check: Check::ExpiringSoon,
                    item_id: item.id.clone(),
                    detail,
                });
                continue;
            }
            if let Some(date) = kind_expiry_date(&item.kind) {
                if date < today {
                    findings.push(WatchtowerFinding {
                        check: Check::ExpiringSoon,
                        item_id: item.id.clone(),
                        detail: format!("已于 {} 过期", date.format("%Y-%m")),
                    });
                } else if date <= expire_limit {
                    findings.push(WatchtowerFinding {
                        check: Check::ExpiringSoon,
                        item_id: item.id.clone(),
                        detail: format!("将于 {} 到期", date.format("%Y-%m")),
                    });
                }
            }
        }
    }

    // === 6. 重复条目（同非空 name + username 且 >= 2 条） ===
    if on(Check::DuplicateItem) {
        let mut by_name_user: HashMap<(&str, &str), Vec<&VaultItem>> = HashMap::new();
        for item in &alive {
            if item.name.is_empty() || item.username.is_empty() {
                continue;
            }
            by_name_user
                .entry((item.name.as_str(), item.username.as_str()))
                .or_default()
                .push(*item);
        }
        for item in &alive {
            if item.name.is_empty() || item.username.is_empty() {
                continue;
            }
            let Some(group) = by_name_user.get(&(item.name.as_str(), item.username.as_str()))
            else {
                continue;
            };
            if group.len() < 2 {
                continue;
            }
            let Some(other) = group.iter().find(|entry| entry.id != item.id) else {
                continue;
            };
            findings.push(WatchtowerFinding {
                check: Check::DuplicateItem,
                item_id: item.id.clone(),
                detail: format!("与「{}」重复", other.name),
            });
        }
    }

    // === 7. 信息不全（登录条目缺用户名 / 密码 / URL） ===
    if on(Check::Incomplete) {
        for item in &alive {
            if !matches!(item.kind, ItemKind::Login(_)) {
                continue;
            }
            let mut missing: Vec<&str> = Vec::new();
            if item.username.is_empty() {
                missing.push("用户名");
            }
            if item.password.is_empty() {
                missing.push("密码");
            }
            if item.urls.is_empty() {
                missing.push("URL");
            }
            if !missing.is_empty() {
                findings.push(WatchtowerFinding {
                    check: Check::Incomplete,
                    item_id: item.id.clone(),
                    detail: format!("缺少：{}", missing.join("、")),
                });
            }
        }
    }

    // === 8. 已泄露（双轨：离线 SHA-1 前缀泄露库 或 在线命中条目 ID 集） ===
    if on(Check::Compromised) {
        let prefixes: HashSet<String> = opts
            .compromised_prefixes
            .iter()
            .map(|p| p.to_ascii_uppercase())
            .collect();
        for item in &alive {
            if item.password.is_empty() {
                continue;
            }
            // 离线前缀模式（统一大写比较）。
            let prefix = sha1_prefix(item.password.as_str());
            if prefixes.contains(&prefix) {
                findings.push(WatchtowerFinding {
                    check: Check::Compromised,
                    item_id: item.id.clone(),
                    detail: "SHA-1 前缀出现在泄露库".into(),
                });
                continue;
            }
            // 在线模式：条目 ID 命中（hibp::compromised_item_ids 回写）。
            if opts.compromised_items.contains(&item.id) {
                findings.push(WatchtowerFinding {
                    check: Check::Compromised,
                    item_id: item.id.clone(),
                    detail: "HIBP 在线泄露检测命中".into(),
                });
            }
        }
    }

    // === 9. 网站级泄露（需 HIBP breaches 索引：域名命中取最新一次） ===
    if on(Check::WebsitePwned) && !extras.website_breaches.is_empty() {
        for item in &alive {
            for url in &item.urls {
                let Some(host) = extra::url_host(url) else {
                    continue;
                };
                let Some(info) = latest_breach_for_host(&extras.website_breaches, &host) else {
                    continue;
                };
                let date = info.date.as_deref().unwrap_or("未知日期");
                findings.push(WatchtowerFinding {
                    check: Check::WebsitePwned,
                    item_id: item.id.clone(),
                    detail: format!("域名曾发生数据泄露：{}（{}）", info.name, date),
                });
                break;
            }
        }
    }

    // === 10. 同条目重复 URI（归一 host 出现 >= 2 次） ===
    if on(Check::DuplicateUris) {
        for item in &alive {
            let mut counts: HashMap<String, usize> = HashMap::new();
            for url in &item.urls {
                if let Some(host) = extra::url_host(url) {
                    *counts.entry(normalize_host(&host)).or_default() += 1;
                }
            }
            let duplicated: Vec<(&String, &usize)> =
                counts.iter().filter(|(_, n)| **n >= 2).collect();
            if !duplicated.is_empty() {
                let parts: Vec<String> = duplicated
                    .iter()
                    .map(|(host, n)| format!("{host} ×{n}"))
                    .collect();
                findings.push(WatchtowerFinding {
                    check: Check::DuplicateUris,
                    item_id: item.id.clone(),
                    detail: format!("重复 URI：{}", parts.join("、")),
                });
            }
        }
    }

    // === 11. 过宽 URI（前缀匹配模式 + 裸主机地址 → 跨域前缀误命中风险） ===
    if on(Check::BroadUri) {
        for item in &alive {
            // P1-9：逐 URL 兼顾 `uri_match_modes`（BW 数码优先于条目级遗留
            // 字段，`url_match::effective_mode`）——任一 URL 以 StartsWith
            // 模式生效且为裸主机即提示。
            let broad = item.urls.iter().any(|url| {
                crate::url_match::effective_mode(item, url)
                    == crate::url_match::MatchMode::StartsWith
                    && Url::parse(url.trim())
                        .ok()
                        .map(|parsed| parsed.path().is_empty() || parsed.path() == "/")
                        .unwrap_or(false)
            });
            if broad {
                findings.push(WatchtowerFinding {
                    check: Check::BroadUri,
                    item_id: item.id.clone(),
                    detail: "前缀匹配 + 裸主机 URI：字符串前缀会命中仿冒域名（如 \
                             example.com.evil.net），建议改用域名匹配或补全路径"
                        .into(),
                });
            }
        }
    }

    // === 12. TOTP 密钥不可用（密钥为空 / Base32 解码为 0 字节） ===
    if on(Check::TotpUnusable) {
        for item in &alive {
            let Some(totp) = &item.totp else {
                continue;
            };
            if totp_secret_unusable(totp.secret.as_str()) {
                findings.push(WatchtowerFinding {
                    check: Check::TotpUnusable,
                    item_id: item.id.clone(),
                    detail: "TOTP 密钥为空或解码为 0 字节，无法生成验证码".into(),
                });
            }
        }
    }

    // === 13. 弱 SSH 密钥（DSA / RSA < 3072 位；解析失败不报） ===
    if on(Check::WeakSshKey) {
        for item in &alive {
            let ItemKind::SshKey(data) = &item.kind else {
                continue;
            };
            if let Some(reason) = ssh_key_weakness(&data.public_key) {
                findings.push(WatchtowerFinding {
                    check: Check::WeakSshKey,
                    item_id: item.id.clone(),
                    detail: reason.to_owned(),
                });
            }
        }
    }

    // === 14. 可用 Passkey（需 passkeys.directory 索引；已有该站点凭据则跳过） ===
    if on(Check::PasskeyAvailable) && !extras.passkey_domains.is_empty() {
        // P1-9：RP ID 归一（可存完整 URL / 大写 / 尾点形态）→ 裸小写 host，
        // 用 `host_in_index` 的逐级上溯匹配子域（rp `example.com` 覆盖
        // `login.example.com`，反向不算）。
        let rp_ids: BTreeSet<String> = extras
            .passkey_rp_ids
            .iter()
            .map(|rp| normalized_rp_id(rp))
            .collect();
        for item in &alive {
            if !matches!(item.kind, ItemKind::Login(_)) {
                continue;
            }
            // P1-9：检查**全部** URL——任一 URL 的 host 命中目录且未被既有
            // Passkey 覆盖即提示（此前只看第一条可解析 URL）。
            let hit = item.urls.iter().any(|u| {
                extra::url_host(u).is_some_and(|h| {
                    !extra::host_in_index(&rp_ids, &h)
                        && extra::host_in_index(&extras.passkey_domains, &h)
                })
            });
            if hit {
                findings.push(WatchtowerFinding {
                    check: Check::PasskeyAvailable,
                    item_id: item.id.clone(),
                    detail: "该站点支持 Passkey 登录，可添加 Passkey 凭据".into(),
                });
            }
        }
    }

    let score = 100u32.saturating_sub((findings.len() * 5) as u32);
    WatchtowerReport { findings, score }
}

/// 纯数字短码（<= 12 位、非空）——PIN 型密码豁免判定（P2-6）。
fn is_pin_like(password: &str) -> bool {
    !password.is_empty()
        && password.len() <= 12
        && password.bytes().all(|b| b.is_ascii_digit())
}

/// host 归一：去 `www.` 前缀、小写（重复 URI 与 Passkey RP 比较共用）。
fn normalize_host(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    lower
        .strip_prefix("www.")
        .unwrap_or(&lower)
        .to_owned()
}

/// P1-9：Passkey RP ID 归一——条目里可能存裸域名（`Example.com.`）或完整
/// URL（`https://example.com/`）；统一取 host、小写、剥 FQDN 尾点。
fn normalized_rp_id(rp: &str) -> String {
    let trimmed = rp.trim();
    let host = Url::parse(trimmed)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned());
    host.to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

/// 在泄露索引中按 host 逐级上溯取最新泄露（全等 → 逐级去首标签）。
fn latest_breach_for_host<'a>(
    breaches: &'a BTreeMap<String, extra::BreachInfo>,
    host: &str,
) -> Option<&'a extra::BreachInfo> {
    let mut candidate = normalize_host(host);
    loop {
        if let Some(info) = breaches.get(&candidate) {
            return Some(info);
        }
        match candidate.split_once('.') {
            Some((_, rest)) if rest.contains('.') => candidate = rest.to_owned(),
            _ => return None,
        }
    }
}

/// TOTP 密钥不可用判定：清洗后为空，或 Base32 解码成功但为 0 字节。
///
/// 解码**失败**不判不可用——`totp` 模块对非 Base32 密钥按原始字节兜底，
/// 仍可生成验证码（对齐 keyguard「解码失败才算」的窄口径）。
fn totp_secret_unusable(secret: &str) -> bool {
    let cleaned: String = secret.trim().replace('=', "").to_ascii_uppercase();
    if cleaned.is_empty() {
        return true;
    }
    matches!(
        data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()),
        Ok(bytes) if bytes.is_empty()
    )
}

/// 条目类型化载荷的到期日（P1-14）：
/// - `Card`：`expiry_month`（1-2 位）+ `expiry_year`（2/4 位兼容，2 位按
///   2000+yy），取当月最后一天（卡在到期月内仍有效）；
/// - `BankAccount`：`expiry` 支持 `MM/YY` 与 `YYYY`（取当年 12-31）；
/// - `DriversLicense` / `Passport`：`expiry_date`（`YYYY-MM-DD`）。
///
/// 字段缺失 / 格式非法 → `None`（不产生发现，宽容忍）。
fn kind_expiry_date(kind: &ItemKind) -> Option<NaiveDate> {
    /// 当月最后一天（12 月滚下一年 1 月）。
    fn month_end(year: i32, month: u32) -> Option<NaiveDate> {
        let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
        NaiveDate::from_ymd_opt(ny, nm, 1)?.checked_sub_signed(Duration::days(1))
    }
    /// 解析年份（2 位 → 2000+yy；4 位原样）。
    fn parse_year(text: &str) -> Option<i32> {
        let y: i32 = text.trim().parse().ok()?;
        if (0..=99).contains(&y) {
            Some(2000 + y)
        } else if (1000..=9999).contains(&y) {
            Some(y)
        } else {
            None
        }
    }
    match kind {
        ItemKind::Card(CardData {
            expiry_month, expiry_year, ..
        }) => {
            let month: u32 = expiry_month.trim().parse().ok()?;
            if !(1..=12).contains(&month) {
                return None;
            }
            let year = parse_year(expiry_year)?;
            month_end(year, month)
        }
        ItemKind::BankAccount(BankAccountData { expiry, .. }) => {
            let expiry = expiry.trim();
            if let Some((mm, yy)) = expiry.split_once('/') {
                let month: u32 = mm.trim().parse().ok()?;
                if !(1..=12).contains(&month) {
                    return None;
                }
                return month_end(parse_year(yy)?, month);
            }
            let year = parse_year(expiry)?;
            NaiveDate::from_ymd_opt(year, 12, 31)
        }
        ItemKind::DriversLicense(DriversLicenseData { expiry_date, .. })
        | ItemKind::Passport(PassportData { expiry_date, .. }) => {
            NaiveDate::parse_from_str(expiry_date.trim(), "%Y-%m-%d").ok()
        }
        _ => None,
    }
}

/// SSH 公钥弱点判定（P2-4；解析失败 / 未知算法 → `None` 不报）：
/// - `ssh-dss`：DSA 已淘汰，恒弱；
/// - `ssh-rsa`：模数位长 < 3072 视为弱。
fn ssh_key_weakness(public_key: &str) -> Option<&'static str> {
    let mut parts = public_key.split_whitespace();
    let algo = parts.next()?;
    let blob_b64 = parts.next()?;
    match algo {
        "ssh-dss" => Some("DSA 算法已淘汰（建议 Ed25519）"),
        "ssh-rsa" => {
            let bits = rsa_modulus_bits(blob_b64)?;
            if bits < 3072 {
                Some("RSA 密钥位长低于 3072（建议 4096 或 Ed25519）")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// 从 OpenSSH RSA 公钥 blob（base64）解析模数位长。
///
/// blob 布局：`string "ssh-rsa" | string e | string n`；n 前导零字节不计，
/// 首个有效字节再减去前导零位。
fn rsa_modulus_bits(blob_b64: &str) -> Option<u32> {
    use base64::Engine as _;
    let blob = base64::engine::general_purpose::STANDARD.decode(blob_b64).ok()?;
    /// 读一个 SSH string（4 字节大端长度 + 内容），游标前移。
    fn read_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        if rest.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        // P2：checked_add 防 `4 + len` 在 32 位目标上回绕（超长 len 时
        // 切片 panic → 这里返回 None 安全跳过）。
        let end = 4usize.checked_add(len)?;
        let out = rest.get(..end)?;
        *rest = &rest[end..];
        Some(out)
    }
    let mut rest = blob.as_slice();
    let _algo = read_string(&mut rest)?;
    let _exponent = read_string(&mut rest)?;
    let modulus = read_string(&mut rest)?;
    let significant = modulus.iter().position(|b| *b != 0)?;
    let leading_zero_bits = modulus[significant].leading_zeros();
    Some(((modulus.len() - significant) * 8) as u32 - leading_zero_bits)
}

/// 计算密码的 HIBP SHA-1 前缀：SHA-1 摘要的前 5 位大写 hex 字符。
pub fn sha1_prefix(password: &str) -> String {
    let digest = Sha1::digest(password.as_bytes());
    // 前 3 字节 = 6 个 hex 字符，截取前 5 位
    let hex_upper = hex::encode_upper(&digest[..3]);
    hex_upper[..5].to_string()
}

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `watchtower::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "watchtower_tests.rs"]
mod tests;

// Wave 10 Track 3 审查修复的回归测试（独立文件：`watchtower_tests.rs`
// 不在 Track 3 文件归属内，新增测试走本挂载）。
#[cfg(test)]
#[path = "watchtower_track3_tests.rs"]
mod track3_tests;
