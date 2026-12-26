//! i18n 底座（Wave 10 P1-27）：`zh-CN` / `en-US` 双语字典 + 全局语言状态。
//!
//! 设计（gettext 式）：**字典键即中文原文**——`tr("密码库")` 在 `en-US`
//! 下返回 "Vault"，在 `zh-CN` 下原样返回键；未收录的键在两种语言下都
//! 回退中文原文（调用点零重构，后续视图可增量套 `tr()` 采纳）。
//!
//! 语言状态是进程级 [`AtomicU8`]（0 = `zh-CN` 默认，1 = `en-US`），
//! [`set_lang`] 在设置页切换与启动恢复时调用；UI 线程每帧读取，
//! 无锁开销。
//!
//! 字典用线性扫描（~90 条 × 每帧几十次调用，微秒量级）：主代理无法
//! 本地跑测试，手排二分查找的有序性不可验证，线性查找零前置条件。

use std::sync::atomic::{AtomicU8, Ordering};

/// 语言编码（`AtomicU8` 载荷）。
const LANG_ZH: u8 = 0;
const LANG_EN: u8 = 1;

/// 当前语言（0 = `zh-CN`，1 = `en-US`）。
static LANG: AtomicU8 = AtomicU8::new(LANG_ZH);

/// `en-US` 词条表（键 = 中文原文；**手工维护，勿依赖顺序**——查找是线性扫描）。
static DICT_EN: &[(&str, &str)] = &[
    // ===== 导航页签（app.rs `Tab::label`）=====
    ("密码库", "Vault"),
    ("生成器", "Generator"),
    ("安全体检", "Watchtower"),
    ("安全发送", "Sends"),
    ("账户", "Accounts"),
    ("设置", "Settings"),
    // ===== 页头副标题（app.rs `Tab::subtitle`）=====
    ("统一密码库 · 跨账户合并视图", "Unified vault · merged multi-account view"),
    ("密码 · 助记词 · PIN · SSH 密钥", "Passwords · passphrases · PINs · SSH keys"),
    ("14 项安全风险体检", "14-point security health check"),
    ("加密临时分享草稿", "Encrypted ephemeral share drafts"),
    ("本地 · Bitwarden · KeePass", "Local · Bitwarden · KeePass"),
    ("外观 · 安全 · 热键 · 工具 · 浏览器 · 备份", "Appearance · security · hotkeys · tools · browser · backup"),
    // ===== 锁定页（views/lock.rs）=====
    ("创建主密码", "Create master password"),
    ("解锁保险库", "Unlock vault"),
    ("主密码", "Master password"),
    ("确认密码", "Confirm password"),
    ("加密算法", "Encryption algorithm"),
    ("保险库文件", "Vault file"),
    ("主密码用于派生加密密钥，遗失无法找回，请牢记。", "The master password derives the encryption key and cannot be recovered if lost."),
    ("PIN 码", "PIN"),
    ("创建保险库", "Create vault"),
    ("返回解锁原保险库", "Back to unlocking the original vault"),
    ("载入演示数据", "Load demo data"),
    // ===== 页头通用按钮（shell.rs）=====
    ("新建条目", "New item"),
    ("重新体检", "Re-run check"),
    ("新建发送", "New send"),
    ("添加账户", "Add account"),
    ("保存设置", "Save settings"),
    ("重新生成", "Regenerate"),
    ("未保存", "Unsaved"),
    ("已解锁", "Unlocked"),
    ("已锁定", "Locked"),
    // ===== 设置分组（views/settings.rs）=====
    ("常规", "General"),
    ("安全与解锁", "Security & unlock"),
    ("集成与服务", "Integrations & services"),
    ("规则与备份", "Rules & backup"),
    ("开发者", "Developer"),
    ("导入", "Import"),
    ("外观", "Appearance"),
    ("全局热键", "Global hotkeys"),
    ("外部工具", "External tools"),
    ("安全", "Security"),
    ("备份与导出", "Backup & export"),
    ("主题", "Theme"),
    // ===== 快速搜索（views/quick_search.rs）=====
    ("快速搜索", "Quick search"),
    ("无匹配条目", "No matching items"),
    ("自动输入", "Auto-Type"),
    ("输入关键词开始快速搜索", "Type a keyword to start searching"),
    ("打开", "Open"),
    ("无网址", "No URL"),
    ("无密码", "No password"),
    ("无用户名", "No username"),
    ("无 TOTP", "No TOTP"),
    ("该条目没有可复制的主字段", "This item has no copyable primary field"),
    // ===== 详情页常用操作（views/vault/detail.rs）=====
    ("复制密码", "Copy password"),
    ("复制用户名", "Copy username"),
    ("复制网址", "Copy URL"),
    ("在默认浏览器中打开", "Open in default browser"),
    ("编辑条目", "Edit item"),
    ("关闭详情", "Close details"),
    ("显示明文", "Show plaintext"),
    ("隐藏明文", "Hide plaintext"),
    ("复制验证码", "Copy code"),
    ("移入回收站", "Move to trash"),
    ("恢复条目", "Restore item"),
    ("彻底删除", "Delete permanently"),
    // ===== 常用 Toast 文案（app.rs / app_run.rs / 各视图）=====
    ("已保存", "Saved"),
    ("保存失败", "Save failed"),
    ("设置已保存", "Settings saved"),
    ("剪贴板已清空", "Clipboard cleared"),
    ("已自动锁定", "Auto-locked"),
    ("已复制", "Copied"),
    ("操作失败", "Operation failed"),
    ("已恢复", "Restored"),
    ("已删除", "Deleted"),
    ("拒绝打开链接", "Refused to open link"),
    ("打开链接失败", "Failed to open link"),
    // ===== 桌面集成卡片（views/settings_desktop.rs）=====
    ("桌面集成", "Desktop integration"),
    ("开机自启", "Launch at login"),
    ("登录系统时自动启动 KeyVault", "Start KeyVault automatically when you log in"),
    ("语言", "Language"),
    ("检查更新", "Check for updates"),
    ("更新检查", "Update check"),
    ("当前版本", "Current version"),
    ("检查中…", "Checking…"),
    ("有新版本", "New version available"),
    ("已是最新版本", "You are on the latest version"),
    ("打开下载页", "Open download page"),
    ("仅在你点击按钮时联网检查，默认不自动联网", "Only checks online when you click; never automatically"),
    ("检查更新失败", "Update check failed"),
    ("Auto-Type 热键", "Auto-Type hotkey"),
    ("热键已应用", "Hotkey applied"),
    ("应用", "Apply"),
    ("无法解析", "Cannot parse"),
    ("已注册", "Registered"),
    ("未注册", "Not registered"),
    // ===== Auto-Type 序列模板（autotype_ui.rs）=====
    ("自动输入序列", "Auto-Type sequence"),
    ("默认序列", "Default sequence"),
    ("仅密码", "Password only"),
    ("仅用户名", "Username only"),
    ("自定义", "Custom"),
    ("保存序列", "Save sequence"),
    ("序列模板无效", "Invalid sequence template"),
    ("序列已保存", "Sequence saved"),
];

/// 设置当前语言（`"en-US"` / `"en"` → 英文，其余一律 `zh-CN`）。
pub fn set_lang(tag: &str) {
    let code = match tag.trim() {
        "en-US" | "en_US" | "en" => LANG_EN,
        _ => LANG_ZH,
    };
    LANG.store(code, Ordering::Relaxed);
}

/// 当前语言标签（配置持久化用的规范名；主控启动接线 / 调试用——
/// 设置页回显走 `cfg.language`，暂无渲染调用点，故 allow）。
#[cfg_attr(not(test), allow(dead_code))]
pub fn lang() -> &'static str {
    if LANG.load(Ordering::Relaxed) == LANG_EN {
        "en-US"
    } else {
        "zh-CN"
    }
}

/// 翻译查找：英文语言下查 [`DICT_EN`]，命中返回译文；未命中或中文语言
/// 返回键本身（= 中文原文，天然回退）。键必须是 `'static` 字面量——
/// 调用点全部如此（视图文案），非静态键请自行 `format!` 后展示。
pub fn tr(key: &'static str) -> &'static str {
    tr_lang(LANG.load(Ordering::Relaxed), key)
}

/// 纯函数查找（指定语言；单测用，不碰全局状态）。
fn tr_lang(lang: u8, key: &'static str) -> &'static str {
    if lang == LANG_EN {
        // 线性扫描：~90 条微秒量级，且对手工维护的表零有序性要求。
        for &(zh, en) in DICT_EN {
            if zh == key {
                return en;
            }
        }
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 字典完整性：无空键 / 空译文 / 重复键（重复会让线性查找命中首条，
    /// 属维护事故，必须在测试期暴露）。
    #[test]
    fn dict_has_no_empty_or_duplicate_entries() {
        let mut seen = std::collections::HashSet::new();
        for (zh, en) in DICT_EN {
            assert!(!zh.is_empty(), "空键：{zh:?}");
            assert!(!en.is_empty(), "空译文：{zh:?} → {en:?}");
            assert!(seen.insert(*zh), "重复键：{zh:?}");
        }
    }

    /// 纯函数查找：英文命中 / 英文未命中回退键 / 中文恒回退键。
    #[test]
    fn lookup_hit_miss_and_fallback() {
        assert_eq!(tr_lang(LANG_EN, "密码库"), "Vault");
        assert_eq!(tr_lang(LANG_EN, "不存在的键"), "不存在的键");
        assert_eq!(tr_lang(LANG_ZH, "密码库"), "密码库");
    }

    /// 词条抽查：导航 6 页 + 副标题样例 + 设置分组都在字典里。
    #[test]
    fn nav_and_settings_keys_present() {
        for key in ["密码库", "生成器", "安全体检", "安全发送", "账户", "设置"] {
            let en = tr_lang(LANG_EN, key);
            assert_ne!(en, key, "导航键缺失英文译文：{key}");
        }
        for key in ["常规", "安全与解锁", "集成与服务", "规则与备份", "开发者", "导入"] {
            let en = tr_lang(LANG_EN, key);
            assert_ne!(en, key, "设置分组键缺失英文译文：{key}");
        }
        assert_eq!(tr_lang(LANG_EN, "统一密码库 · 跨账户合并视图"), "Unified vault · merged multi-account view");
    }

    /// 全局状态切换：`set_lang` 往返 + 未知标签回退中文（串行单测，
    /// 不与其他改全局状态的测试并行冲突——本模块仅此一个碰全局的测试）。
    #[test]
    fn set_lang_roundtrip() {
        set_lang("en-US");
        assert_eq!(lang(), "en-US");
        assert_eq!(tr("设置"), "Settings");
        set_lang("zh-CN");
        assert_eq!(lang(), "zh-CN");
        assert_eq!(tr("设置"), "设置");
        set_lang("fr-FR");
        assert_eq!(lang(), "zh-CN", "未知语言必须回退 zh-CN");
        set_lang("en");
        assert_eq!(lang(), "en-US", "短别名 en 也应切英文");
        // 收尾复位，避免影响同进程其它测试。
        set_lang("zh-CN");
    }
}
