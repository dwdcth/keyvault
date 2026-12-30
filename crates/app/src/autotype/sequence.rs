//! Auto-Type 序列解析器、有界展开器与 UTF-16 代理对安全分块工具。
//!
//! 兼容 KeePass 常用占位符：`{USERNAME}`、`{PASSWORD}`、`{TOTP}`、`{TITLE}`、`{URL}`、
//! `{NOTES}`、`{S:<字段>}`、`{TAB}`、`{ENTER}`、`{SPACE}`、`{BACKSPACE}`/`{BS}`/`{BKSP}`、
//! `{DELETE}`/`{DEL}`、`{ESCAPE}`/`{ESC}`、`{UP}`/`{DOWN}`/`{LEFT}`/`{RIGHT}`、
//! `{HOME}`、`{END}`、`{CLEARFIELD}`、`{DELAY <ms>}`、`{DELAY=<ms>}`（逐字/逐键延时），
//! 以及 `{{` / `}}` / `{{}` / `{}}` 字面量转义。敏感载荷恒驻留 [`Zeroizing<String>`]。

use keyvault_core::model::VaultItem;
use zeroize::Zeroizing;

/// 默认登录条目自动输入序列。
const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
/// 单个 `{DELAY <ms>}` 或 `{DELAY=<ms>}` 令牌上限（毫秒）。
pub const MAX_DELAY_MS: u64 = 5_000;
/// 展开后总延时上限（毫秒，防恶意序列挂起）。
pub const MAX_TOTAL_DELAY_MS: u64 = 30_000;
/// 展开后总步骤数上限（防内存/输入风暴）。
pub const MAX_AUTOTYPE_STEPS: usize = 2_048;

/// 返回默认登录自动输入序列。
pub fn default_sequence() -> &'static str {
    DEFAULT_SEQUENCE
}

/// 解析后的自动输入序列令牌。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Username,
    Password,
    Totp,
    Title,
    Url,
    Notes,
    CustomField(String),
    Tab,
    Enter,
    Space,
    Backspace,
    Delete,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    ClearField,
    DelayMs(u64),
    PerCharDelayMs(u64),
    Literal(String),
}

/// 展开后的执行步骤（敏感文本以 `Zeroizing` 承载，`Debug` 恒遮蔽）。
#[derive(Clone, PartialEq, Eq)]
pub enum TypeStep {
    Text(Zeroizing<String>),
    Tab,
    Enter,
    Space,
    Backspace,
    Delete,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    ClearField,
    DelayMs(u64),
}

impl std::fmt::Debug for TypeStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(«已遮蔽»)"),
            Self::Tab => f.write_str("Tab"),
            Self::Enter => f.write_str("Enter"),
            Self::Space => f.write_str("Space"),
            Self::Backspace => f.write_str("Backspace"),
            Self::Delete => f.write_str("Delete"),
            Self::Escape => f.write_str("Escape"),
            Self::Up => f.write_str("Up"),
            Self::Down => f.write_str("Down"),
            Self::Left => f.write_str("Left"),
            Self::Right => f.write_str("Right"),
            Self::Home => f.write_str("Home"),
            Self::End => f.write_str("End"),
            Self::ClearField => f.write_str("ClearField"),
            Self::DelayMs(ms) => f.debug_tuple("DelayMs").field(ms).finish(),
        }
    }
}

/// 解析自动输入序列为令牌列表（校验花括号闭合与占位符白名单）。
pub fn parse_sequence(seq: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    let mut chars = seq.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                // 兼容 `{{` → `{` 与 KeePass `{{}` → `{`（若后接 `}}` 则按 `{{` + `}}` 解析为 `{}`）。
                if chars.peek() == Some(&'{') {
                    chars.next();
                    if chars.peek() == Some(&'}') {
                        let mut look = chars.clone();
                        look.next();
                        if look.peek() != Some(&'}') {
                            chars.next();
                        }
                    }
                    literal.push('{');
                    continue;
                }
                let mut body = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '}' {
                        closed = true;
                        break;
                    }
                    body.push(inner);
                }
                if !closed {
                    return Err("自动输入序列存在未闭合的 '{'".to_owned());
                }
                // 兼容 KeePass `{}}` → `}`。
                if body.is_empty() && chars.peek() == Some(&'}') {
                    chars.next();
                    literal.push('}');
                    continue;
                }
                if !literal.is_empty() {
                    tokens.push(Token::Literal(std::mem::take(&mut literal)));
                }
                tokens.push(parse_token(&body)?);
            }
            '}' => {
                if chars.peek() == Some(&'}') {
                    chars.next();
                    literal.push('}');
                } else {
                    return Err("自动输入序列存在未转义的 '}'".to_owned());
                }
            }
            other => literal.push(other),
        }
    }
    if !literal.is_empty() {
        tokens.push(Token::Literal(literal));
    }
    Ok(tokens)
}

fn parse_token(raw: &str) -> Result<Token, String> {
    let trimmed = raw.trim();
    if let Some(name) = trimmed
        .strip_prefix("S:")
        .or_else(|| trimmed.strip_prefix("s:"))
    {
        let clean = name.trim();
        if clean.is_empty() {
            return Err("自定义字段占位符不能为空：{S:<字段名>}".to_owned());
        }
        return Ok(Token::CustomField(clean.to_owned()));
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(ms_str) = upper.strip_prefix("DELAY=") {
        let ms = ms_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("无效的逐字延时参数：{{DELAY={}}}", ms_str.trim()))?;
        return Ok(Token::PerCharDelayMs(ms.min(MAX_DELAY_MS)));
    }
    match upper.as_str() {
        "USERNAME" => Ok(Token::Username),
        "PASSWORD" => Ok(Token::Password),
        "TOTP" => Ok(Token::Totp),
        "TITLE" => Ok(Token::Title),
        "URL" => Ok(Token::Url),
        "NOTES" => Ok(Token::Notes),
        "TAB" => Ok(Token::Tab),
        "ENTER" => Ok(Token::Enter),
        "SPACE" => Ok(Token::Space),
        "BACKSPACE" | "BS" | "BKSP" => Ok(Token::Backspace),
        "DELETE" | "DEL" => Ok(Token::Delete),
        "ESCAPE" | "ESC" => Ok(Token::Escape),
        "UP" => Ok(Token::Up),
        "DOWN" => Ok(Token::Down),
        "LEFT" => Ok(Token::Left),
        "RIGHT" => Ok(Token::Right),
        "HOME" => Ok(Token::Home),
        "END" => Ok(Token::End),
        "CLEARFIELD" => Ok(Token::ClearField),
        _ => {
            let mut parts = trimmed.split_whitespace();
            if let (Some(cmd), Some(val), None) = (parts.next(), parts.next(), parts.next())
                && cmd.eq_ignore_ascii_case("DELAY")
            {
                let ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("无效的延时参数：{{DELAY {val}}}"))?;
                return Ok(Token::DelayMs(ms.min(MAX_DELAY_MS)));
            }
            Err(format!("不支持的自动输入占位符：{{{raw}}}"))
        }
    }
}

fn push_delay(steps: &mut Vec<TypeStep>, ms: u64, total_delay: &mut u64) -> Result<(), String> {
    if ms == 0 {
        return Ok(());
    }
    let clamped = ms.min(MAX_DELAY_MS);
    let next_total = total_delay
        .checked_add(clamped)
        .ok_or_else(|| "自动输入总延时超出上限".to_owned())?;
    if next_total > MAX_TOTAL_DELAY_MS {
        return Err(format!("自动输入总延时超出上限（{MAX_TOTAL_DELAY_MS}ms）"));
    }
    if steps.len() >= MAX_AUTOTYPE_STEPS {
        return Err(format!("自动输入步骤数超出上限（{MAX_AUTOTYPE_STEPS}）"));
    }
    *total_delay = next_total;
    steps.push(TypeStep::DelayMs(clamped));
    Ok(())
}

fn push_text(
    steps: &mut Vec<TypeStep>,
    text: &str,
    per_char_ms: u64,
    total_delay: &mut u64,
) -> Result<(), String> {
    if text.is_empty() {
        return Ok(());
    }
    if per_char_ms == 0 {
        if steps.len() >= MAX_AUTOTYPE_STEPS {
            return Err(format!("自动输入步骤数超出上限（{MAX_AUTOTYPE_STEPS}）"));
        }
        steps.push(TypeStep::Text(Zeroizing::new(text.to_owned())));
        return Ok(());
    }
    for ch in text.chars() {
        if steps.len() >= MAX_AUTOTYPE_STEPS {
            return Err(format!("自动输入步骤数超出上限（{MAX_AUTOTYPE_STEPS}）"));
        }
        let mut buf = Zeroizing::new(String::with_capacity(ch.len_utf8()));
        buf.push(ch);
        steps.push(TypeStep::Text(buf));
        push_delay(steps, per_char_ms, total_delay)?;
    }
    Ok(())
}

fn push_key(
    steps: &mut Vec<TypeStep>,
    step: TypeStep,
    per_char_ms: u64,
    total_delay: &mut u64,
) -> Result<(), String> {
    if steps.len() >= MAX_AUTOTYPE_STEPS {
        return Err(format!("自动输入步骤数超出上限（{MAX_AUTOTYPE_STEPS}）"));
    }
    steps.push(step);
    push_delay(steps, per_char_ms, total_delay)
}

/// 将令牌列表与条目字段有界展开为执行步骤。
pub fn resolve_steps(tokens: &[Token], item: &VaultItem) -> Result<Vec<TypeStep>, String> {
    let mut steps = Vec::with_capacity(tokens.len());
    let mut per_char_ms = 0_u64;
    let mut total_delay = 0_u64;
    for token in tokens {
        match token {
            Token::Username => push_text(&mut steps, &item.username, per_char_ms, &mut total_delay)?,
            Token::Password => {
                push_text(&mut steps, item.password.as_str(), per_char_ms, &mut total_delay)?
            }
            Token::Title => push_text(&mut steps, &item.name, per_char_ms, &mut total_delay)?,
            Token::Url => {
                if let Some(url) = item.primary_url() {
                    push_text(&mut steps, url, per_char_ms, &mut total_delay)?;
                }
            }
            Token::Notes => push_text(&mut steps, &item.notes, per_char_ms, &mut total_delay)?,
            Token::Totp => {
                let cfg = item
                    .totp
                    .as_ref()
                    .ok_or_else(|| "序列包含 {TOTP} 但该条目未配置动态验证码".to_owned())?;
                let now = chrono::Utc::now().timestamp().max(0) as u64;
                let code = Zeroizing::new(keyvault_core::totp::code(cfg, now));
                push_text(&mut steps, &code, per_char_ms, &mut total_delay)?;
            }
            Token::CustomField(name) => {
                if let Some(f) = item.fields.iter().find(|f| {
                    !keyvault_core::autotype_meta::is_metadata_field(&f.label)
                        && f.label.eq_ignore_ascii_case(name)
                }) {
                    push_text(&mut steps, f.value.as_str(), per_char_ms, &mut total_delay)?;
                }
            }
            Token::Literal(text) => push_text(&mut steps, text, per_char_ms, &mut total_delay)?,
            Token::PerCharDelayMs(ms) => per_char_ms = *ms,
            Token::DelayMs(ms) => push_delay(&mut steps, *ms, &mut total_delay)?,
            Token::Tab => push_key(&mut steps, TypeStep::Tab, per_char_ms, &mut total_delay)?,
            Token::Enter => push_key(&mut steps, TypeStep::Enter, per_char_ms, &mut total_delay)?,
            Token::Space => push_key(&mut steps, TypeStep::Space, per_char_ms, &mut total_delay)?,
            Token::Backspace => {
                push_key(&mut steps, TypeStep::Backspace, per_char_ms, &mut total_delay)?
            }
            Token::Delete => push_key(&mut steps, TypeStep::Delete, per_char_ms, &mut total_delay)?,
            Token::Escape => push_key(&mut steps, TypeStep::Escape, per_char_ms, &mut total_delay)?,
            Token::Up => push_key(&mut steps, TypeStep::Up, per_char_ms, &mut total_delay)?,
            Token::Down => push_key(&mut steps, TypeStep::Down, per_char_ms, &mut total_delay)?,
            Token::Left => push_key(&mut steps, TypeStep::Left, per_char_ms, &mut total_delay)?,
            Token::Right => push_key(&mut steps, TypeStep::Right, per_char_ms, &mut total_delay)?,
            Token::Home => push_key(&mut steps, TypeStep::Home, per_char_ms, &mut total_delay)?,
            Token::End => push_key(&mut steps, TypeStep::End, per_char_ms, &mut total_delay)?,
            Token::ClearField => {
                push_key(&mut steps, TypeStep::ClearField, per_char_ms, &mut total_delay)?
            }
        }
    }
    Ok(steps)
}

/// 将 UTF-8 字符串切成不超过 `max_units` 个 UTF-16 代码单元的分块，且**绝不拆开代理对**。
#[allow(dead_code)]
pub fn utf16_chunks(text: &str, max_units: usize) -> Vec<Vec<u16>> {
    let limit = max_units.max(2);
    let mut chunks = Vec::new();
    let mut cur = Vec::with_capacity(limit);
    let mut pair = [0_u16; 2];
    for ch in text.chars() {
        let encoded = ch.encode_utf16(&mut pair);
        if !cur.is_empty() && cur.len() + encoded.len() > limit {
            chunks.push(std::mem::take(&mut cur));
        }
        cur.extend_from_slice(encoded);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{CustomField, FieldKind, ItemKind, LoginData, SecretString};

    fn demo_item() -> VaultItem {
        VaultItem {
            id: "1".into(),
            account_id: "a".into(),
            name: "GitHub".into(),
            username: "alice".into(),
            password: SecretString::new("s3cr3t"),
            urls: vec!["https://github.com".into()],
            totp: Some(keyvault_core::totp::parse_otpauth("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP").unwrap()),
            notes: "note".into(),
            tags: vec![],
            fields: vec![CustomField {
                label: "PIN".into(),
                value: SecretString::new("4242"),
                hidden: true,
                kind: FieldKind::Hidden,
            }],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: vec![],
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    #[test]
    fn parses_extended_placeholders_and_escapes() {
        let seq = "{{}{}}{USERNAME}{TAB}{DELAY=15}{S:pin}{TAB}{TOTP}{DEL}{ESC}{UP}{DOWN}{LEFT}{RIGHT}{HOME}{END}{DELAY 99999}{ENTER}";
        let tokens = parse_sequence(seq).unwrap();
        assert_eq!(tokens[0], Token::Literal("{}".into()));
        assert_eq!(parse_sequence("{{}}").unwrap(), vec![Token::Literal("{}".into())]);
        assert_eq!(parse_sequence("{{}{USERNAME}").unwrap()[0], Token::Literal("{".into()));
        assert!(tokens.contains(&Token::Totp));
        assert!(tokens.contains(&Token::PerCharDelayMs(15)));
        assert!(tokens.contains(&Token::DelayMs(MAX_DELAY_MS)));
        assert!(tokens.contains(&Token::Delete));
        assert!(tokens.contains(&Token::Escape));
        assert!(tokens.contains(&Token::CustomField("pin".into())));
    }

    #[test]
    fn expands_totp_custom_field_and_redacts_debug() {
        let item = demo_item();
        let tokens = parse_sequence("{S:PIN}{TAB}{TOTP}{TAB}{TITLE}{DELAY=10}ab").unwrap();
        let steps = resolve_steps(&tokens, &item).unwrap();
        assert_eq!(format!("{:?}", steps[0]), "Text(«已遮蔽»)");
        assert!(matches!(&steps[0], TypeStep::Text(s) if s.as_str() == "4242"));
        assert!(matches!(&steps[2], TypeStep::Text(s) if s.len() == 6));
        assert!(steps.contains(&TypeStep::DelayMs(10)));
    }

    #[test]
    fn utf16_chunks_never_split_surrogate_pairs() {
        let chunks = utf16_chunks("a😀b😀", 3);
        // 'a' (1) + '😀' (2) = 3; 'b' (1) + '😀' (2) = 3.
        assert_eq!(chunks.len(), 2);
        assert_eq!(String::from_utf16(&chunks[0]).unwrap(), "a😀");
        assert_eq!(String::from_utf16(&chunks[1]).unwrap(), "b😀");
    }

    #[test]
    fn rejects_total_delay_overflow() {
        let item = demo_item();
        let seq = "{DELAY 5000}".repeat(7);
        let tokens = parse_sequence(&seq).unwrap();
        assert!(resolve_steps(&tokens, &item).is_err());
    }
}
