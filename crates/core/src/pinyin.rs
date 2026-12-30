//! 纯 Rust 中文拼音匹配（全拼 / 首字母简拼 / 混合匹配，零外部 crate、零 C 依赖）。
//!
//! 码表覆盖全部 `U+4E00..=U+9FA5`（20,902 汉字，由 `pypinyin 0.55.0` 离线生成至
//! `pinyin_data.bin`，41,804 字节），并内置常用高频多音字表（如 `行`→`hang/xing`、
//! `长`→`chang/zhang`、`重`→`zhong/chong`）。

/// `U+4E00..=U+9FA5` 的小端 `u16` 拼音索引表（0 = 无读音，其余为 `SYLLABLES[idx - 1]`）。
static PINYIN_DATA: &[u8] = include_bytes!("pinyin_data.bin");
const CJK_START: u32 = 0x4E00;
const CJK_END: u32 = 0x9FA5;
const MAX_MATCH_TOKENS: usize = 96;

/// 410 个标准无声调 ASCII 音节（`ü` 统一为 `v`），升序排列。
const SYLLABLES: &[&str] = &[
    "a", "ai", "an", "ang", "ao", "ba", "bai", "ban", "bang", "bao", "bei", "ben", "beng", "bi",
    "bian", "biao", "bie", "bin", "bing", "bo", "bu", "ca", "cai", "can", "cang", "cao", "ce",
    "cen", "ceng", "cha", "chai", "chan", "chang", "chao", "che", "chen", "cheng", "chi", "chong",
    "chou", "chu", "chua", "chuai", "chuan", "chuang", "chui", "chun", "chuo", "ci", "cong", "cou",
    "cu", "cuan", "cui", "cun", "cuo", "da", "dai", "dan", "dang", "dao", "de", "den", "deng",
    "di", "dian", "diao", "die", "ding", "diu", "dong", "dou", "du", "duan", "dui", "dun", "duo",
    "e", "ei", "en", "eng", "er", "fa", "fan", "fang", "fei", "fen", "feng", "fiao", "fo", "fou",
    "fu", "ga", "gai", "gan", "gang", "gao", "ge", "gei", "gen", "geng", "gong", "gou", "gu",
    "gua", "guai", "guan", "guang", "gui", "gun", "guo", "ha", "hai", "han", "hang", "hao", "he",
    "hei", "hen", "heng", "hm", "hong", "hou", "hu", "hua", "huai", "huan", "huang", "hui", "hun",
    "huo", "ji", "jia", "jian", "jiang", "jiao", "jie", "jin", "jing", "jiong", "jiu", "ju",
    "juan", "jue", "jun", "ka", "kai", "kan", "kang", "kao", "ke", "ken", "keng", "kong", "kou",
    "ku", "kua", "kuai", "kuan", "kuang", "kui", "kun", "kuo", "la", "lai", "lan", "lang", "lao",
    "le", "lei", "leng", "li", "lia", "lian", "liang", "liao", "lie", "lin", "ling", "liu", "lo",
    "long", "lou", "lu", "luan", "lun", "luo", "lv", "lve", "m", "ma", "mai", "man", "mang", "mao",
    "me", "mei", "men", "meng", "mi", "mian", "miao", "mie", "min", "ming", "miu", "mo", "mou",
    "mu", "n", "na", "nai", "nan", "nang", "nao", "ne", "nei", "nen", "neng", "ni", "nian",
    "niang", "niao", "nie", "nin", "ning", "niu", "nong", "nou", "nu", "nuan", "nun", "nuo", "nv",
    "nve", "o", "ou", "pa", "pai", "pan", "pang", "pao", "pei", "pen", "peng", "pi", "pian",
    "piao", "pie", "pin", "ping", "po", "pou", "pu", "qi", "qia", "qian", "qiang", "qiao", "qie",
    "qin", "qing", "qiong", "qiu", "qu", "quan", "que", "qun", "ran", "rang", "rao", "re", "ren",
    "reng", "ri", "rong", "rou", "ru", "rua", "ruan", "rui", "run", "ruo", "sa", "sai", "san",
    "sang", "sao", "se", "sen", "seng", "sha", "shai", "shan", "shang", "shao", "she", "shen",
    "sheng", "shi", "shou", "shu", "shua", "shuai", "shuan", "shuang", "shui", "shun", "shuo",
    "si", "song", "sou", "su", "suan", "sui", "sun", "suo", "ta", "tai", "tan", "tang", "tao",
    "te", "teng", "ti", "tian", "tiao", "tie", "ting", "tong", "tou", "tu", "tuan", "tui", "tun",
    "tuo", "wa", "wai", "wan", "wang", "wei", "wen", "weng", "wo", "wu", "xi", "xia", "xian",
    "xiang", "xiao", "xie", "xin", "xing", "xiong", "xiu", "xu", "xuan", "xue", "xun", "ya",
    "yan", "yang", "yao", "ye", "yi", "yin", "ying", "yo", "yong", "you", "yu", "yuan", "yue",
    "yun", "za", "zai", "zan", "zang", "zao", "ze", "zei", "zen", "zeng", "zha", "zhai", "zhan",
    "zhang", "zhao", "zhe", "zhen", "zheng", "zhi", "zhong", "zhou", "zhu", "zhua", "zhuai",
    "zhuan", "zhuang", "zhui", "zhun", "zhuo", "zi", "zong", "zou", "zu", "zuan", "zui", "zun",
    "zuo",
];

/// 高频多音字覆盖（银行 / 地名 / 账户常见用字）。
const POLYPHONES: &[(char, &[&str])] = &[
    ('行', &["hang", "xing"]),
    ('长', &["chang", "zhang"]),
    ('重', &["zhong", "chong"]),
    ('乐', &["le", "yue"]),
    ('厦', &["sha", "xia"]),
    ('卡', &["ka", "qia"]),
    ('朝', &["chao", "zhao"]),
    ('调', &["tiao", "diao"]),
    ('传', &["chuan", "zhuan"]),
    ('会', &["hui", "kuai"]),
    ('秘', &["mi", "bi"]),
    ('解', &["jie", "xie"]),
    ('藏', &["cang", "zang"]),
    ('单', &["dan", "shan"]),
    ('区', &["qu", "ou"]),
    ('便', &["bian", "pian"]),
    ('称', &["cheng", "chen"]),
    ('校', &["xiao", "jiao"]),
];

/// 查询单个汉字的候选无声调拼音列表（非 CJK 汉字返回空切片）。
pub fn char_pinyins(ch: char) -> &'static [&'static str] {
    if let Some((_, list)) = POLYPHONES.iter().find(|(c, _)| *c == ch) {
        return list;
    }
    let cp = ch as u32;
    if !(CJK_START..=CJK_END).contains(&cp) {
        return &[];
    }
    let idx = (cp - CJK_START) as usize * 2;
    if idx + 1 >= PINYIN_DATA.len() {
        return &[];
    }
    let sid = u16::from_le_bytes([PINYIN_DATA[idx], PINYIN_DATA[idx + 1]]) as usize;
    if sid == 0 || sid > SYLLABLES.len() {
        return &[];
    }
    &SYLLABLES[sid - 1..sid]
}

enum Token {
    Cjk(&'static [&'static str]),
    Ascii(u8),
    Sep,
}

fn tokenize(text: &str) -> Vec<Token> {
    let mut out = Vec::with_capacity(text.chars().count().min(MAX_MATCH_TOKENS));
    for ch in text.chars().take(MAX_MATCH_TOKENS) {
        let pys = char_pinyins(ch);
        if !pys.is_empty() {
            out.push(Token::Cjk(pys));
        } else if ch.is_ascii_alphanumeric() {
            out.push(Token::Ascii(ch.to_ascii_lowercase() as u8));
        } else {
            out.push(Token::Sep);
        }
    }
    out
}

/// 拼音匹配查询最大字节长度（最长单音节 6 字符，32 足以覆盖常用词且防长粘贴冻结 UI）。
const MAX_PINYIN_NEEDLE_LEN: usize = 32;

/// 尝试从 `tokens[start..]` 起连续匹配 `needle`；复用 `best`/`next` 缓冲避免堆分配。
fn match_from(
    tokens: &[Token],
    start: usize,
    needle: &[u8],
    best: &mut [Option<i32>],
    next: &mut [Option<i32>],
) -> Option<f64> {
    let n = needle.len();
    best.fill(None);
    best[0] = Some(0);
    let mut consumed_cjk = false;
    let mut full_cjk = 0usize;
    let mut total_cjk = 0usize;

    for tok in &tokens[start..] {
        if best[n].is_some() {
            break;
        }
        match tok {
            Token::Sep => {
                // 分隔符仅在尚未消费任何输入时允许跳过（此处 start 已对齐）；消费后遇分隔符截断连续词。
                break;
            }
            Token::Ascii(b) => {
                next.fill(None);
                for i in 0..n {
                    if let Some(score) = best[i]
                        && needle[i] == *b
                    {
                        let cand = score + 2;
                        next[i + 1] = Some(next[i + 1].map_or(cand, |v| v.max(cand)));
                    }
                }
                if let Some(done) = best[n] {
                    next[n] = Some(next[n].map_or(done, |v| v.max(done)));
                }
                best.swap_with_slice(next);
            }
            Token::Cjk(pys) => {
                next.fill(None);
                let mut advanced = false;
                let mut matched_full_here = false;
                for i in 0..n {
                    let Some(score) = best[i] else { continue };
                    for sy in *pys {
                        let sb = sy.as_bytes();
                        // 全拼匹配（若刚好在最后一个字允许匹配到音节前缀，如 `zhaosh` 命中 `招商`）。
                        if i + sb.len() <= n && &needle[i..i + sb.len()] == sb {
                            let cand = score + 3;
                            let ni = i + sb.len();
                            next[ni] = Some(next[ni].map_or(cand, |v| v.max(cand)));
                            advanced = true;
                            matched_full_here = true;
                        } else if n - i < sb.len() && n - i >= 2 && sb.starts_with(&needle[i..n]) {
                            let cand = score + 2;
                            next[n] = Some(next[n].map_or(cand, |v| v.max(cand)));
                            advanced = true;
                            matched_full_here = true;
                        }
                        // 首字母简拼匹配（单字声母）。
                        if needle[i] == sb[0] {
                            let cand = score + 1;
                            next[i + 1] = Some(next[i + 1].map_or(cand, |v| v.max(cand)));
                            advanced = true;
                        }
                    }
                }
                if let Some(done) = best[n] {
                    next[n] = Some(next[n].map_or(done, |v| v.max(done)));
                }
                if advanced {
                    consumed_cjk = true;
                    total_cjk += 1;
                    if matched_full_here {
                        full_cjk += 1;
                    }
                }
                best.swap_with_slice(next);
            }
        }
    }

    let raw_score = best[n]?;
    if !consumed_cjk {
        return None;
    }
    let prefix_bonus = if start == 0 { 12.0 } else { 0.0 };
    let full_ratio = if total_cjk > 0 {
        full_cjk as f64 / total_cjk as f64
    } else {
        0.0
    };
    let kind_base = 12.0 + 18.0 * full_ratio;
    Some((kind_base + prefix_bonus + (raw_score as f64).min(15.0) * 0.4).min(48.0))
}

/// 计算 `needle_lower`（纯 ASCII 字母数字且长度 `2..=32`）对含中文 `text` 的拼音匹配分。
///
/// - 全拼 / 前缀命中得分高于简拼（`12.0..=48.0`）；
/// - 无中文字符、超长查询或未命中返回 `None`。
pub fn pinyin_match_score(text: &str, needle_lower: &str) -> Option<f64> {
    if needle_lower.len() < 2
        || needle_lower.len() > MAX_PINYIN_NEEDLE_LEN
        || !needle_lower.bytes().all(|b| b.is_ascii_alphanumeric())
        || !text.chars().any(|c| !char_pinyins(c).is_empty())
    {
        return None;
    }
    let tokens = tokenize(text);
    let needle = needle_lower.as_bytes();
    let mut best_dp = vec![None; needle.len() + 1];
    let mut next_dp = vec![None; needle.len() + 1];
    let mut best: Option<f64> = None;
    for start in 0..tokens.len() {
        if matches!(tokens[start], Token::Sep) {
            continue;
        }
        if let Some(score) = match_from(&tokens, start, needle, &mut best_dp, &mut next_dp) {
            best = Some(best.map_or(score, |v| v.max(score)));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_initials_full_pinyin_and_polyphones() {
        assert!(pinyin_match_score("招商银行", "zsyh").is_some());
        assert!(pinyin_match_score("招商银行", "zhaoshang").is_some());
        assert!(pinyin_match_score("招商银行", "yinhang").is_some());
        assert!(pinyin_match_score("微信", "wx").is_some());
        assert!(pinyin_match_score("微信", "weixin").is_some());
        assert!(pinyin_match_score("阿里云", "aly").is_some());
        assert!(pinyin_match_score("阿里云", "aliyun").is_some());
        assert!(pinyin_match_score("中国银行", "zgyh").is_some());
        assert!(pinyin_match_score("长虹", "ch").is_some());
        assert!(pinyin_match_score("重庆", "cq").is_some());
        assert!(pinyin_match_score("GitHub账号", "githubzh").is_some());
    }

    #[test]
    fn full_pinyin_ranks_above_initials_and_rejects_noise() {
        let full = pinyin_match_score("招商银行", "zhaoshang").unwrap();
        let init = pinyin_match_score("招商银行", "zsyh").unwrap();
        assert!(full > init, "全拼分({full}) 应高于简拼({init})");
        assert!(pinyin_match_score("招商银行", "xyz").is_none());
        assert!(pinyin_match_score("github.com", "gh").is_none());
        assert!(pinyin_match_score("微信", "w").is_none());
        let long_q = "a".repeat(100);
        assert!(pinyin_match_score("招商银行", &long_q).is_none());
    }
}
