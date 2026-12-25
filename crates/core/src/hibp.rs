//! HIBP k-Anonymity 在线泄露密码检测（Wave 1，子代理 B）。
//!
//! 底层 `reqwest` blocking 客户端（rustls，零 native-tls），默认指向官方端点
//! [`DEFAULT_HIBP_BASE`]（`https://api.pwnedpasswords.com`）；测试经
//! [`HibpClient::with_base_url`] 注入本地回环假服务器。
//!
//! ## 隐私铁律（实现 + 测试逐条断言）
//!
//! 1. 仅对**非回收站且有密码**的条目计算 SHA-1 hex 大写，取**前 5 位**为前缀
//!    （复用 [`crate::watchtower::sha1_prefix`]）；
//! 2. **每个唯一前缀仅发一次** `GET {base}/range/{前 5 位}`（多条目同前缀合并）；
//! 3. 响应体逐行解析 `SUFFIX:count`（SUFFIX = 35 位后缀 hex；空行 / 行内空白 /
//!    BOM / 小写统一大写；非 `:count` 结尾行忽略）；
//! 4. 本地以完整 SHA-1 的后 35 位比对命中，命中的条目 ID 收集返回；
//! 5. **明文密码与完整 40 位哈希绝不出现在任何请求 URL / body**；
//! 6. 网络失败 → [`CoreError::Io`]；HTTP 4xx/5xx → [`CoreError::Other`]（带状态码）；
//!    不做部分重试合并（任一前缀失败整体失败）；
//! 7. 空密码条目跳过；唯一前缀集合为空 → 零请求直接返回空列表。
//!
//! 上层用法：`compromised_item_ids` 的结果回写进
//! `WatchtowerOptions::compromised_items`（watchtower 在线命中模式）。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use sha1::{Digest, Sha1};

use crate::error::CoreError;
use crate::model::VaultItem;
use crate::watchtower::sha1_prefix;

/// HIBP 官方端点（Pwned Passwords range API）。
pub const DEFAULT_HIBP_BASE: &str = "https://api.pwnedpasswords.com";

/// 单请求超时（官方 range 接口轻量，15 秒足够覆盖弱网）。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// HIBP k-Anonymity 客户端：`reqwest::blocking::Client` + 基础端点。
pub struct HibpClient {
    client: reqwest::blocking::Client,
    base_url: String,
}

impl HibpClient {
    /// 官方端点构造。
    pub fn new() -> Result<Self, CoreError> {
        Self::with_base_url(DEFAULT_HIBP_BASE)
    }

    /// 自定义端点构造（测试注入 `http://127.0.0.1:port` 回环假服务器；
    /// 结尾多余的 `/` 一并去除）。
    pub fn with_base_url(base: impl Into<String>) -> Result<Self, CoreError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|err| {
                CoreError::Io(std::io::Error::other(format!("HIBP 客户端构建失败: {err}")))
            })?;
        Ok(Self {
            client,
            base_url: base.into().trim_end_matches('/').to_owned(),
        })
    }

    /// 单个密码是否出现在 HIBP 泄露库（空密码直接 `false`，零请求）。
    pub fn is_compromised(&self, password: &str) -> Result<bool, CoreError> {
        if password.is_empty() {
            return Ok(false);
        }
        let (prefix, suffix) = sha1_parts(password);
        let leaked = self.query_prefix(&prefix)?;
        Ok(leaked.contains(&suffix))
    }

    /// 批量检测：对非回收站且有密码的条目按唯一前缀合并查询，
    /// 返回命中的条目 ID 列表（保持条目输入顺序；回写 watchtower 在线命中集）。
    pub fn compromised_item_ids(&self, items: &[VaultItem]) -> Result<Vec<String>, CoreError> {
        // (输入序号, 前缀, 后缀)；空密码 / 回收站条目跳过。
        let candidates: Vec<(usize, String, String)> = items
            .iter()
            .enumerate()
            .filter(|(_, item)| !item.deleted && !item.password.is_empty())
            .map(|(index, item)| {
                let (prefix, suffix) = sha1_parts(item.password.as_str());
                (index, prefix, suffix)
            })
            .collect();

        // 唯一前缀集合（排序遍历，请求顺序确定；为空 → 零请求）。
        let prefixes: BTreeSet<String> = candidates
            .iter()
            .map(|(_, prefix, _)| prefix.clone())
            .collect();
        let mut leaked_by_prefix: HashMap<String, HashSet<String>> = HashMap::new();
        for prefix in &prefixes {
            // 每个唯一前缀仅发一次请求（同前缀多条目天然合并）。
            let leaked = self.query_prefix(prefix)?;
            leaked_by_prefix.insert(prefix.clone(), leaked);
        }

        // 本地以 35 位后缀比对命中（大小写已统一大写）。
        Ok(candidates
            .into_iter()
            .filter(|(_, prefix, suffix)| {
                leaked_by_prefix
                    .get(prefix)
                    .is_some_and(|leaked| leaked.contains(suffix))
            })
            .map(|(index, _, _)| items[index].id.clone())
            .collect())
    }

    /// 查询单个前缀的泄露后缀集合：
    /// `GET {base}/range/{5 位大写 hex}` → 逐行解析 `SUFFIX:count`。
    fn query_prefix(&self, prefix: &str) -> Result<HashSet<String>, CoreError> {
        let url = format!("{}/range/{}", self.base_url, prefix);
        let response = self.client.get(&url).send().map_err(|err| {
            // 网络层失败（连接拒绝 / DNS / 超时）→ Io，上层降级提示。
            CoreError::Io(std::io::Error::other(format!("HIBP 请求失败: {err}")))
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(CoreError::Other(format!(
                "HIBP 返回状态码 {}",
                status.as_u16()
            )));
        }
        let body = response.text().map_err(|err| {
            CoreError::Io(std::io::Error::other(format!("HIBP 响应读取失败: {err}")))
        })?;
        Ok(parse_leaked_suffixes(&body))
    }
}

/// 密码 → `(前 5 位前缀, 后 35 位后缀)`：前缀直接复用
/// [`crate::watchtower::sha1_prefix`]，后缀取完整 SHA-1 hex 大写的剩余 35 位。
fn sha1_parts(password: &str) -> (String, String) {
    let full = hex::encode_upper(Sha1::digest(password.as_bytes()));
    (sha1_prefix(password), full[5..].to_owned())
}

/// 响应体逐行解析 `SUFFIX:count` → 泄露后缀集合（统一大写）。
///
/// 容错：空行、行内空白、行首 BOM（U+FEFF）、小写后缀（统一大写）、
/// 不含 `:` 或 count 非纯数字的行全部忽略。
fn parse_leaked_suffixes(body: &str) -> HashSet<String> {
    body.lines()
        .map(|line| line.trim_start_matches('\u{feff}').trim())
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let (suffix, count) = line.split_once(':')?;
            let count = count.trim();
            if count.is_empty() || !count.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(suffix.trim().to_ascii_uppercase())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    use crate::model::{ItemKind, SecretString};

    /// 计算密码完整 SHA-1 的大写 hex（测试内构造响应体用）。
    fn sha1_hex_upper(password: &str) -> String {
        hex::encode_upper(Sha1::digest(password.as_bytes()))
    }

    /// 回环假服务器：顺序处理恰好 `expected_requests` 个 GET 请求，
    /// 记录收到的请求路径；每个请求响应同一状态行 + 响应体后关闭连接。
    /// 绝不触碰真实外网（绑定 127.0.0.1 随机端口）。
    struct MockServer {
        base_url: String,
        paths: Arc<Mutex<Vec<String>>>,
    }

    impl MockServer {
        /// `response_body` / `status_line`：对每个请求统一回包。
        fn start(status_line: &str, response_body: &str, expected_requests: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("回环端口绑定失败");
            let port = listener.local_addr().expect("获取回环地址失败").port();
            let paths = Arc::new(Mutex::new(Vec::new()));
            let paths_thread = Arc::clone(&paths);
            let status = status_line.to_owned();
            let body = response_body.to_owned();
            std::thread::spawn(move || {
                for _ in 0..expected_requests {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let request = read_request_head(&mut stream);
                    if let Some(path) = request_path(&request) {
                        paths_thread
                            .lock()
                            .expect("mock 路径锁损坏")
                            .push(path);
                    }
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            });
            MockServer {
                base_url: format!("http://127.0.0.1:{port}"),
                paths,
            }
        }
    }

    /// 读到 HTTP 请求头结束（GET 无 body）或对端关闭为止。
    fn read_request_head(stream: &mut TcpStream) -> String {
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    /// 解析请求行（`GET /range/AB123 HTTP/1.1`）中的路径。
    fn request_path(request: &str) -> Option<String> {
        request
            .lines()
            .next()
            .and_then(|request_line| request_line.split_whitespace().nth(1))
            .map(str::to_owned)
    }

    /// 测试条目（非回收站、有密码）。
    fn vault_item(id: &str, name: &str, password: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-1".into(),
            name: name.into(),
            username: "user@example.com".into(),
            password: SecretString::new(password),
            urls: vec!["https://example.com".into()],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::default(),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    /// ① 同前缀同后缀 → 命中。
    #[test]
    fn is_compromised_true_on_exact_suffix() {
        let suffix = sha1_hex_upper("123456")[5..].to_string();
        let server = MockServer::start(
            "200 OK",
            &format!("{suffix}:5\n00112233445566778899AABBCCDDEEFF00112:1\n"),
            1,
        );
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");
        assert!(client.is_compromised("123456").expect("查询失败"));
        // 明文密码 / 完整哈希绝不出现在请求路径。
        let paths = server.paths.lock().expect("mock 路径锁损坏");
        assert_eq!(paths.len(), 1, "恰好一次请求: {paths:?}");
        assert_eq!(paths[0], format!("/range/{}", &sha1_hex_upper("123456")[..5]));
        assert!(!paths[0].contains("123456"), "明文密码不得出现在路径: {paths:?}");
        assert!(!paths[0].contains(&sha1_hex_upper("123456")), "完整哈希不得出现在路径: {paths:?}");
    }

    /// ② 同前缀不同后缀 → 不命中（后缀本地比对，不是前缀命中）。
    #[test]
    fn is_compromised_false_when_suffix_absent() {
        // 响应里只放同库中**别的**后缀行（另一个密码的完整 SHA-1 后缀）。
        let other_suffix = &sha1_hex_upper("another-password-x")[5..];
        let server = MockServer::start("200 OK", &format!("{other_suffix}:9\n"), 1);
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");
        assert!(!client.is_compromised("123456").expect("查询失败"));
    }

    /// ③ 容错解析：空行 / BOM 行 / 小写后缀 / 非 `:count` 结尾行。
    #[test]
    fn parsing_tolerates_blank_bom_lowercase_and_garbage() {
        // 小写命中的后缀行 + 空行 + BOM 干扰行 + 无冒号行 + count 非数字行。
        let suffix = sha1_hex_upper("123456")[5..].to_string();
        let lower = suffix.to_ascii_lowercase();
        let bom_line = "\u{feff}00112233445566778899AABBCCDDEEFF00:1".to_owned();
        let body = format!("\r\n\r\n{lower}:5\r\n{bom_line}\r\nGARBAGE 没有 COLON\r\n{suffix}:not-a-count\r\n");
        let server = MockServer::start("200 OK", &body, 2);
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");
        // 命中来自小写行（解析时统一大写）。
        assert!(client.is_compromised("123456").expect("查询失败"));
        // 换一个响应只剩干扰行的库：count 非数字行被忽略 → 不命中。
        let server_junk =
            MockServer::start("200 OK", &format!("{suffix}:not-a-count\r\nNO_COLON\r\n"), 1);
        let client_junk =
            HibpClient::with_base_url(&server_junk.base_url).expect("构造 HIBP 客户端失败");
        assert!(!client_junk.is_compromised("123456").expect("查询失败"));
        // BOM 行是合法 `SUFFIX:count` 时应能命中（BOM 剥离）。
        let bom_hit = format!("\u{feff}{suffix}:3");
        let server_bom = MockServer::start("200 OK", &bom_hit, 1);
        let client_bom =
            HibpClient::with_base_url(&server_bom.base_url).expect("构造 HIBP 客户端失败");
        assert!(client_bom.is_compromised("123456").expect("查询失败"));
    }

    /// ④ 网络失败（连接被拒）→ CoreError::Io。
    #[test]
    fn network_failure_maps_to_io_error() {
        // 绑定后立即释放端口 → 连接必被拒绝。
        let listener = TcpListener::bind("127.0.0.1:0").expect("回环端口绑定失败");
        let port = listener.local_addr().expect("获取回环地址失败").port();
        drop(listener);
        let client =
            HibpClient::with_base_url(format!("http://127.0.0.1:{port}")).expect("构造客户端失败");
        let err = client.is_compromised("123456").unwrap_err();
        assert!(
            matches!(err, CoreError::Io(_)),
            "连接被拒应为 Io，实际: {err:?}"
        );
    }

    /// ⑤⑥ 前缀合并 + 路径断言：只发 5 位大写前缀、每前缀一次、排序无重复。
    #[test]
    fn compromised_item_ids_merges_prefixes_and_leaks_only_five_chars() {
        // a/b 同密码同前缀（合并成一次请求），c 另一前缀；
        // 回收站条目与空密码条目不参与（不产生请求）。
        let hex_a = sha1_hex_upper("123456");
        let hex_c = sha1_hex_upper("password123!");
        let body = format!(
            "{}:2\n{}:7\n01234567890123456789012345678901234:1\n",
            &hex_a[5..],
            &hex_c[5..]
        );
        let server = MockServer::start("200 OK", &body, 2);
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");

        let mut deleted = vault_item("trash", "回收站条目", "trash-password-42");
        deleted.deleted = true;
        let empty_pw = vault_item("empty", "空密码条目", "");
        let items = vec![
            vault_item("a", "共用密码 A", "123456"),
            vault_item("b", "共用密码 B", "123456"),
            vault_item("c", "另一前缀", "password123!"),
            deleted,
            empty_pw,
        ];
        let leaked = client
            .compromised_item_ids(&items)
            .expect("批量查询失败");

        // a/b 同前缀合并成一次请求 + c 一次 = 恰好两次（保序返回命中 ID）。
        assert_eq!(leaked, ["a", "b", "c"], "命中 ID 应为 a/b/c（保序）");

        let paths = server.paths.lock().expect("mock 路径锁损坏");
        let mut expected_paths: Vec<String> = [&hex_a[..5], &hex_c[..5]]
            .iter()
            .map(|prefix| format!("/range/{prefix}"))
            .collect();
        expected_paths.sort();
        assert_eq!(
            *paths, expected_paths,
            "应恰好按前缀排序各发一次请求: {paths:?}"
        );
        for path in paths.iter() {
            let prefix = path.strip_prefix("/range/").expect("路径应为 /range/{prefix}");
            assert_eq!(prefix.len(), 5, "只允许 5 位前缀: {path}");
            assert!(
                prefix.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
                "前缀应为大写 hex: {path}"
            );
            assert!(
                !prefix.contains(hex_a.as_str()) && !prefix.contains(hex_c.as_str()),
                "完整哈希不得出现在路径: {path}"
            );
        }
    }

    /// ⑦ mock 返回非 200 → CoreError::Other（带状态码）。
    #[test]
    fn non_success_status_is_other_error_with_code() {
        let server = MockServer::start("404 Not Found", "missing", 1);
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");
        let err = client.is_compromised("123456").unwrap_err();
        match err {
            CoreError::Other(message) => assert!(
                message.contains("404"),
                "错误信息应带状态码，实际: {message}"
            ),
            other => panic!("应为 Other，实际: {other:?}"),
        }
    }

    /// 空密码条目跳过 + 唯一前缀集合为空 → 零请求返回空列表；
    /// 回收站条目不参与在线检测。
    #[test]
    fn empty_and_deleted_items_issue_no_requests() {
        let server = MockServer::start("200 OK", "", 0);
        let client =
            HibpClient::with_base_url(&server.base_url).expect("构造 HIBP 客户端失败");

        let empty_pw = vault_item("e", "空密码条目", "");
        let mut deleted = vault_item("trash", "回收站条目", "123456");
        deleted.deleted = true;

        assert!(!client.is_compromised("").expect("空密码查询失败"), "空密码不命中");
        let leaked = client
            .compromised_item_ids(&[empty_pw, deleted])
            .expect("批量查询失败");
        assert!(leaked.is_empty(), "空前缀集合应返回空: {leaked:?}");
        assert!(
            server.paths.lock().expect("mock 路径锁损坏").is_empty(),
            "不应发出任何请求"
        );
    }

    /// 前缀切分与 watchtower::sha1_prefix 语义一致（前 5 位大写 hex）。
    #[test]
    fn sha1_parts_matches_watchtower_prefix() {
        for password in ["abc", "123456", "", "中文密码", "p@55w0rd!"] {
            let (prefix, suffix) = sha1_parts(password);
            assert_eq!(prefix, sha1_prefix(password), "前缀应与 sha1_prefix 一致");
            assert_eq!(prefix.len() + suffix.len(), 40);
            assert_eq!(format!("{prefix}{suffix}"), sha1_hex_upper(password));
        }
    }
}