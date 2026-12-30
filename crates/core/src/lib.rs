//! # KeyVault 核心（`keyvault-core`）
//!
//! 纯 Rust 密码管理核心：与 CPUI 桌面 UI **严格解耦**，零 UI 依赖，100% 可单测。
//! 底层能力全部复用 crates.io 成熟开源库（1+2 Clean-Room 方案）：
//!
//! | 能力 | 使用的成熟库 |
//! |---|---|
//! | Argon2id KDF | `argon2 0.6` |
//! | XChaCha20-Poly1305 AEAD | `chacha20poly1305 0.11` |
//! | 常量时间比较 | `constant_time_eq 0.4` |
//! | TOTP/HOTP + otpauth URI | `totp-rs 6.0`（feature `otpauth`） |
//! | KeePass .kdbx 导入 | `keepass 0.18.9`（feature `totp`/`serialization`/`save_kdbx4`） |
//! | 密码强度评估 | `zxcvbn 3.1.2` |
//! | SSH 密钥（OpenSSH 格式） | `ssh-key 0.7.1` |
//! | 密码/PIN 生成 | `passwords 3.1.19` |
//! | 助记词词表 | `diceware-wordlists 1.2.3`（EFF wordlist） |
//! | URL 解析 | `url 2.5.9` |
//! | URL 匹配 Regex 模式 | `regex 1.13`（Wave 4） |
//! | HIBP SHA-1 前缀 | `sha1 0.11` |
//! | Bitwarden 云端同步 HTTP | `reqwest 0.12`（rustls，零 native-tls） |
//! | Bitwarden 密钥派生 | `pbkdf2 0.13` · `hkdf 0.13` · `hmac 0.13` · `argon2 0.6` |
//! | Bitwarden 对称加密 | `aes 0.9` + `cbc 0.2`（AES-256-CBC + HMAC-SHA256） |
//! | Bitwarden 非对称包装 | `rsa 0.10`（RSA-2048-OAEP-SHA1，组织密钥 / Send key） |
//! | Base32 | `data-encoding 2.11` |
//! | CSV 导出 | `csv 1.4` |
//!
//! ---
//!
//! ## 模块 API 冻结契约（子模块实现者请勿更改签名）
//!
//! ### `error`
//! `pub enum CoreError`（thiserror）：`Crypto(String)` / `Format(String)` / `BadPassword` /
//! `Io(std::io::Error)` / `Json(serde_json::Error)` / `TomlDe` / `TomlSer` /
//! `Kdbx(keepass::DatabaseOpenError)` / `Totp(String)` / `Ssh(ssh_key::Error)` /
//! `Unsupported(String)` / `Other(String)`。
//!
//! ### `crypto`
//! ```ignore
//! pub const ARGON2_DEFAULT: KdfParams;                       // m_kib 65536, t 3, p 4
//! pub fn derive_key(password: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; 32], CoreError>;
//! pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8>;   // nonce(24) || ct+tag
//! pub fn open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, CoreError>;
//! pub fn random_salt() -> [u8; 16];
//! pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool;
//! ```
//!
//! ### `store`（本地加密保险库，原子写 + 备份轮换）
//! ```ignore
//! pub const FILE_MAGIC: [u8; 4];                             // b"KVLT"
//! pub const FILE_VERSION: u32;                               // 1
//! pub struct VaultFile { pub path: PathBuf, pub salt: [u8; 16], pub kdf: KdfParams,
//!                        pub nonce: [u8; 24], pub ciphertext: Vec<u8> } // 密文驻留
//! pub fn create(path: &Path, password: &str, vault: &Vault) -> Result<VaultFile, CoreError>;
//! pub fn open(path: &Path) -> Result<VaultFile, CoreError>;
//! pub fn vault_default_path() -> PathBuf;                   // $XDG_DATA_HOME/keyvault/vault.kvlt
//! impl VaultFile {
//!     pub fn unlock(&self, password: &str) -> Result<Vault, CoreError>;
//!     pub fn relock(&self, vault: &Vault, password: &str) -> Result<(), CoreError>; // 重新加密+原子写+轮换
//!     pub fn rotate_backups(&self) -> Result<usize, CoreError>;
//! }
//! ```
//! 文件头（小端）：`magic[4] | version u32 | m_kib u32 | t_cost u32 | p_cost u32 | salt[16] | nonce[24] | ciphertext`。
//! 原子写：先写 `<file>.tmp` 再 `rename`；备份轮换：`<file>.1.bak`…`<file>.3.bak` 顺移，最多 3 份。
//!
//! ### `totp`
//! ```ignore
//! pub fn code(config: &TotpConfig, unix_time: u64) -> String;            // 底层 totp-rs
//! pub fn remaining_secs(config: &TotpConfig, unix_time: u64) -> u32;
//! pub fn parse_otpauth(url: &str) -> Result<TotpConfig, CoreError>;
//! pub fn to_otpauth_url(config: &TotpConfig) -> String;
//! pub fn gen_secret() -> SecretString;                                    // 随机 Base32 密钥
//! ```
//!
//! ### `generator`
//! ```ignore
//! pub struct PasswordOptions { pub length: usize, pub upper: bool, pub lower: bool,
//!     pub digits: bool, pub symbols: bool, pub exclude_ambiguous: bool }  // Default: 20, true×5
//! pub fn generate_password(opts: &PasswordOptions) -> Result<String, CoreError>;  // 底层 passwords crate
//! pub fn password_entropy_bits(opts: &PasswordOptions) -> f64;           // len * log2(pool)
//! pub fn generate_passphrase(words: usize, sep: &str, capitalize: bool) -> String; // EFF wordlist
//! pub fn passphrase_entropy_bits(words: usize) -> f64;
//! pub fn generate_pin(length: usize, no_repeats: bool) -> Result<String, CoreError>;
//! pub fn generate_ed25519_keypair(comment: &str) -> Result<SshKeyPair, CoreError>;  // 底层 ssh-key crate
//! pub struct SshKeyPair { pub public_key: String, pub private_key: String,
//!     pub fingerprint: String, pub key_type: &'static str }              // fingerprint: SHA256:xxx
//! pub fn alias_email(user: &str, domain: &str, tag: &str) -> String;      // user+tag@domain
//! pub fn entropy_label(bits: f64) -> (&'static str, u8);                 // ("极佳",4) 等 5 档
//! pub fn zxcvbn_score(password: &str) -> u8;                             // 0..=4，0 最弱（底层 zxcvbn）
//! ```
//!
//! ### `watchtower`（安全体检引擎，弱密码用 zxcvbn）
//! ```ignore
//! pub enum Check { WeakPassword, DuplicatePassword, MissingTfa, InsecureUrl,
//!                  ExpiringSoon, DuplicateItem, Incomplete, Compromised }
//! pub struct WatchtowerOptions { pub weak_score_max: u8,            // zxcvbn score <= 该值 → 弱 (默认 2)
//!     pub expiring_days: u64,
//!     pub compromised_prefixes: HashSet<String>,   // HIBP SHA-1 前缀 5 位（离线前缀模式，保留）
//!     pub compromised_items: HashSet<String> }     // 在线 HIBP k-Anonymity 命中的条目 ID 集（Wave 1）
//! pub struct WatchtowerFinding { pub check: Check, pub item_id: String, pub detail: String }
//! pub struct WatchtowerReport { pub findings: Vec<WatchtowerFinding>, pub score: u32 } // 0..=100
//! impl Check { pub fn label(self) -> &'static str }   // 中文标签（8 类：弱密码/重复密码/未开2FA…）
//! impl WatchtowerReport {
//!     pub fn count(&self, check: Check) -> usize;             // 该类发现条数
//!     pub fn affected_ids(&self, check: Check) -> Vec<String>; // 该类受影响条目 ID
//! }
//! pub fn scan(items: &[VaultItem], opts: &WatchtowerOptions) -> WatchtowerReport;
//! // Check::Compromised 判定（Wave 1 双轨）：item.id ∈ compromised_items（在线命中，
//! // `hibp::compromised_item_ids` 回写）|| sha1_prefix(password) ∈ compromised_prefixes（离线）。
//! pub fn sha1_prefix(password: &str) -> String;                          // 前 5 位 hex 大写
//! ```
//!
//! ### `search`
//! ```ignore
//! pub struct SearchFilter { pub query: String, pub kind: Option<ItemKindTag>, pub favorites_only: bool,
//!     pub show_trash: bool, pub folder: Option<String>, pub tag: Option<String>,
//!     pub account: Option<String> }
//! pub fn matches(item: &VaultItem, filter: &SearchFilter) -> bool;
//! pub fn filter_items(items: &[VaultItem], filter: &SearchFilter) -> Vec<&VaultItem>; // 含相关性排序
//! ```
//!
//! ### `config`（TOML 应用配置）
//! ```ignore
//! pub struct Hotkeys { pub show_app: String, pub quick_search: String }  // "ctrl-alt-k" 等
//! pub struct ExternalTools { pub git_ssh_path: String, pub browser_path: String }
//! pub struct AppConfig { pub theme: ThemeMode, pub accent: u32, pub compact: bool,
//!     pub auto_lock_minutes: u32, pub clipboard_clear_secs: u32, pub close_to_tray: bool,
//!     pub hotkeys: Hotkeys, pub tools: ExternalTools }
//! pub enum ThemeMode { System, Light, Dark }
//! pub fn config_default_path() -> PathBuf;     // $XDG_CONFIG_HOME/keyvault/config.toml
//! pub fn load(path: &Path) -> AppConfig;      // 读取失败/缺字段 → 默认值
//! pub fn save(cfg: &AppConfig, path: &Path) -> Result<(), CoreError>;
//! pub fn normalize_hotkey(raw: &str) -> Option<String>;  // 归一化为 ctrl/alt/shift/super 连字符串
//! ```
//!
//! ### `export`（JSON/CSV 导入导出 + 加密备份）
//! ```ignore
//! pub fn export_json(vault: &Vault) -> Result<String, CoreError>;
//! pub fn export_csv_logins(items: &[VaultItem]) -> Result<String, CoreError>;
//! pub fn export_encrypted_backup(vault: &Vault, password: &str) -> Result<String, CoreError>; // KVBAK1
//! pub fn import_backup(data: &str, password: &str) -> Result<Vault, CoreError>;
//! pub fn import_json(text: &str) -> Result<Vault, CoreError>;
//! ```
//!
//! ### `kdbx`（KeePass 双向读写，底层 `keepass 0.18.9`，`save_kdbx4`）
//! ```ignore
//! pub fn import_kdbx(path: &Path, password: Option<&str>) -> Result<(String, Vec<VaultItem>), CoreError>;
//! // 返回 (账户标签即文件名, 条目列表)；密码错误 → CoreError::BadPassword / DatabaseOpenError
//!
//! // ---- Wave 1 写回（kdbx/export.rs）----
//! pub fn export_kdbx(path: &Path, password: &str, vault: &Vault, account_id: &str) -> Result<(), CoreError>;
//! // 新建 .kdbx4：该账户全部条目 → keepass Database（folder 分组树 = Vault folders；
//! // title/username/password/URL/TOTP otpauth URI/notes/tags/自定义字段全量映射；
//! // 每条目打隐藏自定义字段 kv:id = VaultItem.id 作回写锚点；deleted 条目 → recycle bin）
//! pub fn write_back_kdbx(path: &Path, password: &str, vault: &Vault, account_id: &str) -> Result<(), CoreError>;
//! // 已有 .kdbx 回写：打开现有库 → 按 kv:id 锚点 diff（更新变更字段 / 新增条目 /
//! // 本地已删条目移入回收站组）→ save；文件不存在 → Io；口令不匹配 → Kdbx。
//! // 测试：tempfile 下 export → import 往返一致（中文/TOTP/标签/备注）；修改后
//! // write_back → 再 import 校验变更生效。
//! ```
//!
//! ### `bitwarden`（Bitwarden/Vaultwarden 真实同步客户端，Wave 1）
//!
//! 协议事实以公开的 Bitwarden 加密规范为准（严格 Clean-Room）；
//! 全部加密原语由 RustCrypto 成熟库组装（pbkdf2/hkdf/hmac/aes/cbc/argon2/rsa），
//! 严禁手写算法本体。`HttpTransport` 的 `prelogin_url` 修正为官方 API 路径
//! `POST {base}/api/accounts/prelogin`。
//!
//! ```ignore
//! // ===== enc（EncString 解封 / 密钥派生） =====
//! pub enum EncString {                                   // 协议密文（"2.iv|ct|mac" 字符串承载）
//!     Aes256CbcB64 { iv: [u8; 16], data: Vec<u8> },               // 0.iv|ct          （旧形态）
//!     Aes256CbcHmacSha256B64 { iv: [u8; 16], data: Vec<u8>, mac: [u8; 32] }, // 2.iv|ct|mac
//!     Rsa2048OaepSha1B64 { data: Vec<u8> },                       // 4.data           （RSA 包装）
//! }
//! impl EncString {
//!     pub fn parse(s: &str) -> Result<Self, CoreError>;  // 格式非法 → Format
//!     pub fn to_ciphertext(&self) -> String;            // "2.<b64(iv)>|<b64(data)>|<b64(mac)>" 往返
//!     pub fn enc_type(&self) -> u8;                     // 0 / 2 / 4
//! }
//! pub struct UserKey;   // enc_key 32B + mac_key 32B，ZeroizeOnDrop
//! impl UserKey {
//!     pub fn decrypt(&self, enc: &EncString) -> Result<Vec<u8>, CoreError>;
//!     // 2.: 常量时间验 mac_key(iv||data) → AES-256-CBC-PKCS7 解密；4. → Crypto（需 RSA，走 enc 模块函数）
//!     pub fn decrypt_str(&self, enc: &EncString) -> Result<String, CoreError>;
//!     pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncString, CoreError>;    // 随机 IV → 2. 形态
//!     pub fn encrypt_str(&self, plaintext: &str) -> Result<EncString, CoreError>;
//! }
//! pub struct MasterKey;  // 32B，ZeroizeOnDrop
//! impl MasterKey {
//!     pub fn derive(email: &str, password: &str, kdf: &PreloginResponse) -> Result<Self, CoreError>;
//!     // PBKDF2-SHA256(password, salt=email.trim().to_lowercase(), iterations)（< 10 万轮 → Crypto 拒绝）；
//!     // Argon2id(t=iterations, m=memory KiB, p=parallelism, salt=email 小写, 32B 输出)
//!     pub fn stretch(&self) -> UserKey;
//!     // HKDF-Expand-SHA256：info=b"enc"→32B enc_key，info=b"mac"→32B mac_key（无 Extract 步骤）
//!     pub fn auth_hash_b64(&self, password: &str) -> String;
//!     // PBKDF2-SHA256(master, password, 1 轮) → Base64（登录 `password` 字段）
//!     pub fn decrypt_user_key(&self, protected: &EncString) -> Result<UserKey, CoreError>;
//!     // 2.: stretch 后解密（验 mac）；明文 64B = enc(32)||mac(32)；0.: 旧形态 master 直接 CBC
//! }
//! pub fn parse_private_key(der: &[u8]) -> Result<rsa::RsaPrivateKey, CoreError>;       // PKCS#8/#1 DER
//! pub fn rsa_private_decrypt(priv_key: &rsa::RsaPrivateKey, enc: &EncString) -> Result<Vec<u8>, CoreError>;
//! // 4. → RSA-2048-OAEP-SHA1（组织密钥解包 / Send key 解包）
//! pub fn rsa_public_wrap(pub_key: &rsa::RsaPublicKey, data: &[u8]) -> Result<EncString, CoreError>;
//! // → 4. 形态（Send key 上传包装）
//! ```
//!
//! ```ignore
//! // ===== client（reqwest blocking HTTP 层） =====
//! pub struct TwoFactorPrompt { pub provider: TwoFactorProvider, pub email_hint: Option<String> }
//! pub enum TwoFactorProvider { Authenticator = 0, Email = 1 }    // 官方 API 数值
//! pub trait TwoFactorCallback {
//!     fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, CoreError>;  // 返回验证码
//! }
//! pub struct LoginSecrets {
//!     pub access_token: String, pub refresh_token: Option<String>,
//!     pub protected_key: EncString,                   // token 响应 `Key`（2. 形态）
//!     pub protected_private_key: Option<EncString>,   // `PrivateKey`（2. 形态，user key 解出 RSA DER）
//! }
//! pub struct BitwardenClient;  // reqwest::blocking::Client + HttpTransport + 会话态
//! impl BitwardenClient {
//!     pub fn new(base_url: impl Into<String>) -> Result<Self, CoreError>;  // base 可指 http://127.0.0.1:port（mock 回环）
//!     pub fn prelogin(&self, email: &str) -> Result<PreloginResponse, CoreError>;
//!     // POST /api/accounts/prelogin {email}（Bearer 不需要）
//!     pub fn login_with_password(&mut self, email: &str, password: &str,
//!         kdf: &PreloginResponse, two_factor: Option<&dyn TwoFactorCallback>)
//!         -> Result<LoginSecrets, CoreError>;
//!     // ① MasterKey::derive → auth_hash_b64 → POST /identity/connect/token
//!     //    form: grant_type=password / username=email / password=auth_hash_b64
//!     //    / scope="api offline_access" / client_id="cli"（公共客户端，无 secret）
//!     // 2FA：响应 400 且含 TwoFactorProviders → 回调取码 → 重试附 twoFactorToken
//!     //    + twoFactorProvider（数值 0/1）；验证码错误 → CoreError::Other
//!     // ② MasterKey::decrypt_user_key 解出 UserKey 存会话；protected_private_key
//!     //    用 user key 解出 → parse_private_key 存会话
//!     pub fn sync(&mut self) -> Result<DecryptedSync, CoreError>;
//!     // GET /api/sync（Bearer access_token）→ 解析（parse_sync_response）→ 组织密钥
//!     // 解包（4. → rsa_private_decrypt → 组织 UserKey）→ 逐 cipher / folder 解密
//!     // → DecryptedSync。解密失败的单条目：静默跳过并计数（不让一条脏数据毁掉同步）。
//!     pub fn create_cipher(&self, item: &VaultItem) -> Result<String, CoreError>;
//!     // POST /api/ciphers（name/login.username/login.password/login.uris[0].uri/
//!     // login.totp/notes/favorite/folderId/type 全部 EncString 加密）→ 返回 cipher UUID
//!     pub fn update_cipher(&self, cipher_id: &str, item: &VaultItem) -> Result<(), CoreError>;
//!     // PUT /api/ciphers/{id}（同一载荷结构 + revisionDate 回读）
//!     pub fn trash_cipher(&self, cipher_id: &str) -> Result<(), CoreError>;
//!     // PUT /api/ciphers/{id}/delete（Wave10 审查修复 P0-4：官方软删除端点）
//! }
//! ```
//!
//! ```ignore
//! // ===== sync（合并与冲突解决） =====
//! pub struct DecryptedSync {
//!     pub profile_id: String,             // sync.profile.id（账户 id 之外的云端用户 UUID）
//!     pub folders: Vec<Folder>,           // Bitwarden folders → Vault folders（id 原样保留）
//!     pub items: Vec<VaultItem>,          // 解密后条目（id = Vault::new_uuid()；deleted 透传）
//!     pub mappings: Vec<CipherMapping>,   // 与 items 同下标一一对应
//! }
//! pub struct ApplyReport { pub added: usize, pub updated: usize, pub conflicted: usize,
//!     pub trashed: usize, pub unchanged: usize, pub conflicts: Vec<ConflictPair> }
//! // conflicts：真冲突（本地脏 且 远端 revisionDate 更新）的完整双方快照，UI 冲突弹窗消费
//! pub struct ConflictPair { pub local: VaultItem, pub remote: VaultItem,
//!     pub mapping: CipherMapping, pub remote_revision: DateTime<Utc> }
//! // 冲突三分支解决（纯逻辑，UI「保留本地 / 采用远端 / 保留两者」按钮直接调用）：
//! pub fn resolve_conflict_keep_local(vault: &Vault, item_id: &str) -> bool;
//! //   保留本地：dirty 保持 true（下次同步推送覆盖远端）；返回是否存在映射
//! pub fn resolve_conflict_take_remote(vault: &mut Vault, pair: &ConflictPair) -> bool;
//! //   采用远端：本地字段 ← remote 覆盖（保留 id/created_at/account_id），
//! //   mapping.revision_date = remote_revision、dirty = false
//! pub fn resolve_conflict_keep_both(vault: &mut Vault, pair: &ConflictPair) -> Option<String>;
//! //   保留两者：原条目按 take_remote 采用远端 + pair.local 另存新条目
//! //   （name + "(本地冲突副本)"、新 UUID、account_id 同、无映射）；返回新副本 id
//! pub fn apply_sync(vault: &mut Vault, account_id: &str, remote: &DecryptedSync) -> ApplyReport;
//! // 合并（对远端每条 cipher，按 vault.sync_state.mappings 匹配本地条目 ID）：
//! // - 无映射 → 新增本地条目 + 建映射（added）
//! // - 有映射：
//! //   · 远端 revisionDate 更新 且 本地非脏 → 覆盖本地字段（保留本地 ID/created_at）
//! //     + 更新映射 revisionDate（updated）
//! //   · 本地脏 且 远端也更新 → 冲突：保本地、映射不更新（conflicted，上层决定是否推送）
//! //   · 本地脏 且 远端未变 → 不变（unchanged）
//! //   · 远端 deleted → 本地条目置 deleted（trashed）
//! // - folders：远端文件夹按 id 全量替换该账户文件夹（其他账户文件夹不动）
//! pub fn mark_dirty(vault: &mut Vault, item_id: &str);   // 映射 dirty = true（本地编辑保存时调用）
//! pub fn dirty_items(vault: &Vault, account_id: &str) -> Vec<VaultItem>;  // 待推送脏条目
//! pub fn set_mapping(vault: &mut Vault, item_id: &str, cipher_id: &str, revision_date: DateTime<Utc>);
//! // 测试（bitwarden 模块内，TcpListener 假服务器，全流程绝不依赖真实外网）：
//! // prelogin → token（PBKDF2/Argon2id 两形态）→ sync → 解密 → apply_sync 合并
//! // → create/update/trash 写回 → 冲突（本地脏 + 远端更新）与 2FA（回调注入固定码）
//! // 全部覆盖；官方测试向量（见 `enc` 模块文档）校验 auth_hash / KDF。
//! ```
//!
//! ### `hibp`（HIBP k-Anonymity 在线泄露检测，Wave 1）
//! ```ignore
//! pub const DEFAULT_HIBP_BASE: &str;    // "https://api.pwnedpasswords.com"
//! pub struct HibpClient;                // reqwest::blocking::Client + base_url
//! impl HibpClient {
//!     pub fn new() -> Result<Self, CoreError>;                                  // 官方端点
//!     pub fn with_base_url(base: impl Into<String>) -> Result<Self, CoreError>; // mock 回环测试注入
//!     pub fn is_compromised(&self, password: &str) -> Result<bool, CoreError>;
//!     pub fn compromised_item_ids(&self, items: &[VaultItem]) -> Result<Vec<String>, CoreError>;
//!     // 非回收站条目 → 命中条目 ID 列表（回写 wt 上层 compromised_items）
//! }
//! // 隐私铁律（测试逐条断言，实现不得越界）：
//! // 1. 全部密码取 SHA-1 hex 大写 → 唯一前 5 位前缀集合；
//! // 2. 每个唯一前缀仅发一次 GET {base}/range/{前 5 位}；
//! // 3. 响应逐行解析 "SUFFIX:count"（35 位后缀，容错空行/BOM/小写）；
//! // 4. 本地以完整 SHA-1 的后 35 位比对命中；
//! // 5. 明文密码与完整 40 位哈希绝不出现在任何请求 URL / body；
//! // 6. 网络失败 → CoreError::Io（上层降级提示，不重试合并部分结果）。
//! ```
//!
//! ### `sends`（Bitwarden Sends 真实 API，Wave 1；依托 `bitwarden` 客户端）
//! ```ignore
//! pub struct SendLink { pub url: String }
//! pub fn share_link(web_vault_base: &str, access_id: &str, send_key: &[u8]) -> String;
//! // {base}/#/send/{accessId}/{b64url_no_pad(send_key 64B)}
//! pub fn create_remote_send(client: &mut BitwardenClient, draft: &SendItem) -> Result<SendLink, CoreError>;
//! // Text Send：随机 64B send key → name/notes/text/password 以 send key 加密（2. 形态）
//! // → send key 以用户 RSA 公钥 OAEP-SHA1 包装（4. 形态）→ POST /api/sends → 回读 accessId
//! pub fn list_remote_sends(client: &BitwardenClient) -> Result<Vec<SendItem>, CoreError>; // GET /api/sends 解密
//! pub fn delete_remote_send(client: &BitwardenClient, send_id: &str) -> Result<(), CoreError>;
//! // DELETE /api/sends/{id}
//! // 无 Bitwarden 会话：所有函数返回 CoreError::Other("未登录 Bitwarden 账户")，
//! // UI 层据此优雅回退本地草稿模式（不崩溃、不报网络错误）。
//! ```
//!
//! ## 测试纪律
//!
//! 所有持久化测试必须使用 `tempfile` 隔离目录；密码学/存储测试覆盖加解密往返、
//! 错误密码拒绝、原子保存与重新打开；TOTP 用 RFC 6238 Appendix B 官方测试向量。
//! ### `attachments`（加密附件独立存储，Wave 3）
//! ```ignore
//! pub const ATTACHMENTS_DIR_NAME: &str;   // ".kvlt.attachments"
//! pub const PREVIEW_MAX_BYTES: u64;       // 256 * 1024（文本预览上限）
//! pub fn attachments_dir(vault_path: &Path) -> PathBuf;
//! // vault 文件同级 `<vault>.kvlt.attachments/`（与库文件同基名，自动建目录）。
//! pub fn upload(vault_path: &Path, key: &[u8; 32], item_id: &str, name: &str,
//!     mime: &str, data: &[u8]) -> Result<AttachmentMeta, CoreError>;
//! // 随机 UUID 文件名 → `crypto::seal`（XChaCha20-Poly1305）加密写盘 → 元数据
//! // （id=UUID、size_bytes=原文长度）；密钥由调用方经 `crypto::derive_key`
//! // （主密码 + vault 文件 salt/kdf）派生，与库文件同源。
//! pub fn read(vault_path: &Path, key: &[u8; 32], meta: &AttachmentMeta)
//!     -> Result<Vec<u8>, CoreError>;       // 解密读取（AEAD 校验失败 → Crypto）
//! pub fn delete(vault_path: &Path, meta: &AttachmentMeta) -> Result<(), CoreError>;
//! // 删除密文文件（幂等：不存在 → Ok）；文件名只允许本目录内 UUID 基名（拒绝穿越）。
//! pub fn read_preview(vault_path: &Path, key: &[u8; 32], meta: &AttachmentMeta)
//!     -> Result<Option<String>, CoreError>;
//! // ≤ PREVIEW_MAX_BYTES 且 UTF-8 合法 → Some(text)；超限或二进制 → None（不报错）。
//! pub fn sha256_hex(data: &[u8]) -> String; // 校验哈希（测试与 UI 展示用）。
//! ```
//! 注意：主密码变更后附件密钥随之失效（与库文件同派生源），v1 已知边界。
//!
//! ### `yubikey`（Challenge-Response 统一 trait，Wave 3）
//! ```ignore
//! pub trait ChallengeResponse: Send + Sync {
//!     /// HMAC-SHA1 challenge-response（YubiKey slot 标准）：challenge 任意长
//!     /// → 20 字节响应（错误含设备不可用）。
//!     fn respond(&self, challenge: &[u8]) -> Result<[u8; 20], CoreError>;
//!     /// 设备是否在场（默认 false；UI 状态显示用）。
//!     fn present(&self) -> bool { false }
//! }
//! pub struct MockChallengeResponse;   // 确定性 mock：固定密钥的 HMAC-SHA1（hmac 0.13 + sha1 0.11）
//! impl ChallengeResponse for MockChallengeResponse;
//! pub fn yubikey_credential_bytes(cr: &dyn ChallengeResponse, challenge: &[u8])
//!     -> Result<Vec<u8>, CoreError>;  // respond 原样转 Vec（keepass 组合边界）。
//! ```
//! 决策：keepass 0.18.9 的 `challenge_response` feature 会经 nusb 把 USB 栈编进
//! 全部 core 二进制，Wave 3 只交付 trait + mock 不接线 import——保持 feature 关闭
//! （见根 Cargo.toml NOTE）；真硬件适配后续波次实现本 trait 即可。
//!
//! ### `passkeys`（WebAuthn 软件凭据，Wave 3）
//! ```ignore
//! pub enum PasskeyAlg { Es256, EdDsa }      // COSE alg -7 / -8
//! pub struct PasskeyCredential {            // serde 序列化（后续可入 vault 持久化）
//!     pub id: String,                       // credential id（UUID）
//!     pub rp_id: String,                    // RP ID（注册域名）
//!     pub user_name: String, pub user_display_name: String,
//!     pub user_id: Vec<u8>,                 // user handle
//!     pub alg: PasskeyAlg,
//!     pub private_key: SecretString,        // PKCS8/seed 的字符串承载（Zeroize）
//!     pub cose_public_key: Vec<u8>,         // COSE CBOR 公钥（ciborium 编码）
//!     pub sign_count: u32, pub created_at: DateTime<Utc>,
//! }
//! pub fn generate(alg: PasskeyAlg, rp_id: &str, user_name: &str,
//!     user_display_name: &str, user_id: Vec<u8>) -> Result<PasskeyCredential, CoreError>;
//! pub fn rp_id_matches(rp_id: &str, origin: &str) -> bool;
//! // WebAuthn 有效 RP ID 规则：origin 的 host 等于 rp_id，或以 "."+rp_id 结尾
//! // （可注册后缀）；解析失败 → false。
//! pub fn authenticator_data(rp_id: &str, sign_count: u32,
//!     attested: Option<(&[u8], &[u8])>) -> Vec<u8>;
//! // rpIdHash(32=sha256) || flags(1: UP=0x01；注册含 AT=0x40；认证 UV=0x04)
//! // || signCount(4 BE)；attested=Some((credential_id, cose_pubkey)) 时追加
//! // aaguid(16 全零) || len(2 BE) || credential_id || cose_public_key。
//! pub fn sign_assertion(cred: &PasskeyCredential, authenticator_data: &[u8],
//!     client_data_json: &str) -> Result<Vec<u8>, CoreError>;
//! // 签名 authenticator_data || sha256(client_data_json)：ES256 → P-256 ECDSA
//! // DER；EdDSA → Ed25519 64 字节裸签名。私钥从 SecretString 解析（损坏 → Crypto）。
//! pub fn cose_key_bytes(alg: PasskeyAlg, public: &[u8]) -> Result<Vec<u8>, CoreError>;
//! // COSE Key CBOR：Es256 {1:2,3:-7,-1:1,-2:x,-3:y}；EdDsa {1:1,3:-8,-1:6,-2:pk}。
//! ```

//! ### `url_match`（条目级 URL 匹配模式 / 黑名单 / 覆盖改写，Wave 4）
//!
//! 匹配模式经条目**自定义字段**承载（模型零改动）：label ==
//! [`url_match::MODE_FIELD`]（`"url-match-mode"`）的字段 value 存模式名；
//! 缺省 / 未知值 → `BaseDomain`。
//! ```ignore
//! pub enum MatchMode { BaseDomain, Host, Exact, StartsWith, Regex, Never }
//! impl MatchMode {
//!     pub fn parse(s: &str) -> Option<Self>;   // "base-domain"/"host"/"exact"/
//!                                             // "starts-with"/"regex"/"never"（大小写不敏感）
//!     pub fn label(self) -> &'static str;      // 中文名（设置 / 详情显示用）
//!     pub fn as_str(self) -> &'static str;     // 持久化名（= parse 输入）
//! }
//! pub const MODE_FIELD: &str = "url-match-mode";
//! pub fn item_match_mode(item: &VaultItem) -> MatchMode;   // 读自定义字段，缺省 BaseDomain
//! pub fn matches_with_mode(mode: MatchMode, item_url: &str, page_url: &str) -> bool;
//! // BaseDomain：与 browser-bridge matcher.rs 现行语义完全一致（scheme http/https 等价、
//! //   host 相等或页面是条目子域、端口双方未显式视为相等 / 其余按缺省对齐、路径查询忽略、
//! //   任一解析失败 → false）；
//! // Host：仅 host 完全相等（大小写不敏感），scheme/端口/路径全忽略；解析失败 → false；
//! // Exact：字符串 trim 后完全相等（不做 URL 归一）；
//! // StartsWith：page_url 字符串以 item_url 为前缀（区分大小写）；
//! // Regex：item_url 作为正则（regex crate），Regex::new 失败 → false，成功 → is_match(page_url)；
//! // Never：恒 false。
//! pub fn is_blocked(blocked: &[String], url: &str) -> bool;
//! // 黑名单判定：pattern == url → true；pattern 可解析为 URL → 取 host，页面 host 相等
//! // 或以 ".{pattern host}" 结尾 → true；pattern 非法 URL → 按裸 host 串比较（相等或
//! // ".{pattern}" 后缀）；全部未命中 → false。空 url / 空列表恒 false。
//! pub fn apply_override(template: &str, url: &url::Url) -> String;
//! // 模板占位：{url} 完整串 / {scheme} / {host} / {port}（无显式端口 → 已知缺省端口数字）/
//! // {path}（以 / 开头，空 → "/"）/ {query}（含 ? 前缀，空 → ""）；未知占位原样保留。
//! pub fn resolve_override(overrides: &[config::UrlOverride], url: &str) -> Option<String>;
//! // 逐条用 BaseDomain 语义匹配 pattern，首个命中者套用其 template；无命中 → None。
//! ```
//!
//! ### `placeholders`（安全占位符展开，Wave 4）
//! ```ignore
//! pub const MAX_DEPTH: usize = 4;
//! pub fn expand(template: &str, item: &VaultItem, vault: &Vault, unix_time: u64)
//!     -> Result<String, CoreError>;
//! // {USERNAME}/{PASSWORD}/{URL}/{NOTES} → 本条目对应字段（URL 取 primary_url，无 → 空串）；
//! // {TOTP} → totp::code(item.totp, unix_time)；无 TOTP 配置 → Err(Format)。
//! // {REF:<item_id>:<field>}：field ∈ username|password|url|totp|notes；目标条目不存在 →
//! //   Err(Format)；目标字段值继续递归展开（同规则），嵌套深度 > MAX_DEPTH 或自引用 →
//! //   Err(Format("占位符引用深度超上限"))。未知占位符原样保留；无占位符原样返回。
//! ```
//!
//! ### `email_relay`（邮箱别名转发适配器，Wave 4）
//! ```ignore
//! pub enum RelayProvider { SimpleLogin, AddyIo, FirefoxRelay, DuckDuckGo }
//! impl RelayProvider {
//!     pub fn parse(s: &str) -> Option<Self>;  // "simplelogin"/"addy"/"firefox"/"duck"
//!     pub fn label(self) -> &'static str;     // 中文名
//! }
//! pub fn default_base_url(provider: RelayProvider) -> &'static str;
//! // https://app.simplelogin.io / https://app.addy.io /
//! // https://relay.firefox.com / https://quack.duckduckgo.com
//! pub struct RelayConfig { pub provider: RelayProvider, pub base_url: String,
//!     pub api_key: SecretString, pub timeout_secs: u64 }
//! pub fn create_alias(cfg: &RelayConfig, label: Option<&str>) -> Result<String, CoreError>;
//! // base_url 空 → default_base_url；reqwest blocking + timeout；四家请求 / 响应形态：
//! //   SimpleLogin  POST {base}/api/alias/new          Bearer；body {"note":label?}；resp {"alias"}
//! //   Addy.io      POST {base}/api/v1/aliases         Bearer；body {"description":label?}；resp {"data":{"email"}}
//! //   Firefox      POST {base}/api/v1/relayaddresses  Bearer；body {"enabled":true,"description":label?}；
//! //                                                             resp {"full_address"}（回退 "address"）
//! //   DuckDuckGo   POST {base}/email/addresses        Bearer；body {}；resp {"address"}
//! // 非 2xx → Err(Format 含状态码)；网络 / 解析失败 → Err(Other)。
//! // 单测：本地 TcpListener mock HTTP（手写请求行 / 头 / 体断言 + 响应）。
//! ```
//!
//! ### `search_query`（高级搜索字段限定语法，Wave 4）
//! ```ignore
//! pub struct ParsedQuery { /* keywords + 各维度限定值（Vec<String>，AND 语义） */ }
//! pub fn parse(query: &str) -> ParsedQuery;
//! // 限定词（前缀大小写不敏感）：user:/username:、url:/site:/domain:、name:/title:、
//! // note:、tag:、folder:、account:、type:/kind:、has:totp|attachment|passkey、
//! // is:fav|trash。双引号值支持含空格（name:"My Bank"）；未知前缀整 token 按普通
//! // 关键词处理；绝不 panic。
//! pub struct QueryContext { pub folder_names: BTreeMap<String,String>,   // folder_id → name
//!     pub account_labels: BTreeMap<String,String> }                     // account_id → label
//! pub fn matches_item(q: &ParsedQuery, item: &VaultItem, ctx: &QueryContext) -> bool;
//! // keywords 沿用 search.rs 档位语义（AND）；限定值一律子串不敏感命中对应字段；
//! // folder: 命中 folder_id 或 ctx 名字；account: 同理；type: 值匹配 ItemKindTag 英文
//! // 名（login/card/…）或中文标签；has:passkey = urls 含 "passkey://" 前缀或自定义
//! // 字段 label == "passkey"（约定锚点）；is:fav/is:trash 布尔过滤。
//! pub fn has_limiters(q: &ParsedQuery) -> bool;   // 是否含任一限定词（无 → 纯关键词）
//! ```
//!
//! ### `importers`（多源迁移导入，Wave 4）
//! ```ignore
//! pub struct ImportResult { pub items: Vec<VaultItem>, pub folders: Vec<Folder> }
//! pub fn import_bitwarden_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError>;
//! // 明文 JSON 导出（{"encrypted":false,"folders":[..],"items":[..]}）；encrypted:true →
//! // Err(Unsupported)。type 1=Login/2=Note/3=Card/4=Identity 尽力映射；totp 字段为
//! // otpauth URI（parse_otpauth）或裸 Base32；deletedDate 非空 → deleted+deleted_at；
//! // uris[].uri → urls；favorite / notes / fields(名/值/隐藏)；folders 重建（新 UUID，
//! // 旧 folderId 映射到 item.folder_id）。条目全部换新 UUID，时间戳取当前。
//! pub fn import_1password_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError>;
//! // 列 Title,Url,Username,Password,Notes（宽松列名匹配，坏行跳过）。
//! pub fn import_chrome_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError>;
//! // 列 name,url,username,password[,note]。
//! pub fn import_firefox_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError>;
//! // UTF-8 BOM 必须剥（\u{feff}）；列 url,username,password,httpRealm,…；url 与
//! // username 皆空的行跳过。
//! // 整体非 CSV/JSON → Err(Format)；行级坏数据跳过不报错。
//! ```
//!
//! ### `backup`（自动备份快照 / 轮换 / 恢复，Wave 4）
//! ```ignore
//! pub struct BackupInfo { pub path: PathBuf, pub size_bytes: u64,
//!     pub at: Option<DateTime<Utc>> }               // at 从文件名解析
//! pub fn snapshot(vault_path: &Path, dir: &Path, keep: u32, now: DateTime<Utc>)
//!     -> Result<PathBuf, CoreError>;
//! // fs::copy → dir/keyvault-<YYYYmmdd-HHMMSS>.kvlt.bak（目录不存在则建；同名已存在
//! // 追加 -2/-3 序号）；成功后按文件名降序只保留最新 keep 份；返回新备份路径。
//! pub fn list_backups(dir: &Path) -> Vec<BackupInfo>;  // 按时间降序；目录不存在 → 空
//! pub fn restore(backup: &Path, vault_path: &Path) -> Result<(), CoreError>;  // .tmp + rename 原子替换
//! pub fn due_for_snapshot(last: Option<DateTime<Utc>>, interval_hours: u32, now: DateTime<Utc>) -> bool;
//! // last=None → true；interval=0 → false；否则 now-last >= interval 小时。
//! ```
//!
//! ### `env_export`（.env 解析导出 + 子进程注入，Wave 4）
//! ```ignore
//! pub fn parse_env(text: &str) -> Vec<EnvVar>;
//! // 支持 KEY=VALUE / "双引号"（内部 \" 转义）/ '单引号' / export 前缀 / # 注释行 /
//! // 空行忽略 / 无 = 行忽略 / 行内 # 属于值不截断。
//! pub fn to_env_text(vars: &[EnvVar]) -> String;    // 保持输入顺序；值含空白/=/#/引号时双引号包裹转义
//! pub fn run_with_env(vars: &[EnvVar], program: &str, args: &[&str]) -> Result<i32, CoreError>;
//! // Command 继承父环境 + 注入 vars（覆盖同名）；启动失败 → Err(Io)；信号终止 →
//! // Err(Other)；正常返回退出码。明文仅存于本进程与子进程内存（不落盘）。
//! ```

pub mod attachments;
pub mod autotype_meta;
pub mod backup;
pub mod bitwarden;
pub mod config;
pub mod crypto;
pub mod email_relay;
pub mod env_export;
pub mod error;
pub mod export;
pub mod generator;
pub mod hibp;
pub mod importers;
pub mod kdbx;
pub mod model;
pub mod passkeys;
pub mod pinyin;
pub mod placeholders;
pub mod pqc;
pub mod remote_sync;
pub mod respack;
pub mod search;
pub mod search_query;
pub mod sends;
pub mod store;
pub mod totp;
pub mod url_match;
pub mod watchtower;
pub mod wordlist;
pub mod yubikey;

pub use error::CoreError;
pub use model::{
    Account, AccountKind, AttachmentMeta, CipherMapping, CustomField, EnvData, EnvVar, Folder,
    IdentityData, ItemKind, ItemKindTag, LoginData, SecretString, SendItem, SyncState,
    TotpAlgorithm, TotpConfig, Vault, VaultItem,
};