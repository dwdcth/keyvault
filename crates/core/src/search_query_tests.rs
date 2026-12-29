//! `search_query` 单元测试（自 `search_query.rs` 拆出，行数红线；
//! `#[path]` 挂载为 `search_query::tests`，`use super::*` 语义不变）。

    use super::*;
    use crate::model::{
        AttachmentMeta, CustomField, FieldKind, ItemKind, LoginData, SecretString, TotpAlgorithm,
        TotpConfig,
    };
    use chrono::Utc;

    /// 最小登录条目。
    fn entry(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-1".into(),
            name: name.into(),
            username: format!("user-{id}"),
            password: SecretString::new("irrelevant"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    fn totp() -> TotpConfig {
        TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            issuer: None,
            account_name: None,
        }
    }

    #[test]
    fn empty_query_has_no_limiters() {
        let q = parse("   ");
        assert!(!has_limiters(&q));
        assert!(q.keywords.is_empty());
    }

    #[test]
    fn has_limiters_detects_each_dimension() {
        for q in [
            ParsedQuery {
                user: vec!["a".into()],
                ..Default::default()
            },
            ParsedQuery {
                is_trash: Some(true),
                ..Default::default()
            },
            ParsedQuery {
                neg_keywords: vec!["x".into()],
                ..Default::default()
            },
            ParsedQuery {
                field: vec!["f".into()],
                ..Default::default()
            },
        ] {
            assert!(has_limiters(&q));
        }
    }

    #[test]
    fn parse_prefixes_and_aliases() {
        let q = parse(
            "user:alice username:bob url:u1 site:u2 domain:u3 name:n1 title:n2 \
             note:备忘 tag:dev folder:f1 account:a1 type:login kind:card",
        );
        assert_eq!(q.user, ["alice", "bob"]);
        assert_eq!(q.url, ["u1", "u2", "u3"]);
        assert_eq!(q.name, ["n1", "n2"]);
        assert_eq!(q.note, ["备忘"]);
        assert_eq!(q.tag, ["dev"]);
        assert_eq!(q.folder, ["f1"]);
        assert_eq!(q.account, ["a1"]);
        assert_eq!(q.kind, ["login", "card"]);
        assert!(q.keywords.is_empty());
        // 前缀大小写不敏感。
        let q = parse("USER:x NAME:y Is:fav");
        assert_eq!(q.user, ["x"]);
        assert_eq!(q.name, ["y"]);
        assert_eq!(q.is_fav, Some(true));
    }

    #[test]
    fn parse_has_and_is_flags() {
        let q = parse("has:totp has:attachment has:passkey is:fav is:favorite is:trash is:deleted");
        assert_eq!(q.has_totp, Some(true));
        assert_eq!(q.has_attachment, Some(true));
        assert_eq!(q.has_passkey, Some(true));
        assert_eq!(q.is_fav, Some(true));
        assert_eq!(q.is_trash, Some(true));
        // 同一 flag 重复出现仍为 Some(true)。
        assert_eq!(parse("is:fav is:fav").is_fav, Some(true));
    }

    #[test]
    fn parse_quoted_value_keeps_spaces() {
        let q = parse("name:\"My Bank\" git");
        assert_eq!(q.name, ["My Bank"]);
        assert_eq!(q.keywords, ["git"]);
        // 引号内含冒号与前缀样文本：值内不再解析前缀。
        let q = parse("note:\"see user:x and tag:y\"");
        assert_eq!(q.note, ["see user:x and tag:y"]);
        // 值内空白不断开（多词引号值）。
        let q = parse("url:\"https://example.com/a b\"");
        assert_eq!(q.url, ["https://example.com/a b"]);
        // 未配对引号取到串尾（保留开引号），不 panic。
        let q = parse("name:\"unclosed");
        assert_eq!(q.name, ["\"unclosed"]);
    }

    #[test]
    fn parse_unknown_prefix_and_empty_value_fall_back() {
        // 未知前缀 → 整 token（含冒号、原大小写）进 keywords。
        let q = parse("foo:Bar git");
        assert_eq!(q.keywords, ["foo:Bar", "git"]);
        // 未知 has:/is: 值 → 同样兜底。
        let q = parse("has:rocket is:maybe");
        assert_eq!(q.keywords, ["has:rocket", "is:maybe"]);
        assert_eq!(q.has_totp, None);
        assert!(!has_limiters(&q));
        // 前缀有冒号但值为空 → 普通关键词。
        let q = parse("user: tag:");
        assert_eq!(q.keywords, ["user:", "tag:"]);
        // 关键词保持原大小写（调用方统一小写）。
        let q = parse("GitHub");
        assert_eq!(q.keywords, ["GitHub"]);
        // url: 值本身含冒号（首个冒号定前缀）。
        let q = parse("url:https://example.com");
        assert_eq!(q.url, ["https://example.com"]);
    }

    #[test]
    fn parse_negation_prefixes() {
        // 否定关键词。
        let q = parse("git -zoom");
        assert_eq!(q.keywords, ["git"]);
        assert_eq!(q.neg_keywords, ["zoom"]);
        // 否定子串限定。
        let q = parse("-user:bob -site:gitlab");
        assert_eq!(
            q.neg,
            [
                (NegField::User, "bob".to_owned()),
                (NegField::Url, "gitlab".to_owned())
            ]
        );
        // 否定布尔限定（Some(false)）。
        let q = parse("-has:totp -is:fav");
        assert_eq!(q.has_totp, Some(false));
        assert_eq!(q.is_fav, Some(false));
        // 裸 `-` / 空.negated 值 → 普通关键词兜底。
        let q = parse("- -user:");
        assert_eq!(q.keywords, ["-", "-user:"]);
        // 引号值配否定前缀。
        let q = parse("-tag:\"a b\"");
        assert_eq!(q.neg, [(NegField::Tag, "a b".to_owned())]);
    }

    #[test]
    fn matches_keywords_and_field_limiters() {
        let mut item = entry("i-1", "GitHub Login");
        item.username = "alice@example.com".into();
        item.urls = vec!["https://github.com/work".into()];
        item.notes = "工作账号".into();
        item.tags = vec!["dev".into(), "ops".into()];
        let ctx = QueryContext::default();

        // keywords：子串不敏感，命中任一字段。
        assert!(matches_item(&parse("git"), &item, &ctx));
        assert!(matches_item(&parse("Alice 工作"), &item, &ctx));
        assert!(!matches_item(&parse("git zoom"), &item, &ctx));
        // user: 子串。
        assert!(matches_item(&parse("user:alice"), &item, &ctx));
        assert!(!matches_item(&parse("user:bob"), &item, &ctx));
        // url: 任一 URL 子串。
        assert!(matches_item(&parse("site:github"), &item, &ctx));
        assert!(!matches_item(&parse("site:gitlab"), &item, &ctx));
        // name: / note: / tag:。
        assert!(matches_item(&parse("title:hub"), &item, &ctx));
        assert!(!matches_item(&parse("title:hubz"), &item, &ctx));
        assert!(matches_item(&parse("note:账号"), &item, &ctx));
        assert!(matches_item(&parse("tag:op"), &item, &ctx));
        assert!(!matches_item(&parse("tag:prod"), &item, &ctx));
        // 多值 AND。
        assert!(matches_item(&parse("tag:dev tag:ops"), &item, &ctx));
        assert!(!matches_item(&parse("tag:dev tag:prod"), &item, &ctx));
    }

    #[test]
    fn matches_email_field_attachment_limiters() {
        let mut item = entry("i-1", "工作条目");
        item.username = "bob@corp.example".into();
        item.fields = vec![
            CustomField {
                label: "回复邮箱".into(),
                value: SecretString::new("reply@corp.example"),
                hidden: false,
                kind: FieldKind::Text,
            },
            CustomField {
                label: "座位号".into(),
                value: SecretString::new("7F"),
                hidden: true,
                kind: Default::default(),
            },
        ];
        item.attachments = vec![AttachmentMeta {
            id: "att-1".into(),
            name: "合同扫描件.pdf".into(),
            mime: "application/pdf".into(),
            size_bytes: 10,
        }];
        let ctx = QueryContext::default();

        // email: 用户名或 Identity 邮箱。
        assert!(matches_item(&parse("email:corp"), &item, &ctx));
        assert!(!matches_item(&parse("email:alice"), &item, &ctx));
        // Identity 邮箱命中。
        let mut ident = entry("i-2", "身份");
        ident.kind = ItemKind::Identity(crate::model::IdentityData {
            email: "me@home.example".into(),
            ..Default::default()
        });
        assert!(matches_item(&parse("email:home.example"), &ident, &ctx));
        // field: 字段名或值。
        assert!(matches_item(&parse("field:座位"), &item, &ctx));
        assert!(matches_item(&parse("field:7F"), &item, &ctx));
        assert!(matches_item(&parse("field:回复"), &item, &ctx));
        assert!(!matches_item(&parse("field:8A"), &item, &ctx));
        // attachment: 附件名。
        assert!(matches_item(&parse("attachment:扫描"), &item, &ctx));
        assert!(!matches_item(&parse("attachment:照片"), &item, &ctx));
        // 普通关键词覆盖字段 / 附件名。
        assert!(matches_item(&parse("座位号"), &item, &ctx));
        assert!(matches_item(&parse("扫描件"), &item, &ctx));
    }

    #[test]
    fn matches_negated_keywords_and_limiters() {
        let mut item = entry("i-1", "GitHub Login");
        item.username = "alice".into();
        item.urls = vec!["https://github.com".into()];
        item.tags = vec!["dev".into()];
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("git -zoom"), &item, &ctx));
        assert!(!matches_item(&parse("git -hub"), &item, &ctx));
        assert!(matches_item(&parse("-user:bob git"), &item, &ctx));
        assert!(!matches_item(&parse("-user:alice git"), &item, &ctx));
        assert!(matches_item(&parse("-tag:ops"), &item, &ctx));
        assert!(!matches_item(&parse("-tag:dev"), &item, &ctx));
        // 否定布尔限定。
        assert!(matches_item(&parse("-has:totp"), &item, &ctx));
        item.totp = Some(totp());
        assert!(!matches_item(&parse("-has:totp"), &item, &ctx));
        assert!(matches_item(&parse("has:totp"), &item, &ctx));
    }

    #[test]
    fn matches_folder_and_account_via_context_names() {
        let mut item = entry("i-1", "X");
        item.folder_id = Some("f-1".into());
        item.account_id = "acc-9".into();
        let mut ctx = QueryContext::default();
        ctx.folder_names.insert("f-1".into(), "Banking".into());
        ctx.account_labels.insert("acc-9".into(), "公司账户".into());

        // ID 子串或名字子串。
        assert!(matches_item(&parse("folder:f-1"), &item, &ctx));
        assert!(matches_item(&parse("folder:bank"), &item, &ctx));
        assert!(matches_item(&parse("folder:BANKING"), &item, &ctx));
        assert!(!matches_item(&parse("folder:mail"), &item, &ctx));
        // 空 ctx 时退化为 ID 子串（名字不再命中）。
        let empty = QueryContext::default();
        assert!(matches_item(&parse("folder:f-1"), &item, &empty));
        assert!(!matches_item(&parse("folder:bank"), &item, &empty));
        // account 同理。
        assert!(matches_item(&parse("account:acc-9"), &item, &ctx));
        assert!(matches_item(&parse("account:公司"), &item, &ctx));
        assert!(!matches_item(&parse("account:私人"), &item, &ctx));
        // 无 folder_id 的条目不命中任何 folder 限定。
        let no_folder = entry("i-2", "Y");
        assert!(!matches_item(&parse("folder:bank"), &no_folder, &ctx));
    }

    #[test]
    fn matches_kind_by_english_or_chinese() {
        let login = entry("i-1", "GitHub");
        let mut note = entry("i-2", "笔记");
        note.kind = ItemKind::Note;
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("type:login"), &login, &ctx));
        assert!(matches_item(&parse("kind:登录"), &login, &ctx));
        assert!(!matches_item(&parse("type:card"), &login, &ctx));
        assert!(matches_item(&parse("type:note"), &note, &ctx));
        assert!(matches_item(&parse("kind:笔记"), &note, &ctx));
        // 大小写不敏感；"all" 命中任意类型。
        assert!(matches_item(&parse("TYPE:LOGIN"), &login, &ctx));
        assert!(matches_item(&parse("type:all"), &login, &ctx));
        assert!(matches_item(&parse("type:all"), &note, &ctx));
        // 未知类型名不命中。
        assert!(!matches_item(&parse("type:widget"), &login, &ctx));
        // 多个 type: 以 OR 语义匹配。
        let mut card = entry("i-3", "Visa");
        card.kind = ItemKind::Card(crate::model::CardData::default());
        assert!(matches_item(&parse("type:login type:card"), &login, &ctx));
        assert!(matches_item(&parse("type:login type:card"), &card, &ctx));
        assert!(!matches_item(&parse("type:login type:card"), &note, &ctx));
    }

    #[test]
    fn matches_has_and_is_flags() {
        let mut item = entry("i-1", "X");
        item.totp = Some(totp());
        item.attachments = vec![AttachmentMeta {
            id: "att-1".into(),
            name: "a.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
        }];
        item.urls = vec!["PASSKEY://cred-1".into()];
        item.favorite = true;
        item.deleted = false;
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("has:totp"), &item, &ctx));
        assert!(matches_item(&parse("has:attachment"), &item, &ctx));
        // passkey:// 前缀不敏感。
        assert!(matches_item(&parse("has:passkey"), &item, &ctx));
        assert!(matches_item(&parse("is:fav"), &item, &ctx));
        assert!(!matches_item(&parse("is:trash"), &item, &ctx));

        // 反例：无 totp / 无附件 / 非收藏。
        let bare = entry("i-2", "Y");
        assert!(!matches_item(&parse("has:totp"), &bare, &ctx));
        assert!(!matches_item(&parse("has:attachment"), &bare, &ctx));
        assert!(!matches_item(&parse("has:passkey"), &bare, &ctx));
        assert!(!matches_item(&parse("is:fav"), &bare, &ctx));

        // passkey 的自定义字段锚点（label == "passkey"）。
        let mut anchored = entry("i-3", "Z");
        anchored.fields = vec![CustomField {
            label: "passkey".into(),
            value: SecretString::new("cred-id"),
            hidden: true,
            kind: Default::default(),
        }];
        assert!(matches_item(&parse("has:passkey"), &anchored, &ctx));

        // 真实 Passkey RP ID 列表（经 QueryContext 传入，按条目 URL 匹配）。
        let mut real_pk = entry("i-pk", "PK");
        real_pk.urls = vec!["https://github.com/login".into()];
        let pk_ctx = QueryContext {
            passkey_rp_ids: vec!["github.com".into()],
            ..QueryContext::default()
        };
        assert!(matches_item(&parse("has:passkey"), &real_pk, &pk_ctx));
        assert!(!matches_item(&parse("has:passkey"), &bare, &pk_ctx));

        // is:trash 命中回收站条目。
        let mut trash = entry("i-4", "W");
        trash.deleted = true;
        assert!(matches_item(&parse("is:trash is:deleted"), &trash, &ctx));
    }

    #[test]
    fn matches_archived_and_reprompt_flags() {
        let mut archived = entry("i-1", "归档条目");
        archived.archived_at = Some(Utc::now());
        let mut reprompt = entry("i-2", "重验条目");
        reprompt.reprompt = true;
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("is:archived"), &archived, &ctx));
        assert!(!matches_item(&parse("is:archived"), &reprompt, &ctx));
        assert!(!matches_item(&parse("-is:archived"), &archived, &ctx));
        assert!(matches_item(&parse("-is:archived"), &reprompt, &ctx));
        assert!(matches_item(&parse("is:reprompt"), &reprompt, &ctx));
        assert!(!matches_item(&parse("is:reprompt"), &archived, &ctx));
        assert!(matches_item(&parse("-is:reprompt"), &archived, &ctx));
    }

    #[test]
    fn matches_mixed_query_and_empty() {
        let mut item = entry("i-1", "My Bank Account");
        item.favorite = true;
        item.urls = vec!["https://mybank.example.com".into()];
        item.username = "alice".into();
        item.notes = "git 仓库相关".into();
        let ctx = QueryContext::default();

        // 混合：引号 name 值 + is:fav + 普通关键词（AND）。
        assert!(matches_item(&parse("name:\"My Bank\" is:fav git"), &item, &ctx));
        // 任一条件不满足 → false。
        assert!(!matches_item(&parse("name:\"My Bank\" is:fav zoom"), &item, &ctx));
        let mut unfav = item.clone();
        unfav.favorite = false;
        assert!(!matches_item(&parse("name:\"My Bank\" is:fav"), &unfav, &ctx));
        // 空查询 → true。
        assert!(matches_item(&parse(""), &item, &ctx));
        assert!(matches_item(&parse("   "), &item, &ctx));
    }
