//! 保险库解锁、创建、保存与异步体检生命周期（自 `app.rs` 拆出，控行数红线）。
//!
//! 性能修复：
//! - `start_async_unlock`：将 Argon2id（64 MiB）+ 文件打开 + 全库解密移入 `UiBus::spawn`
//!   后台线程，完成后通过 `AppMsg::UnlockDone`（绑定 `lock_epoch` 与 `vault_path`）回到
//!   UI 线程收尾；总线未就绪（单测）时退回同步 `try_unlock`。
//! - `refresh_watchtower`：总线就绪时移入 `UiBus::spawn` 后台线程计算，回报经
//!   `AppMsg::WatchtowerDone` 替换报告；总线未就绪（单测）时同步执行。

use std::collections::BTreeSet;

use keyvault_core::error::CoreError;
use keyvault_core::model::{AccountKind, SecretString};
use keyvault_core::store;
use keyvault_core::watchtower::{self, WatchtowerOptions};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, UnlockedVaultData};

impl KeyVaultApp {
    /// 以主密码同步解锁保险库文件（单测与无总线回退入口）。
    pub fn try_unlock(&mut self, password: &str) -> Result<(), CoreError> {
        let mut file = store::open(&self.vault_path)?;
        let key = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf)?;
        let vault = file.unlock_with_key(&key)?;
        file.drop_ciphertext();
        self.finish_unlocked(UnlockedVaultData {
            vault_file: file,
            vault,
            master_key: key,
            master_password: SecretString::new(password),
        });
        Ok(())
    }

    /// 异步解锁（Argon2id + 全库解密走后台线程；无总线时回退同步）。
    ///
    /// 返回 `Some(Ok(()))` 表示同步回退已成功解锁，`Some(Err(e))` 表示同步失败，
    /// `None` 表示已派发后台任务（结果经 `AppMsg::UnlockDone` 通知）。
    pub fn start_async_unlock(
        &mut self,
        password: SecretString,
        from_biometric: bool,
        toast_title: impl Into<String>,
        toast_body: impl Into<String>,
    ) -> Option<Result<(), CoreError>> {
        if self.unlock_busy {
            return None;
        }
        let Some(bus) = self.bus.clone() else {
            return Some(self.try_unlock(password.as_str()));
        };
        let vault_path = self.vault_path.clone();
        let epoch = self.lock_epoch;
        let toast_title = toast_title.into();
        let toast_body = toast_body.into();
        self.unlock_busy = true;
        self.lock_error = None;
        bus.spawn(move |bus| {
            let result = (|| -> Result<UnlockedVaultData, CoreError> {
                let mut file = store::open(&vault_path)?;
                let key = keyvault_core::crypto::MasterKey::derive(
                    password.as_str(),
                    &file.salt,
                    &file.kdf,
                )?;
                let vault = file.unlock_with_key(&key)?;
                file.drop_ciphertext();
                Ok(UnlockedVaultData {
                    vault_file: file,
                    vault,
                    master_key: key,
                    master_password: password,
                })
            })();
            bus.send(AppMsg::UnlockDone {
                epoch,
                vault_path,
                from_biometric,
                toast_title,
                toast_body,
                result: Box::new(result),
            });
        });
        None
    }

    /// 解锁成功后的状态安装（同步与异步共用）。
    pub(crate) fn finish_unlocked(&mut self, data: UnlockedVaultData) {
        self.unlock_busy = false;
        let master_arr = *data.master_key.as_array();
        self.cached_master_key = Some(data.master_key);
        self.vault_file = Some(data.vault_file);
        self.cloud_sends = data.vault.sync_state.cached_cloud_sends.clone();
        self.vault = Some(data.vault);
        self.vault_rev += 1;
        self.master_password = Some(data.master_password);
        self.locked = false;
        self.tab = if self.cfg.unlock_landing == "totp" {
            crate::app::Tab::Totp
        } else {
            crate::app::Tab::Vault
        };
        if let (Some(vault), Some(vf), Some(mk)) =
            (self.vault.as_mut(), self.vault_file.as_mut(), self.cached_master_key.as_ref())
        {
            crate::respack_store::activate_for_vault(
                &self.vault_path,
                self.lock_epoch,
                vault,
                &master_arr,
                true,
                |v| vf.relock_with_key_verified(v, mk),
            );
        }
        self.undo.clear();
        let vp = self.vault_path.clone();
        self.cfg.record_recent_vault(&vp);
        self.save_cfg();
        self.on_vault_unlocked();
        self.refresh_watchtower();
    }

    /// 首次创建主密码并初始化空保险库（含本地默认账户）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn try_create(&mut self, password: &str) -> Result<(), CoreError> {
        let mut vault = keyvault_core::model::Vault::default();
        vault.accounts.push(keyvault_core::model::Account {
            id: keyvault_core::model::Vault::new_uuid(),
            label: "本地保险库".to_owned(),
            kind: AccountKind::Local,
            color_seed: self.cfg.accent,
            locked: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_sync_at: None,
        });
        let _ = vault.ensure_resource_key();
        let mut file = store::create(&self.vault_path, password, &vault)?;
        let derived = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf).ok();
        if let Some(ref mk) = derived {
            crate::respack_store::activate_for_vault(
                &self.vault_path,
                self.lock_epoch,
                &mut vault,
                mk.as_array(),
                true,
                |v| file.relock_with_key_verified(v, mk),
            );
        }
        self.cached_master_key = derived;
        file.drop_ciphertext();
        self.vault_file = Some(file);
        self.vault = Some(vault);
        self.vault_rev += 1;
        self.undo.clear();
        self.master_password = Some(SecretString::new(password));
        self.locked = false;
        self.first_run = false;
        let vp = self.vault_path.clone();
        self.cfg.record_recent_vault(&vp);
        self.save_cfg();
        self.on_vault_unlocked();
        Ok(())
    }

    /// 载入演示数据（用户点击触发 / 离屏验收）。
    pub fn seed_demo(&mut self) {
        let mut vault = crate::demo::demo_vault();
        let _ = vault.ensure_resource_key();
        let password = crate::demo::DEMO_PASSWORD;
        if let Ok(mut file) = store::create(&self.vault_path, password, &vault) {
            let derived = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf).ok();
            if let Some(ref mk) = derived {
                crate::respack_store::activate_for_vault(
                    &self.vault_path,
                    self.lock_epoch,
                    &mut vault,
                    mk.as_array(),
                    true,
                    |v| file.relock_with_key_verified(v, mk),
                );
            }
            self.cached_master_key = derived;
            file.drop_ciphertext();
            self.vault_file = Some(file);
            self.vault = Some(vault);
            self.vault_rev += 1;
            self.undo.clear();
            self.master_password = Some(SecretString::new(password));
            self.locked = false;
            self.first_run = false;
            self.on_vault_unlocked();
            self.refresh_watchtower();
            self.push_toast(ToastTone::Info, "演示数据就绪", "已载入示例条目，可随意浏览");
        }
    }

    /// 立即保存保险库（优先复用缓存主密钥免二次 Argon2id）。
    pub fn save_vault(&mut self) -> Result<(), CoreError> {
        self.vault_rev += 1;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| CoreError::other("保险库未解锁"))?;
        let file = self
            .vault_file
            .as_mut()
            .ok_or_else(|| CoreError::other("保险库文件句柄不可用"))?;
        if let Some(key) = self.cached_master_key.as_ref() {
            file.relock_with_key_verified(vault, key)?;
        } else {
            let password = self
                .master_password
                .as_ref()
                .map(SecretString::as_str)
                .ok_or_else(|| CoreError::other("主密码不可用"))?;
            let key = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf)?;
            file.relock_with_key_verified(vault, &key)?;
        }
        self.toast_ok("已保存", "保险库已加密写入并轮换备份");
        Ok(())
    }

    /// 处理后台解锁回报（纪元与路径守卫防迟到回报误写）。
    pub(crate) fn handle_unlock_done(
        &mut self,
        epoch: u64,
        vault_path: std::path::PathBuf,
        from_biometric: bool,
        toast_title: String,
        toast_body: String,
        result: Result<UnlockedVaultData, CoreError>,
    ) {
        if !self.locked || self.vault_path != vault_path || self.lock_epoch != epoch {
            return;
        }
        self.unlock_busy = false;
        match result {
            Ok(data) => {
                if from_biometric {
                    crate::keyring_unlock::mark_present(&self.vault_path);
                    crate::biometric::refresh_stored_cache(&self.vault_path);
                }
                self.finish_unlocked(data);
                self.lock_error = None;
                self.lock_password.clear();
                self.lock_confirm.clear();
                self.toast_ok(toast_title, toast_body);
            }
            Err(CoreError::BadPassword) if from_biometric => {
                let _ = crate::keyring_unlock::clear(&self.vault_path);
                crate::biometric::refresh_stored_cache(&self.vault_path);
                self.lock_error = Some(
                    "验证已通过，但已保存凭据无法解锁当前保险库（已清理，请用主密码解锁）"
                        .to_owned(),
                );
            }
            Err(err) if from_biometric => {
                self.lock_error = Some(format!(
                    "验证已通过，但打开保险库失败（已保留密钥环凭据）：{err}"
                ));
            }
            Err(err) => self.lock_error = Some(err.to_string()),
        }
    }

    /// 重跑安全体检：总线就绪时移入后台线程执行（不冻结 UI）；无总线时同步执行。
    pub fn refresh_watchtower(&mut self) {
        let Some(vault) = &self.vault else {
            return;
        };
        let opts = WatchtowerOptions {
            weak_score_max: self.wt_weak_score_max,
            expiring_days: self.wt_expiring_days,
            compromised_prefixes: Default::default(),
            compromised_items: self.wt_hibp_items.clone(),
        };
        let watch_opts = self.cfg.watchtower_opts.clone();
        let passkey_rp_ids: BTreeSet<String> = crate::views::watchtower::normalized_rp_ids(vault);
        let Some(bus) = self.bus.clone() else {
            let extras = crate::views::watchtower::extras_from_cfg(&watch_opts, passkey_rp_ids);
            self.wt_report = Some(watchtower::scan_with(&vault.items, &opts, &extras));
            return;
        };
        let items: Vec<_> = vault
            .items
            .iter()
            .filter(|item| !item.deleted)
            .cloned()
            .collect();
        let epoch = self.lock_epoch;
        crate::views::watchtower::set_scanning(true);
        bus.spawn(move |bus| {
            let extras = crate::views::watchtower::extras_from_cfg(&watch_opts, passkey_rp_ids);
            let report = watchtower::scan_with(&items, &opts, &extras);
            bus.send(AppMsg::WatchtowerDone { epoch, report });
        });
    }

    /// 提交编辑草稿（更新走 [`crate::edit::EditDraft::merge_into`] 合并语义，保留草稿外字段）。
    pub fn commit_edit(&mut self) -> Result<(), CoreError> {
        let editing_id = self.edit_draft.editing_id.clone();
        let before_selected = self.vault_selected.clone();
        let now = chrono::Utc::now();
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| CoreError::other(crate::i18n::tr("保险库未解锁")))?;
        let (undo_label, undo_id, undo_before, undo_after) = match editing_id {
            Some(id) => {
                let before = vault.item(&id).cloned();
                if let Some(item) = vault.item_mut(&id) {
                    crate::edit::EditDraft::merge_into(&self.edit_draft, item, now);
                    item.updated_at = now;
                }
                keyvault_core::bitwarden::sync::mark_dirty(vault, &id);
                let after = vault.item(&id).cloned();
                ("编辑条目", id, before, after)
            }
            None => {
                let account_id = self.edit_draft.account_id.clone();
                let new_id = keyvault_core::model::Vault::new_uuid();
                let item = self.edit_draft.to_item(&account_id, &new_id, now);
                vault.items.push(item.clone());
                ("新建条目", new_id, None, Some(item))
            }
        };
        self.modal_edit_open = false;
        self.save_vault()?;
        self.undo.record_item_change(
            undo_label,
            undo_id,
            undo_before,
            undo_after,
            before_selected,
            self.vault_selected.clone(),
        );
        self.refresh_watchtower();
        Ok(())
    }

    /// 当前激活保险库路径（优先已打开的 `vault_file.path`，回退 `vault_path`）。
    pub fn active_vault_path(&self) -> &std::path::Path {
        self.vault_file
            .as_ref()
            .map(|f| f.path.as_path())
            .unwrap_or(self.vault_path.as_path())
    }

    /// 彻底删除落盘后尽力清理对应加密附件及任何孤儿 UUID 附件密文（同时覆盖 `.kvres` 与旧目录）。
    pub fn cleanup_purged_attachments(&self, metas: &[keyvault_core::model::AttachmentMeta]) {
        crate::respack_store::cleanup_purged_attachments(
            self.active_vault_path(),
            self.vault.as_ref(),
            metas,
        );
    }

    /// 删除条目（已删除 → 彻底删除；否则移入回收站）。
    pub fn delete_item(&mut self, id: &str) -> Result<(), CoreError> {
        let before_selected = self.vault_selected.clone();
        let (exists, purge, removed_attachments, before_item) = {
            let vault = self
                .vault
                .as_ref()
                .ok_or_else(|| CoreError::other(crate::i18n::tr("保险库未解锁")))?;
            match vault.item(id) {
                Some(item) => (
                    true,
                    item.deleted,
                    if item.deleted { item.attachments.clone() } else { Vec::new() },
                    Some(item.clone()),
                ),
                None => (false, false, Vec::new(), None),
            }
        };
        let remote_plan = if exists {
            let ids = [id.to_owned()];
            if purge {
                crate::views::accounts_sync::prepare_remote_purge(self, &ids)
            } else {
                crate::views::accounts_sync::prepare_remote_trash(self, &ids)
            }
        } else {
            None
        };
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| CoreError::other(crate::i18n::tr("保险库未解锁")))?;
        let mut after_item = None;
        if purge {
            vault.items.retain(|item| item.id != id);
        } else if vault.item(id).is_some() {
            if let Some(item) = vault.item_mut(id) {
                let now = chrono::Utc::now();
                (item.deleted, item.deleted_at, item.updated_at) = (true, Some(now), now);
            }
            keyvault_core::bitwarden::sync::mark_dirty(vault, id);
            after_item = vault.item(id).cloned();
        }
        if self.vault_selected.as_deref() == Some(id) {
            self.vault_selected = None;
        }
        self.save_vault()?;
        if purge {
            self.cleanup_purged_attachments(&removed_attachments);
        } else if before_item.is_some() {
            self.undo.record_item_change(
                "移入回收站",
                id.to_owned(),
                before_item,
                after_item,
                before_selected,
                self.vault_selected.clone(),
            );
        }
        if let Some(plan) = remote_plan {
            plan.dispatch();
        }
        self.refresh_watchtower();
        Ok(())
    }
}
