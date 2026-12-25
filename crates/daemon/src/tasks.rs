//! tokio interval 心跳任务（跑在 daemon 的 current_thread 运行时上）：
//!
//! - 自动锁定：1 秒一拍，到点 `lock_now`（SSH 快照随之清空）；
//! - 自动备份：60 秒一拍，`backup::due_for_snapshot` 判定到期才落快照。
//!
//! 两个任务都随运行时 drop（`Op::Quit` / SIGTERM 后 block_on 返回）而终止，
//! 无需显式取消通道。

use std::sync::Arc;
use std::time::Duration;

use crate::state::DaemonState;

/// 自动锁定心跳周期。
const AUTO_LOCK_TICK: Duration = Duration::from_secs(1);

/// 自动备份心跳周期。
const BACKUP_TICK: Duration = Duration::from_secs(60);

/// 自动锁定心跳（1 秒：到点锁定）。
pub async fn auto_lock_task(state: Arc<DaemonState>) {
    let mut tick = tokio::time::interval(AUTO_LOCK_TICK);
    loop {
        tick.tick().await;
        state.lock_if_due();
    }
}

/// 自动备份心跳（60 秒：`due_for_snapshot` 到期 → snapshot）。
pub async fn backup_task(state: Arc<DaemonState>) {
    let mut tick = tokio::time::interval(BACKUP_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        state.backup_if_due();
    }
}
