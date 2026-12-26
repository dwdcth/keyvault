//! KDBX 后台操作 busy 票据（Wave 10 审查 P1-13 自 `modals_kdbx.rs` 拆出，
//! 控行数红线；经 `#[path]` 挂载为 `modals_kdbx::busy`，不动 `views/mod.rs`）。
//!
//! 此前 `EXPORT_BUSY` / `SYNC_BUSY` 两个 `AtomicBool` 由**同一个**
//! `on_kdbx_op_done()` 复位——任一操作的 `KdbxOpDone` 都会解除另一操作的
//! busy 门控：导出完成瞬间，仍在途的同步会被误判空闲，同步弹窗按钮
//! 重新可点 → 双开同步。本模块以「操作标签 + 单调票据 + 派发时锁定纪元」
//! 替代：worker 只能清掉**自己**的票据（迟到收尾 / 锁定清理后不得复活）。

use std::sync::atomic::{AtomicU64, Ordering};

/// 后台操作标签（完成回报的区分依据）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KdbxOp {
    /// `.kdbx4` 导出。
    Export,
    /// KDBX 双向同步。
    Sync,
}

/// 全局单调票据号（0 保留 = 空闲）。
static TICKET: AtomicU64 = AtomicU64::new(0);

/// 各操作在途票据（0 = 空闲）。
static IN_FLIGHT: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// 各操作派发时的锁定纪元（诊断 / 迟到回报核对）。
static EPOCH: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

const fn idx(op: KdbxOp) -> usize {
    match op {
        KdbxOp::Export => 0,
        KdbxOp::Sync => 1,
    }
}

/// 领取票据（操作空闲时占用并记录 `lock_epoch`；已忙碌 → `None`）。
pub(crate) fn begin(op: KdbxOp, lock_epoch: u64) -> Option<u64> {
    let ticket = TICKET.fetch_add(1, Ordering::Relaxed) + 1;
    let ok = IN_FLIGHT[idx(op)]
        .compare_exchange(0, ticket, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if ok {
        EPOCH[idx(op)].store(lock_epoch, Ordering::Release);
        Some(ticket)
    } else {
        None
    }
}

/// 归还票据（仅当在途票据仍是自己时清空——迟到收尾不得误清 / 复活）。
pub(crate) fn finish(op: KdbxOp, ticket: u64) {
    let _ = IN_FLIGHT[idx(op)].compare_exchange(
        ticket,
        0,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
}

/// 操作是否在途。
pub(crate) fn busy(op: KdbxOp) -> bool {
    IN_FLIGHT[idx(op)].load(Ordering::Acquire) != 0
}

/// 在途操作派发时的锁定纪元（诊断 / 迟到回报核对；空闲 → `None`）。
#[cfg_attr(not(test), allow(dead_code))] // 诊断接口，测试锁定使用
pub(crate) fn busy_epoch(op: KdbxOp) -> Option<u64> {
    (IN_FLIGHT[idx(op)].load(Ordering::Acquire) != 0)
        .then(|| EPOCH[idx(op)].load(Ordering::Acquire))
}

/// 锁定清理：票据全部归零（worker 迟到的 `finish` 对 0 槽位是无操作）。
pub(crate) fn clear_all() {
    for slot in &IN_FLIGHT {
        slot.store(0, Ordering::Release);
    }
}

/// 票据守卫：worker 闭包持有，**任何**退出路径（含 panic 展开）都归还
/// 票据——防后台线程异常导致 busy 永久卡死。
pub(crate) struct TicketGuard {
    op: KdbxOp,
    ticket: u64,
}

impl TicketGuard {
    /// 绑定一张已领取的票据。
    pub(crate) const fn new(op: KdbxOp, ticket: u64) -> Self {
        Self { op, ticket }
    }
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        finish(self.op, self.ticket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P1-13 回归：票据按操作隔离——一方完成不解除另一方 busy。
    #[test]
    fn tickets_are_per_op_and_self_cleared() {
        clear_all();
        let t_export = begin(KdbxOp::Export, 7).expect("导出空闲可领取");
        assert!(busy(KdbxOp::Export));
        assert_eq!(busy_epoch(KdbxOp::Export), Some(7));
        // 同操作二连开被拒。
        assert!(begin(KdbxOp::Export, 7).is_none(), "同操作不得双开");
        // 另一操作独立领取。
        let t_sync = begin(KdbxOp::Sync, 7).expect("同步独立空闲");
        assert!(busy(KdbxOp::Sync));
        // 导出完成只清导出。
        finish(KdbxOp::Export, t_export);
        assert!(!busy(KdbxOp::Export), "导出票据归还");
        assert!(busy(KdbxOp::Sync), "同步不受导出完成影响");
        // 同步完成。
        finish(KdbxOp::Sync, t_sync);
        assert!(!busy(KdbxOp::Sync));
        clear_all();
    }

    /// P1-13 回归：迟到 / 陈旧票据的 finish 不得误清或复活。
    #[test]
    fn stale_ticket_finish_is_noop() {
        clear_all();
        let stale = begin(KdbxOp::Sync, 1).expect("领取");
        clear_all(); // 锁定清理（票据归零）。
        assert!(!busy(KdbxOp::Sync));
        finish(KdbxOp::Sync, stale); // 迟到的旧 worker 收尾。
        assert!(!busy(KdbxOp::Sync), "不得复活已清理的槽位");
        // 新一轮同步领取了新票据，旧票据 finish 不得清掉它。
        let fresh = begin(KdbxOp::Sync, 2).expect("重新领取");
        finish(KdbxOp::Sync, stale);
        assert!(busy(KdbxOp::Sync), "旧票据收尾不得清掉新操作");
        finish(KdbxOp::Sync, fresh);
        assert!(!busy(KdbxOp::Sync));
    }

    /// P1-13 回归：守卫 Drop 归还票据（含提前 return / panic 路径）。
    #[test]
    fn ticket_guard_releases_on_any_exit() {
        clear_all();
        let ticket = begin(KdbxOp::Export, 3).expect("领取");
        assert!(busy(KdbxOp::Export));
        {
            let _guard = TicketGuard::new(KdbxOp::Export, ticket);
            assert!(busy(KdbxOp::Export));
        } // Drop 归还。
        assert!(!busy(KdbxOp::Export), "守卫 Drop 后归还票据");
        // panic 路径：捕获 panic 后票据同样归还。
        let ticket = begin(KdbxOp::Export, 3).expect("再领取");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = TicketGuard::new(KdbxOp::Export, ticket);
            panic!("模拟 worker 崩溃");
        }));
        assert!(result.is_err());
        assert!(!busy(KdbxOp::Export), "panic 展开同样归还票据");
        clear_all();
    }
}
