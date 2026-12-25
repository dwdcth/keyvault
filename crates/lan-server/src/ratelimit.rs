//! 按客户端 IP 的指数退避限速（仅作用于 `POST /api/pair` 的失败路径）。
//!
//! 语义：连续失败 n 次后 `delay = min(2^(n-1), 64)` 秒；自 `last_fail` 起
//! `delay` 秒内的后续配对请求直接 `429`（`Retry-After` 给出剩余秒数）。
//! 被拒请求会刷新 `last_fail`（窗口顺延）但**不**增加失败计数；配对成功清零。

use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};

/// 退避上限（秒）。
pub(crate) const MAX_DELAY_SECS: i64 = 64;

#[derive(Debug, Default)]
struct FailState {
    count: u32,
    last_fail: Option<DateTime<Utc>>,
}

/// 按 IP 的失败计数器（外部统一加锁，自身无内部锁，便于时间注入单测）。
#[derive(Debug, Default)]
pub(crate) struct RateLimiter {
    inner: HashMap<IpAddr, FailState>,
}

impl RateLimiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// `n` 次连续失败对应的退避秒数：`min(2^(n-1), 64)`；0 次 → 0。
    fn delay_for(count: u32) -> i64 {
        if count == 0 {
            return 0;
        }
        let shift = (count - 1).min(6); // 2^6 = 64 封顶
        (1i64 << shift).min(MAX_DELAY_SECS)
    }

    /// 是否处于退避期：是则返回 `Some(retry_after_secs)`（至少 1 秒）。
    pub(crate) fn check(&self, now: DateTime<Utc>, ip: IpAddr) -> Option<i64> {
        let st = self.inner.get(&ip)?;
        let last = st.last_fail?;
        if st.count == 0 {
            return None;
        }
        let until = last + chrono::Duration::seconds(Self::delay_for(st.count));
        if now < until {
            Some((until - now).num_seconds().max(1))
        } else {
            None
        }
    }

    /// 记录一次配对失败（计数 +1，刷新 last_fail）。
    pub(crate) fn record_fail(&mut self, now: DateTime<Utc>, ip: IpAddr) {
        let st = self.inner.entry(ip).or_default();
        st.count = st.count.saturating_add(1);
        st.last_fail = Some(now);
    }

    /// 配对成功：清零该 IP 的失败状态。
    pub(crate) fn record_success(&mut self, ip: IpAddr) {
        self.inner.remove(&ip);
    }

    /// 测试辅助：退避窗口顺延（被拒请求刷新 last_fail，不增计数）。
    pub(crate) fn refresh_window(&mut self, now: DateTime<Utc>, ip: IpAddr) {
        if let Some(st) = self.inner.get_mut(&ip).filter(|st| st.count > 0) {
            st.last_fail = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn delay_curve() {
        assert_eq!(RateLimiter::delay_for(0), 0);
        assert_eq!(RateLimiter::delay_for(1), 1);
        assert_eq!(RateLimiter::delay_for(2), 2);
        assert_eq!(RateLimiter::delay_for(3), 4);
        assert_eq!(RateLimiter::delay_for(6), 32);
        assert_eq!(RateLimiter::delay_for(7), 64);
        assert_eq!(RateLimiter::delay_for(50), 64); // 封顶
    }

    #[test]
    fn blocked_then_recovers() {
        let mut rl = RateLimiter::new();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        assert_eq!(rl.check(t(0), ip), None); // 无失败记录 → 放行
        rl.record_fail(t(0), ip); // 1 次失败 → 1 秒退避
        assert_eq!(rl.check(t(0), ip), Some(1));
        assert_eq!(rl.check(t(1), ip), None); // 1 秒后恢复
        rl.record_fail(t(1), ip); // 2 次失败 → 2 秒
        rl.record_fail(t(2), ip); // 3 次失败 → 4 秒（窗口 [2, 6)）
        assert_eq!(rl.check(t(2), ip), Some(4));
        assert_eq!(rl.check(t(5), ip), Some(1));
        assert_eq!(rl.check(t(6), ip), None); // 窗口结束放行
        rl.record_success(ip); // 成功清零
        assert_eq!(rl.check(t(6), ip), None);
        rl.record_fail(t(6), ip); // 重新从 1 次计
        assert_eq!(rl.check(t(6), ip), Some(1));
    }

    #[test]
    fn rejected_requests_extend_window_without_counting() {
        let mut rl = RateLimiter::new();
        let ip: IpAddr = "192.168.0.2".parse().unwrap();
        rl.record_fail(t(0), ip); // count=1, delay=1s
        rl.refresh_window(t(5), ip); // t=5 时又被拒（窗口顺延）
        assert_eq!(rl.check(t(5), ip), Some(1));
        assert_eq!(rl.check(t(6), ip), None); // 顺延 1 秒后放行
    }

    #[test]
    fn per_ip_isolation() {
        let mut rl = RateLimiter::new();
        let a: IpAddr = "10.1.1.1".parse().unwrap();
        let b: IpAddr = "10.1.1.2".parse().unwrap();
        rl.record_fail(t(0), a);
        rl.record_fail(t(0), a);
        assert_eq!(rl.check(t(0), b), None); // b 不受 a 影响
        assert_eq!(rl.check(t(0), a), Some(2));
    }
}
