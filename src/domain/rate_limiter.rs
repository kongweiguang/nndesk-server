//! 登录防爆破指数退避限流器：防止撞库攻击、大容量淘汰绕过与无界内存膨胀。
//!
//! 关键安全设计：
//! - 达到容量上限（默认 `10,000`）时严禁全表清空，杜绝攻击者用海量随机用户名冲掉已被锁定的目标账号；
//! - 淘汰分三级执行：优先清理所有已过锁定期且超出观察窗的过期条目；仍满时优先淘汰最旧的未锁定条目；
//!   仅当全表均处于活跃锁定期时才淘汰最旧单条记录，确保已锁定账号不被随机账号洪水驱逐。
//!
//! @author kongweiguang

use std::{collections::HashMap, sync::Mutex};

use chrono::{DateTime, Utc};

use crate::error::ServerError;

/// 默认最大追踪 `(username, client_ip)` 条目数上限。
pub const MAX_BRUTE_FORCE_TRACKED_KEYS: usize = 10_000;
const BRUTE_FORCE_FREE_ATTEMPTS: u32 = 5;
const BRUTE_FORCE_BASE_LOCK_SECS: u64 = 15;
const BRUTE_FORCE_MAX_LOCK_SECS: u64 = 900;
const BRUTE_FORCE_WINDOW_MINUTES: i64 = 30;

#[derive(Clone, Debug)]
struct LoginAttemptState {
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
    last_attempt_at: DateTime<Utc>,
    last_access_seq: u64,
}

#[derive(Debug, Default)]
struct LimiterTable {
    entries: HashMap<(String, String), LoginAttemptState>,
    next_seq: u64,
}

impl LimiterTable {
    /// 递增并返回单调访问序号，用于相同毫秒时间戳下精确执行最旧（LRU）淘汰。
    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }
}

/// 基于 `(username, client_ip)` 的内存登录防爆破指数退避限流器。
#[derive(Debug)]
pub struct LoginRateLimiter {
    max_keys: usize,
    table: Mutex<LimiterTable>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginRateLimiter {
    /// 创建使用默认 `10,000` 容量上限的防爆破限流器。
    pub fn new() -> Self {
        Self::with_capacity(MAX_BRUTE_FORCE_TRACKED_KEYS)
    }

    /// 创建指定容量上限（最小为 `1`）的防爆破限流器，便于压力与淘汰策略测试。
    pub fn with_capacity(max_keys: usize) -> Self {
        Self {
            max_keys: max_keys.max(1),
            table: Mutex::new(LimiterTable::default()),
        }
    }

    /// 返回当前内存中追踪的限流条目总数，供运维监控与测试断言容量边界。
    pub fn tracked_len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }

    /// 核验指定 `(username, client_ip)` 当前是否允许尝试登录；处于锁定期返回 `TooManyRequests`。
    pub fn check_allowed(
        &self,
        username: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(state) = guard.entries.get(&key)
            && let Some(until) = state.locked_until
        {
            let remaining = until.signed_duration_since(now).num_seconds();
            if remaining > 0 {
                return Err(ServerError::TooManyRequests {
                    retry_after_secs: remaining as u64,
                });
            }
        }
        if guard.entries.len() > self.max_keys {
            prune_stale_entries(&mut guard.entries, now);
        }
        Ok(())
    }

    /// 记录一次登录失败并在达到免费阈值后施加指数退避锁定（15s → 30s → 60s … 上限 900s）。
    ///
    /// 容量保护策略：
    /// 1. 表满且插入新键时，先清理所有已过锁定期且超出 30 分钟观察窗的条目；
    /// 2. 若仍满，优先淘汰最旧的一条未处于活跃锁定期的条目（防随机账号洪水冲掉已锁定目标）；
    /// 3. 仅当全表均为活跃锁定条目时，才淘汰最旧的单条记录，绝不执行全表清空。
    pub fn record_failure(&self, username: &str, client_ip: &str, now: DateTime<Utc>) {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if guard.entries.len() >= self.max_keys && !guard.entries.contains_key(&key) {
            prune_stale_entries(&mut guard.entries, now);
            if guard.entries.len() >= self.max_keys {
                evict_one_oldest(&mut guard.entries, now);
            }
        }

        let seq = guard.bump_seq();
        let entry = guard.entries.entry(key).or_insert(LoginAttemptState {
            failures: 0,
            locked_until: None,
            last_attempt_at: now,
            last_access_seq: seq,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_attempt_at = now;
        entry.last_access_seq = seq;
        if entry.failures >= BRUTE_FORCE_FREE_ATTEMPTS {
            let exponent = (entry.failures - BRUTE_FORCE_FREE_ATTEMPTS).min(10);
            let lock_secs = (BRUTE_FORCE_BASE_LOCK_SECS.saturating_mul(1u64 << exponent))
                .min(BRUTE_FORCE_MAX_LOCK_SECS);
            entry.locked_until = Some(now + chrono::TimeDelta::seconds(lock_secs as i64));
        }
    }

    /// 登录成功后立即清除该组合的失败计数与锁定状态。
    pub fn record_success(&self, username: &str, client_ip: &str) {
        let key = (username.to_ascii_lowercase(), client_ip.to_owned());
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entries.remove(&key);
    }
}

/// 清理已过锁定期且超出 30 分钟观察窗的限流记录，防止长时间运行内存滞留。
fn prune_stale_entries(
    entries: &mut HashMap<(String, String), LoginAttemptState>,
    now: DateTime<Utc>,
) {
    let cutoff = now - chrono::TimeDelta::minutes(BRUTE_FORCE_WINDOW_MINUTES);
    entries.retain(|_, state| is_actively_locked(state, now) || state.last_attempt_at > cutoff);
}

/// 当清理过期条目后仍达到容量上限时，单条淘汰最旧记录：优先淘汰未锁定条目，保护已锁定目标。
fn evict_one_oldest(
    entries: &mut HashMap<(String, String), LoginAttemptState>,
    now: DateTime<Utc>,
) {
    let victim_unlocked = entries
        .iter()
        .filter(|(_, state)| !is_actively_locked(state, now))
        .min_by_key(|(_, state)| (state.last_attempt_at, state.last_access_seq))
        .map(|(k, _)| k.clone());

    if let Some(victim) = victim_unlocked {
        entries.remove(&victim);
        return;
    }

    if let Some(victim_locked) = entries
        .iter()
        .min_by_key(|(_, state)| (state.last_attempt_at, state.last_access_seq))
        .map(|(k, _)| k.clone())
    {
        entries.remove(&victim_locked);
    }
}

/// 判断单条登录限流状态当前是否仍处于有效锁定退避期内。
fn is_actively_locked(state: &LoginAttemptState, now: DateTime<Utc>) -> bool {
    state.locked_until.is_some_and(|until| until > now)
}
