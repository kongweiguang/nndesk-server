//! 登录防爆破指数退避限流器与账号注册速率限制器：防止撞库、邀请码爆破、大容量淘汰绕过与 Argon2id CPU 洪泛。
//!
//! 关键安全设计：
//! - 达到容量上限（默认 `10,000`）时严禁全表清空，杜绝攻击者用海量随机用户名或伪造键冲掉已锁定条目；
//! - 登录防爆破淘汰分三级执行：先清理过期条目 -> 再优先淘汰最旧未锁定条目 -> 仅全表锁定才淘汰最旧单条；
//! - 注册限流采用单 IP 滑动时间窗（默认每 15 分钟最多 10 次），拦截开放注册 Argon2id 算力洪泛。
//!
//! @author kongweiguang

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
};

use chrono::{DateTime, TimeDelta, Utc};

use crate::error::ServerError;

/// 默认最大追踪 `(username, client_ip)` 登录限流条目数上限。
pub const MAX_BRUTE_FORCE_TRACKED_KEYS: usize = 10_000;
/// 默认单 IP 在注册时间窗内允许的最大注册请求次数。
pub const DEFAULT_REGISTER_MAX_PER_WINDOW: usize = 10;
/// 默认注册速率限制滑动时间窗长度（15 分钟）。
pub const DEFAULT_REGISTER_WINDOW_SECS: i64 = 15 * 60;
/// 注册速率限制器最多追踪的独立客户端 IP 数量上限。
pub const MAX_REGISTER_TRACKED_IPS: usize = 10_000;

const BRUTE_FORCE_FREE_ATTEMPTS: u32 = 5;
const BRUTE_FORCE_BASE_LOCK_SECS: u64 = 15;
const BRUTE_FORCE_MAX_LOCK_SECS: u64 = 900;
const BRUTE_FORCE_WINDOW_MINUTES: i64 = 30;
const MAX_SUBJECT_KEY_BYTES: usize = 128;

/// 将限流主体键规范化为小写并限制最大字节长度，防止超长异常输入放大限流表内存占用。
fn normalize_subject_key(subject: &str) -> String {
    let trimmed = subject.trim();
    let mut end = trimmed.len().min(MAX_SUBJECT_KEY_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_ascii_lowercase()
}

/// 将客户端 IP 规范化为限流桶键：非环回 IPv6 按 `/64` 前缀归并，防止单 `/64` 分配段轮换后缀绕过限流。
pub fn normalize_rate_limit_ip(client_ip: &str) -> String {
    let trimmed = client_ip.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip.to_canonical() {
            IpAddr::V4(v4) => return v4.to_string(),
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    return v6.to_string();
                }
                let segs = v6.segments();
                return format!(
                    "{:x}:{:x}:{:x}:{:x}::/64",
                    segs[0], segs[1], segs[2], segs[3]
                );
            }
        }
    }
    normalize_subject_key(trimmed)
}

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

/// 基于 `(username, client_ip)` 的内存登录/邀请码防爆破指数退避限流器。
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

    /// 核验指定 `(subject, client_ip)` 当前是否允许尝试；处于锁定期返回 `TooManyRequests`。
    pub fn check_allowed(
        &self,
        username: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ServerError> {
        let key = (
            normalize_subject_key(username),
            normalize_rate_limit_ip(client_ip),
        );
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

    /// 记录一次失败并在达到免费阈值后施加指数退避锁定（15s → 30s → 60s … 上限 900s）。
    ///
    /// 容量保护与观察窗重置策略：
    /// 1. 若已有记录已过锁定期且距上次尝试超过 30 分钟观察窗，则清零陈旧失败计数，避免陈年失误直接触发锁定；
    /// 2. 表满且插入新键时，先清理所有已过锁定期且超出 30 分钟观察窗的条目；
    /// 3. 若仍满，优先淘汰最旧的一条未处于活跃锁定期的条目（防随机账号洪水冲掉已锁定目标）；
    /// 4. 仅当全表均为活跃锁定条目时，才淘汰最旧的单条记录，绝不执行全表清空。
    pub fn record_failure(&self, username: &str, client_ip: &str, now: DateTime<Utc>) {
        let key = (
            normalize_subject_key(username),
            normalize_rate_limit_ip(client_ip),
        );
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
        let stale_cutoff = now - TimeDelta::minutes(BRUTE_FORCE_WINDOW_MINUTES);
        let entry = guard.entries.entry(key).or_insert(LoginAttemptState {
            failures: 0,
            locked_until: None,
            last_attempt_at: now,
            last_access_seq: seq,
        });
        if !is_actively_locked(entry, now) && entry.last_attempt_at <= stale_cutoff {
            entry.failures = 0;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_attempt_at = now;
        entry.last_access_seq = seq;
        if entry.failures >= BRUTE_FORCE_FREE_ATTEMPTS {
            let exponent = (entry.failures - BRUTE_FORCE_FREE_ATTEMPTS).min(10);
            let lock_secs = (BRUTE_FORCE_BASE_LOCK_SECS.saturating_mul(1u64 << exponent))
                .min(BRUTE_FORCE_MAX_LOCK_SECS);
            entry.locked_until = Some(now + TimeDelta::seconds(lock_secs as i64));
        }
    }

    /// 认证或校验成功后立即清除该组合的失败计数与锁定状态。
    pub fn record_success(&self, username: &str, client_ip: &str) {
        let key = (
            normalize_subject_key(username),
            normalize_rate_limit_ip(client_ip),
        );
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entries.remove(&key);
    }
}

#[derive(Clone, Debug)]
struct RegisterIpBucket {
    timestamps: VecDeque<DateTime<Utc>>,
    last_attempt_at: DateTime<Utc>,
    last_access_seq: u64,
}

#[derive(Debug, Default)]
struct RegisterTable {
    buckets: HashMap<String, RegisterIpBucket>,
    next_seq: u64,
}

impl RegisterTable {
    /// 递增并返回单调序号，供注册限流桶执行确定性 LRU 单条淘汰。
    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }
}

/// 基于单 `client_ip` 滑动时间窗的账号注册速率限制器，防开放注册 Argon2id CPU 洪泛与恶意灌库。
#[derive(Debug)]
pub struct RegisterRateLimiter {
    max_per_window: usize,
    window: TimeDelta,
    max_keys: usize,
    table: Mutex<RegisterTable>,
}

impl Default for RegisterRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RegisterRateLimiter {
    /// 创建默认配置（每 IP 每 15 分钟最多 10 次注册，最多追踪 10,000 个 IP）的注册限流器。
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_REGISTER_MAX_PER_WINDOW,
            DEFAULT_REGISTER_WINDOW_SECS,
            MAX_REGISTER_TRACKED_IPS,
        )
    }

    /// 使用自定义窗口上限、窗口时长（秒）与追踪容量构造注册限流器，便于边界与压测复用。
    pub fn with_limits(max_per_window: usize, window_secs: i64, max_keys: usize) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window: TimeDelta::seconds(window_secs.max(1)),
            max_keys: max_keys.max(1),
            table: Mutex::new(RegisterTable::default()),
        }
    }

    /// 返回当前内存中追踪的客户端 IP 桶数量。
    pub fn tracked_len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .buckets
            .len()
    }

    /// 只读核验指定 `client_ip` 当前是否已触及注册窗口配额上限，不消耗配额。
    pub fn check_allowed(&self, client_ip: &str, now: DateTime<Utc>) -> Result<(), ServerError> {
        let ip_key = normalize_rate_limit_ip(client_ip);
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = now - self.window;
        if let Some(bucket) = guard.buckets.get_mut(&ip_key) {
            prune_bucket_timestamps(bucket, cutoff);
            if bucket.timestamps.len() >= self.max_per_window {
                let retry_after_secs = compute_retry_after_secs(bucket, now, self.window);
                return Err(ServerError::TooManyRequests { retry_after_secs });
            }
        }
        Ok(())
    }

    /// 核验并原子消耗一次单 `client_ip` 注册配额；超限时返回 `TooManyRequests` 与精确 `retry_after_secs`。
    ///
    /// 容量保护策略：达到 `max_keys` 时先清理全部已空桶，仍满时仅淘汰最旧单条 IP 记录，绝不全表清空。
    pub fn check_and_record(&self, client_ip: &str, now: DateTime<Utc>) -> Result<(), ServerError> {
        let ip_key = normalize_rate_limit_ip(client_ip);
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = now - self.window;

        if guard.buckets.len() >= self.max_keys && !guard.buckets.contains_key(&ip_key) {
            prune_stale_register_buckets(&mut guard.buckets, cutoff);
            if guard.buckets.len() >= self.max_keys {
                evict_one_oldest_register_bucket(&mut guard.buckets, self.max_per_window);
            }
        }

        let seq = guard.bump_seq();
        let bucket = guard
            .buckets
            .entry(ip_key)
            .or_insert_with(|| RegisterIpBucket {
                timestamps: VecDeque::with_capacity(self.max_per_window),
                last_attempt_at: now,
                last_access_seq: seq,
            });
        prune_bucket_timestamps(bucket, cutoff);
        if bucket.timestamps.len() >= self.max_per_window {
            let retry_after_secs = compute_retry_after_secs(bucket, now, self.window);
            return Err(ServerError::TooManyRequests { retry_after_secs });
        }
        bucket.timestamps.push_back(now);
        bucket.last_attempt_at = now;
        bucket.last_access_seq = seq;
        Ok(())
    }
}

/// 清理单个注册桶中早于滑动窗口边界的历史时间戳。
fn prune_bucket_timestamps(bucket: &mut RegisterIpBucket, cutoff: DateTime<Utc>) {
    while bucket.timestamps.front().is_some_and(|&ts| ts <= cutoff) {
        bucket.timestamps.pop_front();
    }
}

/// 计算距离当前桶释放最早一条窗口配额还需等待的秒数（至少返回 1 秒）。
fn compute_retry_after_secs(
    bucket: &RegisterIpBucket,
    now: DateTime<Utc>,
    window: TimeDelta,
) -> u64 {
    bucket
        .timestamps
        .front()
        .map(|&oldest| {
            let unlock_at = oldest + window;
            unlock_at.signed_duration_since(now).num_seconds().max(1) as u64
        })
        .unwrap_or(1)
}

/// 清理所有滑动窗口已归零的注册限流桶。
fn prune_stale_register_buckets(
    buckets: &mut HashMap<String, RegisterIpBucket>,
    cutoff: DateTime<Utc>,
) {
    buckets.retain(|_, bucket| {
        prune_bucket_timestamps(bucket, cutoff);
        !bucket.timestamps.is_empty()
    });
}

/// 当注册限流桶表满时优先淘汰最旧的未满配额桶，避免攻击者用随机 IP 冲掉已被限流的洪泛源 IP。
fn evict_one_oldest_register_bucket(
    buckets: &mut HashMap<String, RegisterIpBucket>,
    max_per_window: usize,
) {
    let victim_unthrottled = buckets
        .iter()
        .filter(|(_, bucket)| bucket.timestamps.len() < max_per_window)
        .min_by_key(|(_, bucket)| (bucket.last_attempt_at, bucket.last_access_seq))
        .map(|(ip, _)| ip.clone());

    if let Some(victim) = victim_unthrottled {
        buckets.remove(&victim);
        return;
    }

    if let Some(victim) = buckets
        .iter()
        .min_by_key(|(_, bucket)| (bucket.last_attempt_at, bucket.last_access_seq))
        .map(|(ip, _)| ip.clone())
    {
        buckets.remove(&victim);
    }
}

/// 清理已过锁定期且超出 30 分钟观察窗的登录限流记录，防止长时间运行内存滞留。
fn prune_stale_entries(
    entries: &mut HashMap<(String, String), LoginAttemptState>,
    now: DateTime<Utc>,
) {
    let cutoff = now - TimeDelta::minutes(BRUTE_FORCE_WINDOW_MINUTES);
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
