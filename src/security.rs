//! 服务端密码学原语：Argon2id v19 密码哈希/恒定时间核验、随机 Bearer Token 签发与 BLAKE3 摘要。
//!
//! 关键安全边界：
//! - 密码哈希使用 16 字节密码学随机盐 + Argon2id v19，`Zeroizing` 自动清零敏感派生缓冲区；
//! - 核验阶段强制限制磁盘 PHC 串的 `memory_kib`/`iterations`/`parallelism` 上限，防 DoS 攻击；
//! - 会话 Bearer Token 为 32 字节密码学随机数（URL-safe Base64），数据库仅存其 BLAKE3 哈希。
//!
//! @author kongweiguang

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use zeroize::Zeroizing;

use crate::{domain::validate_password, error::ServerError};

const ARGON2_SALT_BYTES: usize = 16;
const ARGON2_OUTPUT_BYTES: usize = 32;
const BEARER_TOKEN_RANDOM_BYTES: usize = 32;
const BEARER_TOKEN_PREFIX: &str = "nnds_";

/// 生产默认 Argon2id 参数（19 MiB 内存、2 轮迭代、1 并行度，OWASP 推荐基线）。
const DEFAULT_MEMORY_KIB: u32 = 19_456;
const DEFAULT_ITERATIONS: u32 = 2;
const DEFAULT_PARALLELISM: u32 = 1;

/// 核验阶段允许的最大 Argon2id 代价上限，防止异常篡改记录触发 OOM。
const MAX_VERIFY_MEMORY_KIB: u32 = 256 * 1024;
const MAX_VERIFY_ITERATIONS: u32 = 32;
const MAX_VERIFY_PARALLELISM: u32 = 16;

/// Argon2id 抗暴力破解代价参数。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasswordHashParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for PasswordHashParams {
    /// 返回生产级默认 Argon2id 参数。
    fn default() -> Self {
        Self {
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

impl PasswordHashParams {
    /// 校验并构造 Argon2id 代价参数，拒绝超出安全内存/算力上限的配置。
    pub fn validated(self) -> Result<Self, ServerError> {
        if self.memory_kib > MAX_VERIFY_MEMORY_KIB
            || self.iterations > MAX_VERIFY_ITERATIONS
            || self.parallelism > MAX_VERIFY_PARALLELISM
        {
            return Err(ServerError::Crypto(
                "Argon2id 参数超出安全运行上限".to_owned(),
            ));
        }
        Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(ARGON2_OUTPUT_BYTES),
        )
        .map_err(|err| ServerError::Crypto(format!("Argon2id 参数无效：{err}")))?;
        Ok(self)
    }
}

/// 生成密码学随机盐并计算标准 Argon2id v19 PHC 哈希字符串（`$argon2id$v=19$...`）。
pub fn hash_password(
    password: &str,
    params: PasswordHashParams,
) -> Result<Zeroizing<String>, ServerError> {
    validate_password(password)?;
    let checked = params.validated()?;
    let mut salt = [0u8; ARGON2_SALT_BYTES];
    getrandom::fill(&mut salt)
        .map_err(|err| ServerError::Crypto(format!("生成随机密码盐失败：{err}")))?;
    let digest = derive_argon2id(password.as_bytes(), &salt, checked)?;
    let salt_b64 = STANDARD_NO_PAD.encode(salt);
    let hash_b64 = STANDARD_NO_PAD.encode(digest.as_slice());
    let phc = format!(
        "$argon2id$v=19$m={},t={},p={}${salt_b64}${hash_b64}",
        checked.memory_kib, checked.iterations, checked.parallelism
    );
    Ok(Zeroizing::new(phc))
}

/// 以恒定时间核验明文密码是否与已存储的 Argon2id v19 PHC 哈希匹配。
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, ServerError> {
    if password.is_empty() || password.len() > crate::domain::MAX_PASSWORD_BYTES {
        return Ok(false);
    }
    let parsed = parse_phc_argon2id(phc_hash)?;
    let computed = derive_argon2id(password.as_bytes(), &parsed.salt, parsed.params)?;
    Ok(constant_time_eq(
        computed.as_slice(),
        parsed.expected_hash.as_slice(),
    ))
}

/// 使用与当前服务端相同的 Argon2id 参数构造预置虚拟密码哈希，供未知用户名登录分支执行同成本校验，
/// 消除账号存在与否导致的 ~30ms 用户名枚举时序侧信道。
pub fn build_dummy_password_hash(params: PasswordHashParams) -> Result<String, ServerError> {
    let checked = params.validated()?;
    // 固定 16 字节非敏感域分离盐：仅用于同参数空转耗时对齐，绝不对应任何真实用户凭据。
    const DUMMY_SALT: [u8; ARGON2_SALT_BYTES] = *b"nndesk-dummy-slt";
    let digest = derive_argon2id(b"nndesk-timing-guard-placeholder", &DUMMY_SALT, checked)?;
    let salt_b64 = STANDARD_NO_PAD.encode(DUMMY_SALT);
    let hash_b64 = STANDARD_NO_PAD.encode(digest.as_slice());
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${salt_b64}${hash_b64}",
        checked.memory_kib, checked.iterations, checked.parallelism
    ))
}

/// 签发新的 32 字节密码学随机 Bearer Token，并返回 `(明文 Token, 持久化 BLAKE3 十六进制摘要)`。
pub fn issue_bearer_token() -> Result<(Zeroizing<String>, String), ServerError> {
    let mut random_bytes = Zeroizing::new([0u8; BEARER_TOKEN_RANDOM_BYTES]);
    getrandom::fill(random_bytes.as_mut())
        .map_err(|err| ServerError::Crypto(format!("生成会话随机令牌失败：{err}")))?;
    let token = Zeroizing::new(format!(
        "{BEARER_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(random_bytes.as_slice())
    ));
    let token_hash = hash_bearer_token(token.as_str());
    Ok((token, token_hash))
}

/// 使用域分离前缀计算 Bearer Token 的不可逆 BLAKE3 十六进制摘要，数据库仅落盘此值。
pub fn hash_bearer_token(token: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nndesk-server:session-bearer-token:v1:");
    hasher.update(token.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// 恒定时间比较两个字节切片，避免时序侧信道泄露密钥、哈希或邀请码。
pub fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

struct ParsedPhc {
    params: PasswordHashParams,
    salt: Vec<u8>,
    expected_hash: Zeroizing<Vec<u8>>,
}

/// 解析并校验 `$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>` 字符串。
fn parse_phc_argon2id(phc: &str) -> Result<ParsedPhc, ServerError> {
    let parts: Vec<&str> = phc.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" || parts[2] != "v=19" {
        return Err(ServerError::Crypto(
            "密码哈希格式非 Argon2id v19".to_owned(),
        ));
    }

    let mut memory_kib = None;
    let mut iterations = None;
    let mut parallelism = None;
    for pair in parts[3].split(',') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(ServerError::Crypto("Argon2id 参数段格式损坏".to_owned()));
        };
        let parsed = value
            .parse::<u32>()
            .map_err(|_| ServerError::Crypto("Argon2id 参数非合法无符号整数".to_owned()))?;
        match key {
            "m" => memory_kib = Some(parsed),
            "t" => iterations = Some(parsed),
            "p" => parallelism = Some(parsed),
            _ => return Err(ServerError::Crypto("Argon2id 参数包含未知键".to_owned())),
        }
    }

    let params = PasswordHashParams {
        memory_kib: memory_kib
            .ok_or_else(|| ServerError::Crypto("Argon2id 缺少内存参数 m".to_owned()))?,
        iterations: iterations
            .ok_or_else(|| ServerError::Crypto("Argon2id 缺少迭代参数 t".to_owned()))?,
        parallelism: parallelism
            .ok_or_else(|| ServerError::Crypto("Argon2id 缺少并行参数 p".to_owned()))?,
    }
    .validated()?;

    let salt = STANDARD_NO_PAD
        .decode(parts[4])
        .map_err(|err| ServerError::Crypto(format!("解码密码盐失败：{err}")))?;
    if salt.len() < 8 {
        return Err(ServerError::Crypto("密码盐长度不足 8 字节".to_owned()));
    }
    let expected_hash = Zeroizing::new(
        STANDARD_NO_PAD
            .decode(parts[5])
            .map_err(|err| ServerError::Crypto(format!("解码密码哈希失败：{err}")))?,
    );
    if expected_hash.len() != ARGON2_OUTPUT_BYTES {
        return Err(ServerError::Crypto("密码哈希长度不等于 32 字节".to_owned()));
    }

    Ok(ParsedPhc {
        params,
        salt,
        expected_hash,
    })
}

/// 执行 Argon2id v19 派生并将输出存入 `Zeroizing` 缓冲区。
fn derive_argon2id(
    password: &[u8],
    salt: &[u8],
    params: PasswordHashParams,
) -> Result<Zeroizing<[u8; ARGON2_OUTPUT_BYTES]>, ServerError> {
    let algo_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(ARGON2_OUTPUT_BYTES),
    )
    .map_err(|err| ServerError::Crypto(format!("构建 Argon2id 参数失败：{err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, algo_params);
    let mut output = Zeroizing::new([0u8; ARGON2_OUTPUT_BYTES]);
    argon2
        .hash_password_into(password, salt, output.as_mut())
        .map_err(|err| ServerError::Crypto(format!("执行 Argon2id 哈希失败：{err}")))?;
    Ok(output)
}
