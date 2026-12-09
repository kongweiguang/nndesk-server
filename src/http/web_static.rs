//! 零安装 Web 主控端（`/web/`）静态资源托管模块。
//!
//! 关键安全与浏览器兼容设计：
//! - 支持显式 `--web-dir` 强校验（不存在即启动报错）与未配置时的按需探测（`./web` -> `../nndesk-web/dist`）；
//! - 严格校验相对路径并比对 `canonicalize` 前缀，彻底阻断 `..`、反斜杠与符号链接目录穿越；
//! - 为 `.wasm` / `.js` / `.webmanifest` 返回精准 MIME、`X-Content-Type-Options: nosniff`、`ETag` 缓存校验
//!   （支持 `If-None-Match` 返回 `304 Not Modified`）与 `Referrer-Policy: no-referrer`；
//! - 为 HTML 页面附加 `X-Frame-Options: DENY` 与兼容 `'wasm-unsafe-eval'` 的严格同源 CSP，防点击劫持与脚本注入。
//!
//! @author kongweiguang

use std::{
    fs,
    path::{Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

use axum::{
    body::Body,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use tracing::info;

use crate::{error::ServerError, http::AppState};

/// 单个静态 Web 资源允许读取的最大字节数（32 MiB），防止误放超大文件拖垮内存。
const MAX_WEB_ASSET_BYTES: u64 = 32 * 1024 * 1024;
/// 默认自动探测的 Web 静态目录候选顺序。
const DEFAULT_WEB_DIR_CANDIDATES: &[&str] = &["./web", "../nndesk-web/dist"];
/// HTML 响应统一使用的严格同源且兼容 WebAssembly 与 WebRTC/WebSocket 中继的 CSP 策略。
pub const WEB_HTML_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https: http: wss: ws:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// 解析最终生效的 Web 静态根目录（经 `canonicalize` 规范化）。
///
/// 规则：
/// - 若用户显式指定了 `web_dir`，则该路径必须存在且为目录，否则立即返回 `ServerError::Config`；
/// - 若未显式指定，则按顺序探测 `./web` 与 `../nndesk-web/dist`，存在目录时自动挂载，均不存在时返回 `Ok(None)`。
pub fn resolve_effective_web_dir(
    configured: Option<&Path>,
) -> Result<Option<PathBuf>, ServerError> {
    if let Some(path) = configured {
        let meta = fs::metadata(path).map_err(|err| {
            ServerError::Config(format!(
                "无法访问指定的 Web 静态目录 `{}`：{err}",
                path.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(ServerError::Config(format!(
                "指定的 Web 静态目录 `{}` 不是有效目录",
                path.display()
            )));
        }
        let canonical = fs::canonicalize(path).map_err(|err| {
            ServerError::Config(format!(
                "规范化 Web 静态目录 `{}` 失败：{err}",
                path.display()
            ))
        })?;
        info!(web_dir = %canonical.display(), "已启用显式配置的 Web 主控端静态目录");
        return Ok(Some(canonical));
    }

    for candidate in DEFAULT_WEB_DIR_CANDIDATES {
        let path = Path::new(candidate);
        if path.is_dir()
            && let Ok(canonical) = fs::canonicalize(path)
        {
            info!(
                web_dir = %canonical.display(),
                "已自动探测并挂载 Web 主控端静态目录"
            );
            return Ok(Some(canonical));
        }
    }

    Ok(None)
}

/// `GET /web`：已启用 Web 托管时永久重定向至 `/web/`，确保页面内相对路径 `./*` 正确解析到 `/web/` 命名空间下。
pub async fn redirect_web_root(State(state): State<AppState>) -> Result<Response, ServerError> {
    if state.web_dir.is_none() {
        return Err(ServerError::NotFound(
            "当前服务器未挂载 Web 主控端静态目录".to_owned(),
        ));
    }
    Ok(Redirect::permanent("/web/").into_response())
}

/// `GET/HEAD /web/`：返回托管目录下的 `index.html`。
pub async fn serve_web_index(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    serve_relative_asset(&state, "index.html", method == Method::HEAD, &headers).await
}

/// `GET/HEAD /web/{*path}`：安全解析并托管指定 Web 静态资源文件。
pub async fn serve_web_asset(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    AxumPath(rel_path): AxumPath<String>,
) -> Result<Response, ServerError> {
    let target = if rel_path.is_empty() || rel_path == "/" {
        "index.html"
    } else {
        rel_path.as_str()
    };
    serve_relative_asset(&state, target, method == Method::HEAD, &headers).await
}

/// 根据文件扩展名返回浏览器兼容的精确 `Content-Type`（严格满足 WASM/ESM/PWA 规范）。
pub fn content_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// 按资源易变程度返回 `Cache-Control`：无文件名哈希的入口 HTML、JS/CSS/WASM、Service Worker 与清单统一走
/// `no-cache`（配合 ETag 304 零字节协商），彻底消除升级部署后 JS 与 WASM 版本错配窗口。
pub fn cache_control_for_path(path: &Path) -> &'static str {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(
        file_name.as_deref(),
        Some("index.html" | "popup.html" | "sw.js" | "service-worker.js")
    ) {
        return "no-cache";
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm" | "webmanifest" | "js" | "mjs" | "css" | "wasm") => "no-cache",
        _ => "public, max-age=3600",
    }
}

/// 判断目标路径是否为需要附加防点击劫持与同源 CSP 头的 HTML 文档。
fn is_html_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"))
}

/// 安全解析相对路径并在 `web_dir` 根目录边界内读取返回静态文件（含 `ETag` 304 协商与安全响应头）。
async fn serve_relative_asset(
    state: &AppState,
    raw_rel: &str,
    head_only: bool,
    req_headers: &HeaderMap,
) -> Result<Response, ServerError> {
    let Some(root) = state.web_dir.as_deref() else {
        return Err(ServerError::NotFound(
            "当前服务器未挂载 Web 主控端静态目录".to_owned(),
        ));
    };

    let clean_rel = sanitize_relative_web_path(raw_rel)
        .ok_or_else(|| ServerError::NotFound("请求的静态资源路径无效".to_owned()))?;
    let candidate = root.join(&clean_rel);

    let canonical_target = tokio::fs::canonicalize(&candidate)
        .await
        .map_err(|_| ServerError::NotFound("请求的 Web 静态资源不存在".to_owned()))?;
    if !canonical_target.starts_with(root) {
        return Err(ServerError::NotFound(
            "请求的 Web 静态资源不存在".to_owned(),
        ));
    }

    let meta = tokio::fs::metadata(&canonical_target)
        .await
        .map_err(|_| ServerError::NotFound("请求的 Web 静态资源不存在".to_owned()))?;
    if !meta.is_file() {
        return Err(ServerError::NotFound(
            "请求的 Web 静态资源不存在".to_owned(),
        ));
    }
    if meta.len() > MAX_WEB_ASSET_BYTES {
        return Err(ServerError::Internal("静态资源文件超过大小上限".to_owned()));
    }

    let mime = content_type_for_path(&canonical_target);
    let cache = cache_control_for_path(&canonical_target);
    let is_html = is_html_path(&canonical_target);
    let etag = compute_file_etag(&meta);

    if let Some(etag_str) = etag.as_deref()
        && if_none_match_hits(req_headers, etag_str)
    {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::CACHE_CONTROL, HeaderValue::from_static(cache))
            .header(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            )
            .header(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
        if let Ok(etag_val) = HeaderValue::from_str(etag_str) {
            builder = builder.header(header::ETAG, etag_val);
        }
        if is_html {
            builder = attach_html_security_headers(builder);
        }
        return builder
            .body(Body::empty())
            .map_err(|err| ServerError::Internal(format!("构造 304 响应失败：{err}")));
    }

    let (body, content_len) = if head_only {
        (Body::empty(), meta.len())
    } else {
        let bytes = tokio::fs::read(&canonical_target)
            .await
            .map_err(|err| ServerError::Internal(format!("读取静态资源失败：{err}")))?;
        let actual_len = bytes.len() as u64;
        (Body::from(bytes), actual_len)
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .header(header::CACHE_CONTROL, HeaderValue::from_static(cache))
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
    if let Some(etag_str) = etag.as_deref()
        && let Ok(etag_val) = HeaderValue::from_str(etag_str)
    {
        builder = builder.header(header::ETAG, etag_val);
    }
    if is_html {
        builder = attach_html_security_headers(builder);
    }
    if let Ok(len_val) = HeaderValue::from_str(&content_len.to_string()) {
        builder = builder.header(header::CONTENT_LENGTH, len_val);
    }

    builder
        .body(body)
        .map_err(|err| ServerError::Internal(format!("构造静态文件响应失败：{err}")))
}

/// 为 HTML 文档响应附加 `X-Frame-Options: DENY` 与兼容 WASM 的同源 `Content-Security-Policy`。
fn attach_html_security_headers(
    builder: axum::http::response::Builder,
) -> axum::http::response::Builder {
    builder
        .header(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"))
        .header(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(WEB_HTML_CSP),
        )
}

/// 基于文件字节数与修改时间戳生成稳定的弱比较兼容 `ETag`（无需读取全文件内容即可命中 304）。
fn compute_file_etag(meta: &fs::Metadata) -> Option<String> {
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(format!(
        "\"{:x}-{:x}-{:x}\"",
        meta.len(),
        modified.as_secs(),
        modified.subsec_nanos()
    ))
}

/// 按 RFC 9110 弱比较语义核对 `If-None-Match` 是否命中当前资源 `ETag`。
fn if_none_match_hits(headers: &HeaderMap, current_etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let current_norm = current_etag.strip_prefix("W/").unwrap_or(current_etag);
    raw.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == "*" || trimmed.strip_prefix("W/").unwrap_or(trimmed) == current_norm
    })
}

/// 严格净化相对路径：拒绝空字节、反斜杠、`..` 与根路径前缀，仅放行纯正常子路径段。
fn sanitize_relative_web_path(raw: &str) -> Option<PathBuf> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::from("index.html"));
    }
    let mut sanitized = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => sanitized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if sanitized.as_os_str().is_empty() {
        None
    } else {
        Some(sanitized)
    }
}
