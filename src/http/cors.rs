//! 受控 CORS 中间件：支持独立静态 CDN 部署 `nndesk-web` 跨域调用 `/api/v1/*`。
//!
//! 安全边界：
//! - 默认未配置 `--cors-allow-origin` 时完全不附加任何 CORS 头（严格同源）；
//! - 仅对 `/api/` 路由生效，按配置白名单精确匹配源站（或显式配置 `*`），绝不盲目反射任意 `Origin`；
//! - `OPTIONS` 预检命中允许源站返回 `204 No Content`，命中未授权源站返回 `403 Forbidden` 且不附带 ACAO。
//!
//! @author kongweiguang

use axum::{
    body::Body,
    extract::{Request, State},
    http::{
        HeaderValue, Method, StatusCode,
        header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
            ORIGIN, VARY,
        },
    },
    middleware::Next,
    response::Response,
};

use crate::http::AppState;

const ALLOWED_METHODS: &str = "GET, POST, PATCH, DELETE, OPTIONS";
const ALLOWED_HEADERS: &str = "Authorization, Content-Type";
const EXPOSED_HEADERS: &str = "Retry-After";
const PREFLIGHT_MAX_AGE: &str = "600";

/// Axum 中间件：依据 `config.cors_allow_origins` 为 `/api/*` 请求处理 CORS 预检与响应头注入。
pub async fn cors_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let allow_list = &state.config.cors_allow_origins;
    if allow_list.is_empty() || !req.uri().path().starts_with("/api/") {
        return next.run(req).await;
    }

    let request_origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .map(str::to_owned);

    let matched_origin = request_origin
        .as_deref()
        .and_then(|origin| match_allowed_origin(origin, allow_list));

    if req.method() == Method::OPTIONS && request_origin.is_some() {
        return build_preflight_response(matched_origin.as_deref());
    }

    let mut response = next.run(req).await;
    if let Some(allowed) = matched_origin {
        attach_cors_headers(&mut response, &allowed);
    } else if request_origin.is_some() {
        ensure_vary_origin(&mut response);
    }
    response
}

/// 按白名单匹配请求 `Origin`，支持精确源站匹配与显式 `*` 通配符。
fn match_allowed_origin(request_origin: &str, allow_list: &[String]) -> Option<String> {
    let normalized = request_origin.trim_end_matches('/');
    for candidate in allow_list {
        if candidate == "*" {
            return Some("*".to_owned());
        }
        if candidate.eq_ignore_ascii_case(normalized) {
            return Some(normalized.to_owned());
        }
    }
    None
}

/// 构造 `OPTIONS` 预检响应：允许源站返回 `204` 并附带完整预检头，未授权源站返回 `403`。
fn build_preflight_response(matched_origin: Option<&str>) -> Response {
    let Some(allowed) = matched_origin else {
        let mut resp = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
        ensure_vary_origin(&mut resp);
        return resp;
    };

    let mut resp = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOWED_METHODS),
        )
        .header(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(ALLOWED_HEADERS),
        )
        .header(
            ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static(PREFLIGHT_MAX_AGE),
        )
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()));
    attach_cors_headers(&mut resp, allowed);
    resp
}

/// 为已放行响应附加 `Access-Control-Allow-Origin`、`Access-Control-Expose-Headers` 与 `Vary: Origin`。
fn attach_cors_headers(response: &mut Response, allowed_origin: &str) {
    if let Ok(origin_val) = HeaderValue::from_str(allowed_origin) {
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
    }
    response.headers_mut().insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(EXPOSED_HEADERS),
    );
    ensure_vary_origin(response);
}

/// 确保响应头包含 `Vary: Origin`，防止代理/CDN 将某个源站的 CORS 响应误缓存给其他源站。
fn ensure_vary_origin(response: &mut Response) {
    let already_has_origin = response
        .headers()
        .get_all(VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("origin"))
        });
    if !already_has_origin {
        response
            .headers_mut()
            .append(VARY, HeaderValue::from_static("Origin"));
    }
}
