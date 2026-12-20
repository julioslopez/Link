//! Lightweight, zero-bloat local HTTP/1.1 + Server-Sent Events (SSE) server exposing
//! the embedded graphical UI (`assets/index.html`) and JSON control/CRUD endpoints
//! strictly on loopback (`127.0.0.1`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use plc_bridge_core::traits::TunnelConnector;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::controller::UiController;
use crate::diagnostics::UiLogLevel;
use crate::profile_store::{ProfileStoreError, StationFormInput, TlsVerifyRequest};

const INDEX_HTML: &str = include_str!("assets/index.html");
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;

/// Handle to a running local GUI HTTP/SSE server.
pub struct UiServerHandle {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl UiServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Starts the local graphical UI HTTP/SSE server bound to `bind_addr` (recommended `127.0.0.1:8787`).
pub async fn spawn_ui_server<C>(
    bind_addr: SocketAddr,
    controller: Arc<UiController<C>>,
) -> Result<UiServerHandle, std::io::Error>
where
    C: TunnelConnector + 'static,
{
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let shutdown = CancellationToken::new();
    let loop_shutdown = shutdown.clone();

    info!(%local_addr, "PLC Cloud Bridge local GUI server listening");

    let task = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = loop_shutdown.cancelled() => break,
                res = listener.accept() => res,
            };

            match accept_res {
                Ok((stream, _peer)) => {
                    let conn_ctrl = Arc::clone(&controller);
                    let conn_shutdown = loop_shutdown.child_token();
                    tokio::spawn(async move {
                        handle_http_connection(stream, conn_ctrl, conn_shutdown).await;
                    });
                }
                Err(err) => {
                    warn!(%err, "UI HTTP accept failed");
                }
            }
        }
    });

    Ok(UiServerHandle {
        local_addr,
        shutdown,
        task,
    })
}

async fn handle_http_connection<C>(
    stream: TcpStream,
    controller: Arc<UiController<C>>,
    shutdown: CancellationToken,
) where
    C: TunnelConnector + 'static,
{
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut request_line = String::new();
    match reader.read_line(&mut request_line).await {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];

    // Parse headers to determine Content-Length
    let mut content_length: usize = 0;
    loop {
        let mut header_line = String::new();
        match reader.read_line(&mut header_line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let trimmed = header_line.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        let _ = write_json_response(
            &mut write_half,
            413,
            "Payload Too Large",
            &json!({ "error": "request body exceeds 256 KiB limit" }),
        )
        .await;
        return;
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
        return;
    }

    let (path, query_str) = raw_target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((raw_target, None));

    // Handle SSE live event stream (`GET /api/events`)
    if method == "GET" && path == "/api/events" {
        handle_sse_stream(&mut write_half, controller, shutdown).await;
        return;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        let _ = write_response(
            &mut write_half,
            200,
            "OK",
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes(),
        )
        .await;
        return;
    }

    match (method, path) {
        ("GET", "/api/state") => {
            let state = controller.dashboard_state().await;
            let _ = write_json_response(&mut write_half, 200, "OK", &state).await;
        }
        ("GET", "/api/interfaces") => {
            let (diagnostics, interfaces) = controller.refresh_interfaces();
            let _ = write_json_response(
                &mut write_half,
                200,
                "OK",
                &json!({ "diagnostics": diagnostics, "interfaces": interfaces }),
            )
            .await;
        }
        ("GET", "/api/logs") => {
            let params = parse_query(query_str);
            let station = params.get("station").map(String::as_str);
            let level = params
                .get("level")
                .and_then(|v| UiLogLevel::from_str_opt(v));
            let entries = controller.logs().query(station, level);
            let _ = write_json_response(&mut write_half, 200, "OK", &entries).await;
        }
        ("POST", "/api/stations") => {
            match serde_json::from_slice::<StationFormInput>(&body) {
                Ok(input) => match controller.create_profile(&input).await {
                    Ok(created) => {
                        let _ = write_json_response(&mut write_half, 201, "Created", &created).await;
                    }
                    Err(err) => write_profile_error(&mut write_half, err).await,
                },
                Err(err) => {
                    let _ = write_json_response(
                        &mut write_half,
                        400,
                        "Bad Request",
                        &json!({ "error": format!("JSON inválido: {err}") }),
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/verify-tls") => {
            match serde_json::from_slice::<TlsVerifyRequest>(&body) {
                Ok(req) => {
                    let result = controller.verify_tls(&req).await;
                    let _ = write_json_response(&mut write_half, 200, "OK", &result).await;
                }
                Err(err) => {
                    let _ = write_json_response(
                        &mut write_half,
                        400,
                        "Bad Request",
                        &json!({ "error": format!("JSON inválido: {err}") }),
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/disconnect-all") => match controller.disconnect_all().await {
            Ok(()) => {
                let _ = write_json_response(&mut write_half, 200, "OK", &json!({ "status": "ok" }))
                    .await;
            }
            Err(err) => {
                let _ = write_json_response(
                    &mut write_half,
                    500,
                    "Internal Server Error",
                    &json!({ "error": err }),
                )
                .await;
            }
        },
        _ => {
            if let Some(rest) = path.strip_prefix("/api/stations/") {
                handle_station_route(method, rest, &body, &controller, &mut write_half).await;
            } else {
                let _ = write_json_response(
                    &mut write_half,
                    404,
                    "Not Found",
                    &json!({ "error": "route not found" }),
                )
                .await;
            }
        }
    }
}

async fn handle_station_route<C>(
    method: &str,
    rest: &str,
    body: &[u8],
    controller: &UiController<C>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) where
    C: TunnelConnector + 'static,
{
    let segments: Vec<String> = rest.split('/').map(percent_decode).collect();
    match (method, segments.as_slice()) {
        ("PUT", [station_id]) => match serde_json::from_slice::<StationFormInput>(body) {
            Ok(input) => match controller.update_profile(station_id, &input).await {
                Ok(updated) => {
                    let _ = write_json_response(writer, 200, "OK", &updated).await;
                }
                Err(err) => write_profile_error(writer, err).await,
            },
            Err(err) => {
                let _ = write_json_response(
                    writer,
                    400,
                    "Bad Request",
                    &json!({ "error": format!("JSON inválido: {err}") }),
                )
                .await;
            }
        },
        ("DELETE", [station_id]) => match controller.delete_profile(station_id).await {
            Ok(()) => {
                let _ = write_json_response(writer, 200, "OK", &json!({ "deleted": station_id }))
                    .await;
            }
            Err(err) => write_profile_error(writer, err).await,
        },
        ("POST", [station_id, action]) if action == "duplicate" => {
            match controller.duplicate_profile(station_id).await {
                Ok(dup) => {
                    let _ = write_json_response(writer, 201, "Created", &dup).await;
                }
                Err(err) => write_profile_error(writer, err).await,
            }
        }
        ("POST", [station_id, action]) if action == "connect" => {
            match controller.connect_station(station_id).await {
                Ok(()) => {
                    let _ = write_json_response(writer, 200, "OK", &json!({ "status": "connecting" }))
                        .await;
                }
                Err(err) => {
                    let _ = write_json_response(
                        writer,
                        400,
                        "Bad Request",
                        &json!({ "error": err }),
                    )
                    .await;
                }
            }
        }
        ("POST", [station_id, action]) if action == "disconnect" => {
            match controller.disconnect_station(station_id).await {
                Ok(()) => {
                    let _ = write_json_response(
                        writer,
                        200,
                        "OK",
                        &json!({ "status": "disconnected" }),
                    )
                    .await;
                }
                Err(err) => {
                    let _ = write_json_response(
                        writer,
                        400,
                        "Bad Request",
                        &json!({ "error": err }),
                    )
                    .await;
                }
            }
        }
        _ => {
            let _ = write_json_response(
                writer,
                404,
                "Not Found",
                &json!({ "error": "station route not found" }),
            )
            .await;
        }
    }
}

async fn handle_sse_stream<C>(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    controller: Arc<UiController<C>>,
    shutdown: CancellationToken,
) where
    C: TunnelConnector + 'static,
{
    let headers = "HTTP/1.1 200 OK\r\n\
                   Content-Type: text/event-stream\r\n\
                   Cache-Control: no-cache\r\n\
                   Connection: keep-alive\r\n\r\n";
    if writer.write_all(headers.as_bytes()).await.is_err() {
        return;
    }

    let mut rx = controller.subscribe_ui_events();
    let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = keepalive.tick() => {
                if writer.write_all(b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
            res = rx.recv() => match res {
                Ok(event) => {
                    if let Ok(json_str) = serde_json::to_string(&event) {
                        let msg = format!("data: {json_str}\n\n");
                        if writer.write_all(msg.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    debug!(skipped, "SSE UI subscriber lagged");
                }
                Err(_) => break,
            }
        }
    }
}

async fn write_profile_error(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    err: ProfileStoreError,
) {
    match err {
        ProfileStoreError::Validation(errors) => {
            let _ = write_json_response(
                writer,
                400,
                "Bad Request",
                &json!({ "error": "Validación fallida", "errors": errors }),
            )
            .await;
        }
        ProfileStoreError::NotFound(id) => {
            let _ = write_json_response(
                writer,
                404,
                "Not Found",
                &json!({ "error": format!("Estación '{id}' no encontrada") }),
            )
            .await;
        }
        ProfileStoreError::DuplicateId(id) => {
            let _ = write_json_response(
                writer,
                409,
                "Conflict",
                &json!({ "error": format!("Ya existe una estación con el ID '{id}'") }),
            )
            .await;
        }
        other => {
            let _ = write_json_response(
                writer,
                500,
                "Internal Server Error",
                &json!({ "error": other.to_string() }),
            )
            .await;
        }
    }
}

async fn write_json_response<T: serde::Serialize>(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    status: u16,
    reason: &str,
    payload: &T,
) -> Result<(), std::io::Error> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_response(writer, status, reason, "application/json; charset=utf-8", &body).await
}

async fn write_response(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), std::io::Error> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
