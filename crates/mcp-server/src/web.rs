use crate::{tools, transport::AgentClient};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
};

const INDEX_HTML: &str = include_str!("../web/index.html");
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

struct WebState {
    client: Mutex<AgentClient>,
    artifacts_dir: PathBuf,
}

pub fn run_web_server(
    host: &str,
    port: u16,
    client: AgentClient,
    artifacts_dir: PathBuf,
    open_browser: bool,
) -> Result<()> {
    let bind = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind)?;
    let url = format!("http://{bind}");
    eprintln!("Ai-MCP-Dump Web UI running at {url}");
    eprintln!("Artifacts directory: {}", artifacts_dir.display());
    eprintln!("Press Ctrl+C to stop.");

    if open_browser {
        try_open_browser(&url);
    }

    let state = Arc::new(WebState {
        client: Mutex::new(client),
        artifacts_dir,
    });

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _ = handle_connection(stream, &st);
        });
    }
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/c", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn handle_connection(mut stream: TcpStream, state: &WebState) -> Result<()> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_ascii_whitespace().collect();
    if parts.len() < 2 {
        return send_json(&mut stream, 400, &json!({ "ok": false, "error": "bad request" }));
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_length = 0usize;
    let mut header_line = String::new();
    loop {
        header_line.clear();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((k, v)) = header_line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        return send_json(
            &mut stream,
            413,
            &json!({ "ok": false, "error": "request body too large" }),
        );
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_bytes(&mut stream, 200, "text/html; charset=utf-8", INDEX_HTML.as_bytes(), None)
        }
        ("GET", "/api/health") => send_json(
            &mut stream,
            200,
            &json!({
                "ok": true,
                "service": "ai-mcp-dump-web",
                "version": env!("CARGO_PKG_VERSION")
            }),
        ),
        ("GET", "/api/mcp-config") => {
            let config = build_mcp_config(state)?;
            send_json(&mut stream, 200, &json!({ "ok": true, "config": config }))
        }
        ("POST", "/api/tool") => {
            let parsed: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return send_json(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let Some(name) = parsed.get("name").and_then(Value::as_str) else {
                return send_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "missing 'name'" }),
                );
            };
            let args = parsed.get("arguments").cloned().unwrap_or_else(|| json!({}));

            let mut client = state
                .client
                .lock()
                .map_err(|_| anyhow::anyhow!("internal lock poisoned"))?;
            match tools::call_tool(name, &args, &mut client, &state.artifacts_dir) {
                Ok(data) => send_json(&mut stream, 200, &json!({ "ok": true, "data": data })),
                Err(e) => send_json(
                    &mut stream,
                    200,
                    &json!({ "ok": false, "error": e.to_string() }),
                ),
            }
        }
        ("GET", "/api/artifacts/file") => serve_artifact_file(&mut stream, &state.artifacts_dir, query),
        _ => send_json(
            &mut stream,
            404,
            &json!({ "ok": false, "error": "not found" }),
        ),
    }
}

fn build_mcp_config(state: &WebState) -> Result<Value> {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "ai-dump-mcp".to_owned());
    let client = state.client.lock().map_err(|_| anyhow::anyhow!("internal lock poisoned"))?;
    let mut args = vec![
        "--mode".to_owned(),
        "lan".to_owned(),
        "--discovery-port".to_owned(),
        client.default_discovery_port().to_string(),
        "--artifacts".to_owned(),
        std::path::absolute(&state.artifacts_dir)?.to_string_lossy().into_owned(),
    ];
    if let Some(ep) = client.active_endpoint() {
        args.push("--tcp".to_owned());
        args.push(ep.to_owned());
    }
    if let Some(tok) = client.active_token() {
        args.push("--token".to_owned());
        args.push(tok.to_owned());
    }
    Ok(json!({
        "mcpServers": {
            "ai-mcp-dump": {
                "command": exe,
                "args": args
            }
        }
    }))
}

fn serve_artifact_file(stream: &mut TcpStream, artifacts_dir: &Path, query: &str) -> Result<()> {
    let session = query_param(query, "session").unwrap_or_default();
    let file = query_param(query, "file").unwrap_or_default();
    if session.is_empty() || file.is_empty() {
        return send_json(
            stream,
            400,
            &json!({ "ok": false, "error": "session and file query params required" }),
        );
    }
    if !artifacts_dir.exists() {
        return send_json(stream, 404, &json!({ "ok": false, "error": "artifacts dir missing" }));
    }
    let canon_root = fs::canonicalize(artifacts_dir)?;
    let target = canon_root.join(&session).join(&file);
    let canon_target = match fs::canonicalize(&target) {
        Ok(p) => p,
        Err(_) => return send_json(stream, 404, &json!({ "ok": false, "error": "file not found" })),
    };
    ensure!(
        canon_target.starts_with(&canon_root) && canon_target.is_file(),
        "invalid artifact path"
    );
    let bytes = fs::read(&canon_target)?;
    let content_type = if file.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let safe_name: String = file
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    let header = format!("Content-Disposition: attachment; filename=\"{safe_name}\"\r\n");
    send_bytes(stream, 200, content_type, &bytes, Some(&header))
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn send_json(stream: &mut TcpStream, status: u16, body: &Value) -> Result<()> {
    let encoded = serde_json::to_vec(body)?;
    send_bytes(stream, status, "application/json; charset=utf-8", &encoded, None)
}

fn send_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: Option<&str>,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let extra = extra_headers.unwrap_or("");
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_query_params() {
        let q = "session=123_libUE4.so&file=libUE4%20copy.so";
        assert_eq!(query_param(q, "session").as_deref(), Some("123_libUE4.so"));
        assert_eq!(query_param(q, "file").as_deref(), Some("libUE4 copy.so"));
        assert_eq!(query_param(q, "missing"), None);
    }
}
