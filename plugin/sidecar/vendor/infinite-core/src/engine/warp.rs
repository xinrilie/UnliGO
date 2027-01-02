#![forbid(unsafe_code)]

use super::net::{drop_gate_tunnels, parse_trace_field, run_clean_async};
use super::{TRACE, WARP_PORT, load_saved, st, state_dir, warp_stable};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The in-process WARP tunnel always listens on port 40001.
pub(super) fn warp_live_port() -> u16 {
    WARP_PORT
}

pub(super) fn warp_proxy() -> String {
    format!("http://127.0.0.1:{}", warp_live_port())
}

const WARP_STATE_FILE: &str = "warp.json";
const WARP_CONF_FILE: &str = "warp.conf";
const WARP_LOG_FILE: &str = "warp.log";

/// Current WARP log path, shared with diagnostics.
pub(super) fn log_path() -> PathBuf {
    state_dir().join(WARP_LOG_FILE)
}

/// Moves profile/config/log files left by older builds under their deprecated `warp-direct.*`
/// names once, so an existing WARP registration survives the upgrade.
fn migrate_legacy_state() {
    for (old, new) in [
        ("warp-direct.json", WARP_STATE_FILE),
        ("warp-direct.conf", WARP_CONF_FILE),
        ("warp-direct.log", WARP_LOG_FILE),
    ] {
        let old_f = state_dir().join(old);
        let new_f = state_dir().join(new);
        if old_f.exists() && !new_f.exists() {
            let _ = std::fs::rename(old_f, new_f);
        }
    }
}

fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.000Z")
}

pub(super) async fn stop_warp() {
    tokio::task::spawn_blocking(crate::warp_tunnel::stop_active)
        .await
        .ok();
    if warp_stable() {
        drop_gate_tunnels();
    }
}

pub(crate) fn ready_probe(port: u16, timeout_ms: u64) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    if stream
        .write_all(b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\nHost: www.cloudflare.com:443\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 32];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

fn read_warp_log() -> String {
    std::fs::read_to_string(log_path()).unwrap_or_default()
}

/// The last lines of the tunnel log without its `DEBUG:` and timestamp prefixes, for messages.
fn tail_warp_log() -> String {
    let log = read_warp_log();
    let lines: Vec<_> = log.trim().lines().map(clean_log_line).collect();
    let start = lines.len().saturating_sub(2);
    lines[start..].join(" / ")
}

fn clean_log_line(line: &str) -> &str {
    let l = line.strip_prefix("DEBUG: ").unwrap_or(line);
    let mut parts = l.splitn(3, ' ');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(date), Some(_time), Some(rest)) if date.len() == 10 && date.as_bytes()[4] == b'/' => rest,
        _ => l,
    }
}

pub(crate) const WARP_MTU: u16 = 1280;
pub(crate) const WARP_KEEPALIVE_SECS: u16 = 15;

/// Networks that block WARP often block a specific anycast IP or UDP port, or drop larger
/// WireGuard packets (PPPoE / mobile hotspot / VLAN MTU) or idle NAT sessions.
/// Keeping MTU at 1280, Keepalive at 15s, and trying multiple Cloudflare anycast IPs and ports
/// handles restrictive Wi-Fi networks without losing established streams mid-answer.
pub(crate) const WARP_ENDPOINTS: [&str; 12] = [
    "162.159.192.1:2408",
    "162.159.195.1:2408",
    "162.159.192.1:4198",
    "162.159.192.1:1701",
    "188.114.97.1:4500",
    "162.159.192.1:4500",
    "162.159.193.1:2408",
    "188.114.96.1:2408",
    "162.159.192.1:500",
    "162.159.193.1:500",
    "162.159.193.1:4500",
    "162.159.192.1:854",
];

/// The four endpoints tried before the wider pool; used when the hardening is off.
const LEGACY_WARP_ENDPOINTS: [&str; 4] = [
    "162.159.192.1:2408",
    "162.159.192.1:500",
    "162.159.192.1:1701",
    "162.159.192.1:4500",
];

const DEFAULT_WARP_HOST: &str = "engage.cloudflareclient.com:2408";

pub(crate) fn build_warp_conf(
    addr_line: &str,
    private_key: &str,
    peer_key: &str,
    endpoint: &str,
    port: u16,
    stable: bool,
) -> String {
    let (mtu, keepalive) = if stable {
        (format!("MTU = {WARP_MTU}\n"), format!("PersistentKeepalive = {WARP_KEEPALIVE_SECS}\n"))
    } else {
        (String::new(), String::new())
    };
    format!(
        "# Generated by OpenCode Infinite. Delete this file to force a new registration.\n[Interface]\nAddress = {addr_line}\nPrivateKey = {private_key}\nDNS = 1.1.1.1\n{mtu}\n[Peer]\nPublicKey = {peer_key}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\n{keepalive}\n[HTTP]\nBindAddress = 127.0.0.1:{port}\n"
    )
}

pub(crate) fn endpoint_candidates(saved_ep: &str, stable: bool) -> Vec<String> {
    let all: &[&str] = if stable { &WARP_ENDPOINTS } else { &LEGACY_WARP_ENDPOINTS };
    let mut endpoints = Vec::with_capacity(all.len() + 1);
    // Under hardening, skip engage.cloudflareclient.com:2408 ahead of WARP_ENDPOINTS since it
    // resolves to 162.159.192.1:2408 and duplicates WARP_ENDPOINTS[0].
    if !saved_ep.is_empty() && (!stable || saved_ep != DEFAULT_WARP_HOST) {
        endpoints.push(saved_ep.to_string());
    }
    for &ep in all {
        if ep != saved_ep {
            endpoints.push(ep.to_string());
        }
    }
    endpoints
}

fn remember_endpoint(ep: &str) {
    if !ep.is_empty()
        && ep != DEFAULT_WARP_HOST
        && let Ok(mut g) = st().lock()
    {
        g.last_warp_endpoint = Some(ep.to_string());
    }
}

fn remembered_endpoint() -> Option<String> {
    st().lock().ok().and_then(|g| g.last_warp_endpoint.clone())
}

pub(crate) async fn register_warp_profile() -> Result<Value, String> {
    if registration_blocked() {
        return Err(registration_blocked_message());
    }
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let pubkey = STANDARD.encode(PublicKey::from(&secret).as_bytes());
    let privkey = STANDARD.encode(secret.to_bytes());
    let payload = serde_json::json!({
        "key": pubkey,
        "install_id": "",
        "fcm_token": "",
        "tos": iso_now(),
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
        "type": if cfg!(windows) { "Windows" } else if cfg!(target_os = "macos") { "macOS" } else { "Linux" },
        "warp_enabled": true
    });
    let stable = warp_stable();
    let send_reg = |ipv4_only: bool| {
        let payload = payload.clone();
        async move {
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(if stable { 20 } else { 30 }));
            if ipv4_only {
                builder = builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
            let client = builder.build().map_err(|e| e.to_string())?;
            client
                .post("https://api.cloudflareclient.com/v0a2158/reg")
                .header("Content-Type", "application/json")
                .header("CF-Client-Version", "a-6.10-2158")
                .header("User-Agent", "okhttp/3.12.1")
                .header("Accept", "application/json")
                .json(&payload)
                .send()
                .await
                .map_err(|e| e.to_string())
        }
    };
    let unreachable = || {
        "Could not reach Cloudflare to register WARP. This network may block it: try Psiphon or Lantern."
            .to_string()
    };
    let resp = match send_reg(false).await {
        Ok(r) => r,
        Err(_) if stable => send_reg(true).await.map_err(|_| unreachable())?,
        Err(_) => return Err(unreachable()),
    };
    let status = resp.status();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    let addr = body["config"]["interface"]["addresses"]["v4"]
        .as_str()
        .unwrap_or("");
    let addr6 = body["config"]["interface"]["addresses"]["v6"]
        .as_str()
        .unwrap_or("");
    let pk = body["config"]["peers"][0]["public_key"]
        .as_str()
        .unwrap_or("");
    let ep = body["config"]["peers"][0]["endpoint"]["host"]
        .as_str()
        .unwrap_or("");
    if !status.is_success() || addr.is_empty() || pk.is_empty() || ep.is_empty() {
        if status.as_u16() == 429 {
            mark_registration_blocked();
        }
        return Err(format!(
            "Cloudflare refused the WARP registration (HTTP {}).",
            status.as_u16()
        ));
    }
    Ok(serde_json::json!({
        "privateKey": privkey,
        "address": addr,
        "address6": addr6,
        "peerKey": pk,
        "endpoint": ep,
    }))
}

async fn verify_tunnel_trace(
    port: u16,
    cancel_at: Option<u64>,
) -> Result<Option<(String, Option<String>)>, String> {
    // Off: no per-endpoint HTTPS check, as before; the caller waits for the proxy instead.
    if !warp_stable() {
        return Ok(None);
    }
    let deadline = Instant::now() + Duration::from_secs(7);
    while Instant::now() < deadline {
        if super::is_cancelled(cancel_at) {
            return Err("Stopped.".into());
        }
        if let Some(found) = trace_warp_on(port).await {
            return Ok(Some(found));
        }
        if super::net::curl_missing() {
            return Ok(None);
        }
        if super::cancellable_sleep(Duration::from_millis(250), cancel_at).await {
            return Err("Stopped.".into());
        }
    }
    Err(String::new())
}

async fn try_profile_endpoints(
    conf_f: &Path,
    log_f: &Path,
    state_f: &Path,
    port: u16,
    profile: &Value,
    max_endpoints: Option<usize>,
    cancel_at: Option<u64>,
) -> Result<Option<(String, Option<String>)>, String> {
    let pk = profile["privateKey"].as_str().unwrap_or("");
    let peer = profile["peerKey"].as_str().unwrap_or("");
    let saved_ep = profile["endpoint"].as_str().unwrap_or("");
    let a4 = profile["address"].as_str().unwrap_or("");
    let a6 = profile["address6"].as_str().filter(|s| !s.is_empty());
    let addr_line = a6.map_or_else(|| format!("{a4}/32"), |v6| format!("{a4}/32, {v6}/128"));
    let stable = warp_stable();
    let mut endpoints = endpoint_candidates(saved_ep, stable);
    if stable && let Some(limit) = max_endpoints {
        endpoints.truncate(limit);
    }
    for ep in &endpoints {
        if super::is_cancelled(cancel_at) {
            stop_warp().await;
            return Err("Stopped.".into());
        }
        let conf = build_warp_conf(&addr_line, pk, peer, ep, port, stable);
        let _ = std::fs::write(conf_f, &conf);
        match spawn_warp_tunnel(&conf, log_f, port, cancel_at).await {
            Ok(()) => match verify_tunnel_trace(port, cancel_at).await {
                Ok(found) => {
                    if stable {
                        remember_endpoint(ep);
                        // Persist only verified working profiles so a dud registration never
                        // poisons warp.json across restarts or rotations.
                        let mut verified = profile.clone();
                        verified["endpoint"] = Value::String(ep.clone());
                        write_state_profile(state_f, &verified);
                    } else if ep != saved_ep
                        && let Ok(txt) = std::fs::read_to_string(state_f)
                        && let Ok(mut v) = serde_json::from_str::<Value>(&txt)
                        // Indexing with `v["profile"]["endpoint"]` panics when the file holds
                        // `{}` or `"profile": null`; a malformed file must be skipped, not fatal.
                        && let Some(profile) = v.get_mut("profile").and_then(Value::as_object_mut)
                    {
                        profile.insert("endpoint".into(), Value::String(ep.clone()));
                        let _ = std::fs::write(state_f, v.to_string());
                    }
                    return Ok(found);
                }
                Err(msg) => {
                    stop_warp().await;
                    if super::is_cancelled(cancel_at) || msg == "Stopped." {
                        return Err("Stopped.".into());
                    }
                }
            },
            Err(Some(e)) => {
                stop_warp().await;
                return Err(e);
            }
            Err(None) => stop_warp().await,
        }
    }
    Err(format!(
        "Cloudflare did not answer the WARP handshake or HTTPS check on any address ({}). This network may block WARP: try Psiphon or Lantern, or Change IP for a new WARP registration.",
        endpoints.join(", ")
    ))
}

fn read_cached_profile(state_f: &Path) -> Option<Value> {
    let txt = std::fs::read_to_string(state_f).ok()?;
    let v = serde_json::from_str::<Value>(&txt).ok()?;
    v["profile"]["address6"]
        .as_str()
        .is_some_and(|s| !s.is_empty())
        .then(|| v["profile"].clone())
}

fn seed_endpoint(mut profile: Value, ep: Option<&str>) -> Value {
    if let Some(ep) = ep.filter(|s| !s.is_empty() && *s != DEFAULT_WARP_HOST) {
        profile["endpoint"] = Value::String(ep.to_string());
    }
    profile
}

fn write_state_profile(state_f: &Path, profile: &Value) {
    let _ = std::fs::write(
        state_f,
        serde_json::json!({ "profile": profile, "registeredAt": iso_now() }).to_string(),
    );
}

pub(super) async fn start_warp(
    port: u16,
    force_new: bool,
    cancel_at: Option<u64>,
) -> Result<Option<(String, Option<String>)>, String> {
    if super::is_cancelled(cancel_at) {
        return Err("Stopped.".into());
    }
    let stable = warp_stable();
    let state_f = state_dir().join(WARP_STATE_FILE);
    let _ = std::fs::create_dir_all(state_dir());
    migrate_legacy_state();
    let conf_f = state_dir().join(WARP_CONF_FILE);
    let log_f = log_path();

    if stable {
        let prev_profile = read_cached_profile(&state_f);
        let preferred_ep = prev_profile
            .as_ref()
            .and_then(|p| p["endpoint"].as_str())
            .filter(|s| !s.is_empty() && *s != DEFAULT_WARP_HOST)
            .map(ToOwned::to_owned)
            .or_else(remembered_endpoint);

        if force_new {
            // Register BEFORE stopping the live tunnel or replacing warp.json: a 429 or
            // outage on /reg keeps the working tunnel alive instead of failing 18120 with 502.
            let fresh = seed_endpoint(register_warp_profile().await?, preferred_ep.as_deref());
            if super::is_cancelled(cancel_at) {
                return Err("Stopped.".into());
            }
            stop_warp().await;
            match try_profile_endpoints(
                &conf_f,
                &log_f,
                &state_f,
                port,
                &fresh,
                Some(5),
                cancel_at,
            )
            .await
            {
                Ok(found) => return Ok(found),
                Err(first_err) => {
                    if super::is_cancelled(cancel_at) || first_err == "Stopped." {
                        return Err("Stopped.".into());
                    }
                    if !registration_blocked()
                        && let Ok(backup) = register_warp_profile().await
                    {
                        if super::is_cancelled(cancel_at) {
                            return Err("Stopped.".into());
                        }
                        let backup = seed_endpoint(backup, preferred_ep.as_deref());
                        if let Ok(found) = try_profile_endpoints(
                            &conf_f,
                            &log_f,
                            &state_f,
                            port,
                            &backup,
                            Some(4),
                            cancel_at,
                        )
                        .await
                        {
                            return Ok(found);
                        }
                        if super::is_cancelled(cancel_at) {
                            return Err("Stopped.".into());
                        }
                    }
                    if let Some(prev) = prev_profile
                        && !super::is_cancelled(cancel_at)
                        && try_profile_endpoints(
                            &conf_f,
                            &log_f,
                            &state_f,
                            port,
                            &prev,
                            Some(3),
                            cancel_at,
                        )
                        .await
                        .is_ok()
                    {
                        if let Ok(mut g) = st().lock() {
                            g.warp_tunnel = true;
                        }
                        // Still a failed rotation (same exit), but WARP itself works: say so.
                        return Err(format!(
                            "Could not get a new WARP address ({first_err}). The previous WARP connection is still on."
                        ));
                    }
                    return Err(first_err);
                }
            }
        }

        stop_warp().await;
        let used_cached = prev_profile.is_some();
        let profile = match prev_profile {
            Some(p) => p,
            None => seed_endpoint(register_warp_profile().await?, preferred_ep.as_deref()),
        };
        let first_limit = if registration_blocked() {
            Some(3)
        } else {
            Some(5)
        };
        return match try_profile_endpoints(
            &conf_f,
            &log_f,
            &state_f,
            port,
            &profile,
            first_limit,
            cancel_at,
        )
        .await
        {
            Ok(found) => Ok(found),
            Err(first_err) => {
                if super::is_cancelled(cancel_at) || first_err == "Stopped." {
                    return Err("Stopped.".into());
                }
                if !registration_blocked()
                    && let Ok(fresh) = register_warp_profile().await
                {
                    let fresh = seed_endpoint(fresh, preferred_ep.as_deref());
                    if let Ok(found) = try_profile_endpoints(
                        &conf_f, &log_f, &state_f, port, &fresh, Some(4), cancel_at,
                    )
                    .await
                    {
                        return Ok(found);
                    }
                }
                if used_cached
                    && !registration_blocked()
                    && !super::is_cancelled(cancel_at)
                    && let Ok(found) = try_profile_endpoints(
                        &conf_f, &log_f, &state_f, port, &profile, Some(4), cancel_at,
                    )
                    .await
                {
                    return Ok(found);
                }
                Err(first_err)
            }
        };
    }

    let prev_profile = read_cached_profile(&state_f);
    if force_new {
        // Register BEFORE dropping active tunnels or replacing warp.json: an HTTP 429 or
        // outage on /reg keeps the live tunnel serving
        // instead of failing the gate with 502 Bad Gateway for the entire cooldown.
        let fresh = register_warp_profile().await?;
        if super::is_cancelled(cancel_at) {
            return Err("Stopped.".into());
        }
        drop_gate_tunnels();
        stop_warp().await;
        return match try_profile_endpoints(
            &conf_f, &log_f, &state_f, port, &fresh, None, cancel_at,
        )
        .await
        {
            Ok(found) => {
                write_state_profile(&state_f, &fresh);
                Ok(found)
            }
            Err(first_err) => {
                if super::is_cancelled(cancel_at) || first_err == "Stopped." {
                    return Err("Stopped.".into());
                }
                if let Some(prev) = prev_profile
                    && !super::is_cancelled(cancel_at)
                    && try_profile_endpoints(
                        &conf_f, &log_f, &state_f, port, &prev, None, cancel_at,
                    )
                    .await
                    .is_ok()
                {
                    if let Ok(mut g) = st().lock() {
                        g.warp_tunnel = true;
                    }
                    return Err(format!(
                        "Could not get a new WARP address ({first_err}). The previous WARP connection is still on."
                    ));
                }
                Err(first_err)
            }
        };
    }

    stop_warp().await;
    let profile = match prev_profile {
        Some(p) => p,
        None => {
            let p = register_warp_profile().await?;
            write_state_profile(&state_f, &p);
            p
        }
    };
    try_profile_endpoints(&conf_f, &log_f, &state_f, port, &profile, None, cancel_at).await
}

/// Starts the in-process WARP tunnel with `conf` and waits until its HTTP port carries a request.
/// `Err(None)`: Cloudflare never answered the handshake, so another endpoint may work.
/// `Err(Some(_))`: a failure a different endpoint would not fix.
async fn spawn_warp_tunnel(
    conf: &str,
    log_f: &Path,
    port: u16,
    cancel_at: Option<u64>,
) -> Result<(), Option<String>> {
    if let Err(e) = crate::warp_tunnel::start(conf, log_f) {
        if port_taken(&e) {
            return Err(Some(port_taken_message(port)));
        }
        return Err(Some(format!("The WARP tunnel stopped as soon as it started: {e}")));
    }

    let started = Instant::now();
    let stable = warp_stable();
    let handshake_deadline = started + Duration::from_millis(5_500);
    let deadline = started + Duration::from_secs(if stable { 10 } else { 25 });
    while Instant::now() < deadline {
        if super::is_cancelled(cancel_at) {
            return Err(Some("Stopped.".into()));
        }
        if !crate::warp_tunnel::active_alive() {
            let said = tail_warp_log();
            if port_taken(&said) {
                return Err(Some(port_taken_message(port)));
            }
            return Err(Some(format!("The WARP tunnel stopped as soon as it started: {said}")));
        }
        let log = read_warp_log();
        // The tunnel logs "Handshake did not complete after 5 seconds" on the first miss;
        // bail quickly so blocked UDP ports fail over without wasting the full deadline.
        if started.elapsed() > Duration::from_secs(if stable { 5 } else { 8 })
            && handshake_unanswered(&log)
        {
            return Err(None);
        }
        if stable {
            // Wait for the handshake response before sending ready_probe so early CONNECT
            // requests do not hit DNS before the WireGuard session is up.
            if !log.contains("Received handshake response") {
                if Instant::now() >= handshake_deadline {
                    return Err(None);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            if started.elapsed() > Duration::from_secs(7) && log.contains("i/o timeout") {
                return Err(None);
            }
        }
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if tokio::task::spawn_blocking(move || ready_probe(port, left.clamp(250, 2_000)))
            .await
            .unwrap_or(false)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !read_warp_log().contains("Received handshake response") {
        return Err(None);
    }
    if stable {
        return Err(None);
    }
    Err(Some(format!(
        "The WARP tunnel did not answer in time: {}",
        tail_warp_log()
    )))
}

fn port_taken_message(port: u16) -> String {
    format!(
        "Port {port} is used by another program (another copy of this app?). Close it or pick another mode."
    )
}

pub(crate) fn handshake_unanswered(log: &str) -> bool {
    log.contains("Handshake did not complete") && !log.contains("Received handshake response")
}

/// The tunnel's own words when its HTTP port is held: Unix EADDRINUSE, and Windows' WSAEADDRINUSE.
pub(super) fn port_taken(log: &str) -> bool {
    let l = log.to_ascii_lowercase();
    l.contains("address already in use") || l.contains("only one usage of each socket address")
}

/// Starts the built-in tunnel and waits for its first answer.
async fn connect_builtin(force_new: bool, cancel_at: Option<u64>) -> (Value, Option<String>) {
    if super::is_cancelled(cancel_at) {
        return (serde_json::json!({ "ok": false, "stopped": true, "message": "Stopped." }), None);
    }
    let found = match start_warp(WARP_PORT, force_new, cancel_at).await {
        Ok(f) => f,
        Err(e) => {
            if !super::local_listening(WARP_PORT)
                && let Ok(mut g) = st().lock()
            {
                g.warp_tunnel = false;
            }
            let stopped = e == "Stopped." || super::is_cancelled(cancel_at);
            let rate_limited = registration_blocked() && !stopped;
            return (
                serde_json::json!({
                    "ok": false,
                    "stopped": stopped,
                    "rateLimited": rate_limited,
                    "message": e,
                }),
                None,
            );
        }
    };
    if let Ok(mut g) = st().lock() {
        g.warp_tunnel = true;
    }
    let verified = match found {
        Some(pair) => Some(pair),
        None => wait_warp_proxy(cancel_at).await,
    };
    if super::is_cancelled(cancel_at) {
        if let Ok(mut g) = st().lock() {
            g.warp_tunnel = false;
        }
        stop_warp().await;
        return (serde_json::json!({ "ok": false, "stopped": true, "message": "Stopped." }), None);
    }
    match verified {
        Some((ip, loc)) => (
            serde_json::json!({ "ok": true, "ip": ip, "message": "WARP active (built in)" }),
            loc,
        ),
        None => {
            // Put it down: a tunnel left listening would make the next click look already active.
            if let Ok(mut g) = st().lock() {
                g.warp_tunnel = false;
            }
            stop_warp().await;
            (
                serde_json::json!({ "ok": false, "message": "The built-in WARP tunnel started but does not answer." }),
                None,
            )
        }
    }
}

/// The trace says the request went through WARP: `warp=on`, `warp=plus` (WARP+), anything but `off`.
fn warp_traced(trace: &str) -> bool {
    parse_trace_field(trace, "warp").is_some_and(|v| v != "off")
}

async fn trace_warp_on(port: u16) -> Option<(String, Option<String>)> {
    let wp = format!("http://127.0.0.1:{port}");
    let (ok, out) = run_clean_async("curl", &["-s", "-m", "5", "-x", &wp, TRACE], 7_000).await;
    if !ok || !warp_traced(&out) {
        return None;
    }
    let ip = parse_trace_field(&out, "ip")?;
    Some((ip, parse_trace_field(&out, "loc")))
}

pub(super) async fn trace_warp() -> Option<(String, Option<String>)> {
    trace_warp_on(warp_live_port()).await
}

async fn wait_warp_proxy(cancel_at: Option<u64>) -> Option<(String, Option<String>)> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if super::is_cancelled(cancel_at) {
            return None;
        }
        if let Some(found) = trace_warp().await {
            return Some(found);
        }
        if super::cancellable_sleep(Duration::from_millis(250), cancel_at).await {
            return None;
        }
    }
    None
}

pub(super) async fn connect_warp() -> (Value, Option<String>) {
    connect_builtin(false, None).await
}

/// Cloudflare rate-limits new device registrations per exit IP (HTTP 429 on `ConsumerRegistration`).
/// Every retry with a fresh key re-triggers the limiter and digs the block deeper — the user log
/// showed nine refused registrations in seven minutes with the daemon left unregistered. Once a
/// refusal comes back, registration pauses for this long and the bundled tunnel (a cached profile
/// reconnects without the API) or another engine mode carries the traffic instead.
const REG_BLOCK_MS: u64 = 15 * 60_000;
static REG_BLOCKED_UNTIL: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// True while a refused registration is still fresh enough that another one would only re-trigger
/// the limiter.
pub(super) fn registration_blocked() -> bool {
    now_ms() < REG_BLOCKED_UNTIL.load(Ordering::Relaxed)
}

pub(super) fn registration_blocked_remaining_ms() -> u64 {
    REG_BLOCKED_UNTIL.load(Ordering::Relaxed).saturating_sub(now_ms())
}

fn registration_blocked_message_for(remaining_ms: u64) -> String {
    let mins = remaining_ms.div_ceil(60_000).max(1);
    format!(
        "Cloudflare is refusing new WARP registrations (HTTP 429). Cooling down for ~{mins} min; try Psiphon or Lantern, or wait before rotating WARP again."
    )
}

pub(super) fn registration_blocked_message() -> String {
    registration_blocked_message_for(registration_blocked_remaining_ms())
}

fn mark_registration_blocked() {
    REG_BLOCKED_UNTIL.store(now_ms() + REG_BLOCK_MS, Ordering::Relaxed);
}

pub(super) async fn new_warp_registration() -> (Value, Option<String>) {
    new_warp_registration_cancellable(None).await
}

async fn new_warp_registration_cancellable(cancel_at: Option<u64>) -> (Value, Option<String>) {
    if super::is_cancelled(cancel_at) {
        return (serde_json::json!({ "ok": false, "stopped": true, "message": "Stopped." }), None);
    }
    if registration_blocked() {
        // Keep a live tunnel running instead of tearing it down and probing endpoints for tens of
        // seconds just to report the HTTP 429 cooldown.
        let alive = tokio::task::spawn_blocking(|| super::local_listening(WARP_PORT))
            .await
            .unwrap_or(false);
        if alive {
            if let Ok(mut g) = st().lock() {
                g.warp_tunnel = true;
            }
            return (
                serde_json::json!({
                    "ok": false,
                    "rateLimited": true,
                    "message": registration_blocked_message(),
                }),
                None,
            );
        }
        let (mut res, loc) = connect_builtin(false, cancel_at).await;
        if res["stopped"].as_bool() != Some(true) {
            res["ok"] = Value::Bool(false);
            res["rateLimited"] = Value::Bool(true);
            res["message"] = Value::String(registration_blocked_message());
        }
        return (res, loc);
    }
    connect_builtin(true, cancel_at).await
}

pub(super) async fn rotate_warp_cancellable(cancel_at: Option<u64>) -> Value {
    let want = load_saved().country;
    let tries = if want.is_empty() { 1 } else { 8 };
    let mut last = serde_json::json!({ "ok": false, "message": "" });
    let mut last_loc = None;
    for attempt in 1..=tries {
        if super::is_cancelled(cancel_at) {
            return serde_json::json!({ "ok": false, "stopped": true, "message": "Stopped." });
        }
        let (res, loc) = new_warp_registration_cancellable(cancel_at).await;
        last = res;
        last_loc = loc;
        if last["stopped"].as_bool() == Some(true) || last["ok"].as_bool() != Some(true) {
            return last;
        }
        // Eight tries are eight fresh registrations; once the limiter answers, the rest of the
        // loop is only more fuel.
        if registration_blocked() {
            return last;
        }
        if want.is_empty()
            || last_loc
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(&want))
        {
            if !want.is_empty() {
                let msg = format!(
                    "{} ({want}, try {attempt})",
                    last["message"].as_str().unwrap_or("")
                );
                last["message"] = Value::String(msg);
            }
            return last;
        }
    }
    let ip = last["ip"].as_str().unwrap_or("");
    let l = last_loc.as_deref().unwrap_or("?");
    serde_json::json!({
        "ok": false,
        "ip": ip,
        "message": format!("No {want} exit after {tries} tries (last: {l}, IP {ip}).")
    })
}

#[cfg(test)]
mod tests {
    use super::{
        WARP_ENDPOINTS, build_warp_conf, clean_log_line, endpoint_candidates,
        handshake_unanswered, registration_blocked, warp_traced,
    };

    #[test]
    fn registration_blocked_message_reports_rounded_minutes() {
        let msg_15 = super::registration_blocked_message_for(15 * 60_000);
        assert!(msg_15.contains("~15 min"));
        assert!(msg_15.contains("HTTP 429"));
        let msg_1 = super::registration_blocked_message_for(1_000);
        assert!(msg_1.contains("~1 min"));
        let msg_0 = super::registration_blocked_message_for(0);
        assert!(msg_0.contains("~1 min"));
    }

    #[test]
    fn the_registration_block_expires_on_its_own() {
        use super::{REG_BLOCK_MS, now_ms};
        assert!(!registration_blocked());
        super::REG_BLOCKED_UNTIL.store(now_ms() + REG_BLOCK_MS - 1_000, std::sync::atomic::Ordering::Relaxed);
        assert!(registration_blocked());
        super::REG_BLOCKED_UNTIL.store(now_ms() - 1, std::sync::atomic::Ordering::Relaxed);
        assert!(!registration_blocked());
    }

    #[test]
    fn any_warp_trace_but_off_counts() {
        assert!(warp_traced("ip=1.2.3.4\nwarp=on\n"));
        assert!(warp_traced("ip=1.2.3.4\nwarp=plus\n"));
        assert!(!warp_traced("ip=1.2.3.4\nwarp=off\n"));
        assert!(!warp_traced("ip=1.2.3.4\n"));
    }

    #[test]
    fn log_lines_lose_debug_and_timestamp() {
        assert_eq!(
            clean_log_line("DEBUG: 2026/12/04 15:49:53 peer(bmXO…fgyo) - Handshake did not complete after 5 seconds, retrying (try 2)"),
            "peer(bmXO…fgyo) - Handshake did not complete after 5 seconds, retrying (try 2)"
        );
        assert_eq!(
            clean_log_line("2026/12/04 15:22:53 listen tcp failed: bind"),
            "listen tcp failed: bind"
        );
        assert_eq!(clean_log_line("plain text line"), "plain text line");
    }

    #[test]
    fn only_an_unanswered_handshake_moves_to_the_next_endpoint() {
        let missed = "Sending handshake initiation\nHandshake did not complete after 5 seconds, retrying (try 2)";
        assert!(handshake_unanswered(missed));
        assert!(!handshake_unanswered(&format!("{missed}\nReceived handshake response")));
        assert!(!handshake_unanswered("Sending handshake initiation"));
    }

    #[test]
    fn warp_conf_sets_safe_mtu_and_keepalive() {
        let conf = build_warp_conf("172.16.0.2/32, 2606:4700::2/128", "priv", "peer", "162.159.193.1:500", 40001, true);
        assert!(conf.contains("MTU = 1280"));
        assert!(conf.contains("PersistentKeepalive = 15"));
        assert!(conf.contains("Endpoint = 162.159.193.1:500"));
        assert!(conf.contains("BindAddress = 127.0.0.1:40001"));
    }

    #[test]
    fn endpoint_candidates_prioritize_saved_and_span_multiple_ips() {
        let list = endpoint_candidates("162.159.193.1:500", true);
        assert_eq!(list.first().map(String::as_str), Some("162.159.193.1:500"));
        assert_eq!(list.iter().filter(|e| e.as_str() == "162.159.193.1:500").count(), 1);
        assert_eq!(list.len(), WARP_ENDPOINTS.len());
        assert!(list.iter().any(|e| e.starts_with("162.159.192.1:")));
        assert!(list.iter().any(|e| e.starts_with("162.159.195.1:")));
        assert!(list.iter().any(|e| e.starts_with("188.114.96.1:")));

        let fresh = endpoint_candidates("engage.cloudflareclient.com:2408", true);
        assert!(!fresh.iter().any(|e| e == "engage.cloudflareclient.com:2408"));
        assert_eq!(fresh.first().map(String::as_str), Some(WARP_ENDPOINTS[0]));
        assert_eq!(fresh.get(1).map(String::as_str), Some("162.159.195.1:2408"));
        assert_eq!(fresh.get(2).map(String::as_str), Some("162.159.192.1:4198"));
    }

    #[test]
    fn hardening_off_keeps_previous_endpoints_and_no_mtu() {
        let conf = build_warp_conf("172.16.0.2/32", "priv", "peer", "162.159.192.1:500", 40001, false);
        assert!(!conf.contains("MTU"));
        assert!(!conf.contains("PersistentKeepalive"));
        assert_eq!(endpoint_candidates("", false).len(), 4);
        assert_eq!(
            endpoint_candidates("engage.cloudflareclient.com:2408", false)
                .first()
                .map(String::as_str),
            Some("engage.cloudflareclient.com:2408")
        );
    }
}
