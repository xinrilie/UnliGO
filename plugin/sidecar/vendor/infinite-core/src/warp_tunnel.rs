// language: Rust, file: warp_tunnel.rs, target: Windows/macOS/Linux
// In-process WARP tunnel: boringtun WireGuard client, smoltcp userspace TCP/UDP stack,
// DNS over the tunnel, and an HTTP CONNECT/GET proxy.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::FutureExt;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpEndpoint, Ipv4Cidr, Ipv6Cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify};

const HTTP_HEADER_LIMIT: usize = 64 * 1024;
const CONN_BUF_CAP: usize = 256 * 1024;
const TCP_SOCKET_BUF: usize = 64 * 1024;
const DNS_SOCKET_PORT: u16 = 53053;
const DHCP_LIKE_FIRST_PORT: u16 = 49152;

type LogFile = Arc<Mutex<File>>;

struct Active {
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event>,
    handle: Option<JoinHandle<()>>,
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

struct AliveGuard(Arc<AtomicBool>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub fn active_alive() -> bool {
    match ACTIVE.lock() {
        Ok(g) => match g.as_ref() {
            Some(a) => a.alive.load(Ordering::SeqCst),
            None => false,
        },
        Err(_) => false,
    }
}

pub fn stop_active() {
    let taken = match ACTIVE.lock() {
        Ok(mut g) => g.take(),
        Err(_) => None,
    };
    if let Some(mut a) = taken {
        a.stop.store(true, Ordering::SeqCst);
        let _ = a.tx.send(Event::Wake);
        if let Some(h) = a.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn start(conf_text: &str, log_path: &Path) -> Result<(), String> {
    stop_active();
    let conf = parse_conf(conf_text)?;
    let log_file = open_log(log_path)?;
    let log: LogFile = Arc::new(Mutex::new(log_file));

    let listener = match TcpListener::bind(conf.bind) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("listen tcp {}: bind: {}", conf.bind, e);
            write_log(&log, &msg);
            return Err(msg);
        }
    };
    let addrs = match conf.endpoint.to_socket_addrs() {
        Ok(it) => it.collect::<Vec<SocketAddr>>(),
        Err(e) => {
            let msg = format!("resolve endpoint {} failed: {e}", conf.endpoint);
            write_log(&log, &msg);
            return Err(msg);
        }
    };
    let endpoint = match addrs.iter().find(|a| a.is_ipv4()).copied().or_else(|| addrs.first().copied()) {
        Some(a) => a,
        None => {
            let msg = format!("resolve endpoint {} failed: no addresses", conf.endpoint);
            write_log(&log, &msg);
            return Err(msg);
        }
    };
    let udp_bind: SocketAddr = if endpoint.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let udp = match UdpSocket::bind(udp_bind) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("bind udp socket failed: {e}");
            write_log(&log, &msg);
            return Err(msg);
        }
    };
    if let Err(e) = udp.connect(endpoint) {
        let msg = format!("connect udp {endpoint} failed: {e}");
        write_log(&log, &msg);
        return Err(msg);
    }
    if let Err(e) = udp.set_nonblocking(true) {
        let msg = format!("set udp nonblocking failed: {e}");
        write_log(&log, &msg);
        return Err(msg);
    }
    if let Err(e) = listener.set_nonblocking(true) {
        let msg = format!("set listener nonblocking failed: {e}");
        write_log(&log, &msg);
        return Err(msg);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (udp_tx, udp_rx) = mpsc::unbounded_channel();
    let cmd_tx_active = cmd_tx.clone();
    let endpoint_label = format!("peer({endpoint})");

    let alive_thread = alive.clone();
    let stop_tunnel = stop.clone();
    let log_tunnel = log.clone();
    let spawn_res = std::thread::Builder::new()
        .name("warp-tunnel".into())
        .spawn(move || {
            let _guard = AliveGuard(alive_thread);
            run_thread(
                conf,
                endpoint,
                endpoint_label,
                listener,
                udp,
                cmd_tx,
                cmd_rx,
                udp_tx,
                udp_rx,
                stop_tunnel,
                log_tunnel,
            );
        });
    let handle = match spawn_res {
        Ok(h) => h,
        Err(e) => {
            alive.store(false, Ordering::SeqCst);
            return Err(format!("spawn tunnel thread failed: {e}"));
        }
    };

    let mut guard = match ACTIVE.lock() {
        Ok(g) => g,
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            let _ = cmd_tx_active.send(Event::Wake);
            return Err("tunnel state lock poisoned".into());
        }
    };
    *guard = Some(Active {
        stop,
        alive,
        tx: cmd_tx_active,
        handle: Some(handle),
    });
    Ok(())
}

fn open_log(path: &Path) -> Result<File, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open log {} failed: {e}", path.display()))
}

fn write_log(log: &LogFile, msg: &str) {
    if let Ok(mut f) = log.lock() {
        let clean = msg.replace(['\r', '\n'], " ");
        let _ = writeln!(f, "{} {}", fmt_timestamp(), clean);
        let _ = f.flush();
    }
}

fn fmt_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    u16::from_be_bytes(b)
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    u32::from_be_bytes(b)
}

struct Conf {
    address_v4: Ipv4Addr,
    address_v6: Option<Ipv6Addr>,
    private_key: [u8; 32],
    dns: IpAddr,
    mtu: usize,
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    endpoint: String,
    keepalive: Option<u16>,
    bind: SocketAddr,
}

fn decode_key(val: &str, what: &str) -> Result<[u8; 32], String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(val.trim())
        .map_err(|e| format!("invalid {what}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("invalid {what}: wrong length {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_conf(text: &str) -> Result<Conf, String> {
    let mut section = String::new();
    let mut address: Option<String> = None;
    let mut private_key: Option<String> = None;
    let mut dns: Option<String> = None;
    let mut mtu: Option<usize> = None;
    let mut public_key: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut keepalive: Option<u16> = None;
    let mut bind: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(end) = line.find(']') {
                section = line[1..end].trim().to_ascii_lowercase();
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section.as_str(), key.as_str()) {
            ("interface", "address") => address = Some(val.to_string()),
            ("interface", "privatekey") => private_key = Some(val.to_string()),
            ("interface", "dns") => dns = Some(val.to_string()),
            ("interface", "mtu") => {
                let parsed: usize = val.parse().map_err(|_| format!("invalid MTU: {val}"))?;
                if parsed < 576 {
                    return Err(format!("invalid MTU: {val}"));
                }
                mtu = Some(parsed);
            }
            ("peer", "publickey") => public_key = Some(val.to_string()),
            ("peer", "endpoint") => endpoint = Some(val.to_string()),
            ("peer", "presharedkey") => preshared_key = Some(val.to_string()),
            ("peer", "persistentkeepalive") => {
                let parsed: u16 = val
                    .parse()
                    .map_err(|_| format!("invalid PersistentKeepalive: {val}"))?;
                keepalive = Some(parsed);
            }
            ("http", "bindaddress") => bind = Some(val.to_string()),
            _ => {}
        }
    }

    let address_text = address.ok_or_else(|| "missing [Interface] Address".to_string())?;
    let mut v4: Option<Ipv4Addr> = None;
    let mut v6: Option<Ipv6Addr> = None;
    for part in address_text.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        let ip_part = tok.split('/').next().unwrap_or(tok).trim();
        match ip_part.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) if v4.is_none() => v4 = Some(a),
            Ok(IpAddr::V6(a)) if v6.is_none() => v6 = Some(a),
            _ => {}
        }
    }
    let address_v4 = v4.ok_or_else(|| "missing IPv4 [Interface] Address".to_string())?;

    let private_key = decode_key(
        private_key.as_deref().ok_or_else(|| "missing [Interface] PrivateKey".to_string())?,
        "PrivateKey",
    )?;
    let peer_public_key = decode_key(
        public_key.as_deref().ok_or_else(|| "missing [Peer] PublicKey".to_string())?,
        "PublicKey",
    )?;
    let preshared_key = match preshared_key {
        Some(v) if !v.trim().is_empty() => Some(decode_key(&v, "PresharedKey")?),
        _ => None,
    };
    let endpoint = endpoint
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "missing [Peer] Endpoint".to_string())?;
    let dns: IpAddr = match dns {
        Some(v) if !v.trim().is_empty() => v
            .split(',')
            .next()
            .unwrap_or("1.1.1.1")
            .trim()
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid DNS address: {e}"))?,
        _ => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    };
    let bind_text = bind.ok_or_else(|| "missing [HTTP] BindAddress".to_string())?;
    let bind: SocketAddr = bind_text
        .parse()
        .map_err(|e| format!("invalid BindAddress {bind_text}: {e}"))?;

    Ok(Conf {
        address_v4,
        address_v6: v6,
        private_key,
        dns,
        mtu: mtu.unwrap_or(1420),
        peer_public_key,
        preshared_key,
        endpoint,
        keepalive,
        bind,
    })
}

enum Event {
    Dial {
        remote: SocketAddr,
        shared: Arc<ConnShared>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Resolve {
        host: String,
        reply: oneshot::Sender<Result<Vec<IpAddr>, String>>,
    },
    Inbound(Vec<u8>),
    Wake,
}

struct ConnShared {
    state: Mutex<ConnState>,
    rx_notify: Notify,
    tx_notify: Notify,
    wake_tx: mpsc::UnboundedSender<Event>,
}

struct ConnState {
    tx: VecDeque<u8>,
    tx_fin: bool,
    tx_abort: bool,
    rx: VecDeque<u8>,
    rx_eof: bool,
    rx_reset: bool,
}

#[derive(Debug, Clone, Copy)]
enum RxRead {
    Data(usize),
    Eof,
    Reset,
}

impl ConnShared {
    fn new(wake_tx: mpsc::UnboundedSender<Event>) -> Self {
        ConnShared {
            state: Mutex::new(ConnState {
                tx: VecDeque::new(),
                tx_fin: false,
                tx_abort: false,
                rx: VecDeque::new(),
                rx_eof: false,
                rx_reset: false,
            }),
            rx_notify: Notify::new(),
            tx_notify: Notify::new(),
            wake_tx,
        }
    }

    fn wake(&self) {
        let _ = self.wake_tx.send(Event::Wake);
    }

    async fn write_tun(&self, data: &[u8]) -> bool {
        let mut off = 0usize;
        while off < data.len() {
            let pushed = {
                let mut st = match self.state.lock() {
                    Ok(g) => g,
                    Err(_) => return false,
                };
                if st.tx_abort {
                    return false;
                }
                let space = CONN_BUF_CAP.saturating_sub(st.tx.len());
                if space == 0 {
                    None
                } else {
                    let take = space.min(data.len() - off);
                    st.tx.extend(&data[off..off + take]);
                    Some(take)
                }
            };
            match pushed {
                Some(n) => {
                    off += n;
                    self.wake();
                }
                None => {
                    self.tx_notify.notified().await;
                }
            }
        }
        if !data.is_empty() {
            self.wake();
        }
        true
    }

    async fn read_rx(&self, buf: &mut [u8]) -> RxRead {
        enum Step {
            Data(usize),
            Reset,
            Eof,
            Wait,
        }
        loop {
            let step = {
                let mut st = match self.state.lock() {
                    Ok(g) => g,
                    Err(_) => return RxRead::Reset,
                };
                if !st.rx.is_empty() {
                    let n = st.rx.len().min(buf.len());
                    for slot in buf.iter_mut().take(n) {
                        *slot = st.rx.pop_front().unwrap_or(0);
                    }
                    Step::Data(n)
                } else if st.rx_reset {
                    Step::Reset
                } else if st.rx_eof {
                    Step::Eof
                } else if st.tx_abort {
                    Step::Reset
                } else {
                    Step::Wait
                }
            };
            match step {
                Step::Data(n) => {
                    self.wake();
                    return RxRead::Data(n);
                }
                Step::Reset => return RxRead::Reset,
                Step::Eof => return RxRead::Eof,
                Step::Wait => {
                    self.rx_notify.notified().await;
                }
            }
        }
    }

    fn finish(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.tx_fin = true;
        }
        self.wake();
    }

    fn abort(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.tx_abort = true;
        }
        self.tx_notify.notify_one();
        self.rx_notify.notify_one();
        self.wake();
    }

    fn mark_reset(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.rx_reset = true;
            st.tx_abort = true;
        }
        self.rx_notify.notify_one();
        self.tx_notify.notify_one();
    }

    fn mark_eof(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.rx_eof = true;
        }
        self.rx_notify.notify_one();
    }

    fn push_rx(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.rx.extend(data.iter().copied());
        }
        self.rx_notify.notify_one();
        self.wake();
    }

    fn rx_space(&self) -> usize {
        match self.state.lock() {
            Ok(st) => CONN_BUF_CAP.saturating_sub(st.rx.len()),
            Err(_) => 0,
        }
    }

    fn take_tx(&self, max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if let Ok(mut st) = self.state.lock() {
            let n = st.tx.len().min(max);
            out.reserve(n);
            for _ in 0..n {
                if let Some(b) = st.tx.pop_front() {
                    out.push(b);
                }
            }
        }
        if !out.is_empty() {
            self.tx_notify.notify_one();
        }
        out
    }

    fn put_back_tx(&self, data: &[u8]) {
        if let Ok(mut st) = self.state.lock() {
            for b in data.iter().rev() {
                st.tx.push_front(*b);
            }
        }
    }

    fn tx_aborted(&self) -> bool {
        match self.state.lock() {
            Ok(st) => st.tx_abort,
            Err(_) => true,
        }
    }

    fn tx_fin_requested(&self) -> bool {
        match self.state.lock() {
            Ok(st) => st.tx_fin,
            Err(_) => true,
        }
    }

    fn has_tx(&self) -> bool {
        match self.state.lock() {
            Ok(st) => !st.tx.is_empty(),
            Err(_) => false,
        }
    }
}

struct HttpCtx {
    cmd_tx: mpsc::UnboundedSender<Event>,
    log: LogFile,
}

impl Clone for HttpCtx {
    fn clone(&self) -> Self {
        HttpCtx {
            cmd_tx: self.cmd_tx.clone(),
            log: self.log.clone(),
        }
    }
}

struct TunDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct RxTok {
    pkt: Vec<u8>,
}

struct TxTok<'a> {
    tx: &'a mut VecDeque<Vec<u8>>,
}

impl RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.pkt)
    }
}

impl TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut pkt = vec![0u8; len];
        let out = f(&mut pkt);
        self.tx.push_back(pkt);
        out
    }
}

impl Device for TunDevice {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _timestamp: SmInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((RxTok { pkt }, TxTok { tx: &mut self.tx }))
    }

    fn transmit(&mut self, _timestamp: SmInstant) -> Option<Self::TxToken<'_>> {
        Some(TxTok { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum WgChunk {
    Net(Vec<u8>),
    Tun(Vec<u8>),
    Done,
    Expired,
    Err(String),
}

fn take_result(r: TunnResult<'_>) -> WgChunk {
    match r {
        TunnResult::Done => WgChunk::Done,
        TunnResult::Err(e) => match e {
            WireGuardError::ConnectionExpired => WgChunk::Expired,
            other => WgChunk::Err(format!("{other:?}")),
        },
        TunnResult::WriteToNetwork(p) => WgChunk::Net(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) => WgChunk::Tun(p.to_vec()),
        TunnResult::WriteToTunnelV6(p, _) => WgChunk::Tun(p.to_vec()),
    }
}

struct ConnEntry {
    handle: SocketHandle,
    shared: Arc<ConnShared>,
    reply: Option<oneshot::Sender<Result<(), String>>>,
    deadline: Instant,
    established: bool,
    tx_closed: bool,
    eof_marked: bool,
}

#[derive(Clone)]
struct DnsPending {
    job_id: u64,
    txid: u16,
    qtype: u16,
    host: String,
}

struct DnsJob {
    host: String,
    reply: Option<oneshot::Sender<Result<Vec<IpAddr>, String>>>,
    started: Instant,
    qtype: u16,
    txid: u16,
    sent_at: Instant,
    sends: u32,
}

struct Tunnel {
    tunn: Tunn,
    device: TunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    dns_handle: SocketHandle,
    conns: HashMap<u64, ConnEntry>,
    next_conn_id: u64,
    next_local_port: u16,
    dns_jobs: HashMap<u64, DnsJob>,
    dns_txids: HashMap<u16, u64>,
    dns_pending: VecDeque<DnsPending>,
    next_dns_id: u64,
    udp_tx: mpsc::UnboundedSender<Vec<u8>>,
    log: LogFile,
    v4: Ipv4Addr,
    v6: Option<Ipv6Addr>,
    dns: IpAddr,
    endpoint_ip: IpAddr,
    endpoint_label: String,
    sm_t0: Instant,
    had_session: bool,
    handshake_tries: u32,
    next_handshake_log: Instant,
    last_timers: Instant,
    stop: Arc<AtomicBool>,
}

impl Tunnel {
    fn new(
        conf: Conf,
        endpoint: SocketAddr,
        endpoint_label: String,
        udp_tx: mpsc::UnboundedSender<Vec<u8>>,
        log: LogFile,
        stop: Arc<AtomicBool>,
    ) -> Result<Tunnel, String> {
        let secret = StaticSecret::from(conf.private_key);
        let peer_pub = PublicKey::from(conf.peer_public_key);
        let index = random_u32().max(1);
        let mut tunn = Tunn::new(
            secret,
            peer_pub,
            conf.preshared_key,
            conf.keepalive,
            index,
            None,
        );

        let mut device = TunDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: conf.mtu,
        };
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = random_u32() as u64 | ((random_u32() as u64) << 32);
        let mut iface = Interface::new(iface_cfg, &mut device, SmInstant::ZERO);
        let v4 = conf.address_v4;
        let v6 = conf.address_v6;
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(Ipv4Cidr::new(v4, 32).into());
            if let Some(v6) = v6 {
                let _ = addrs.push(Ipv6Cidr::new(v6, 128).into());
            }
        });
        // smoltcp only accepts ingress addressed to a foreign IP when the route
        // gateway is one of our own interface addresses, so the gateway is self.
        let _ = iface.routes_mut().add_default_ipv4_route(v4);
        if let Some(v6) = v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }

        let mut sockets: SocketSet<'static> = SocketSet::new(Vec::new());
        let dns_rx = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; 8],
            vec![0u8; 8192],
        );
        let dns_tx = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; 8],
            vec![0u8; 8192],
        );
        let mut dns_sock = udp::Socket::new(dns_rx, dns_tx);
        dns_sock
            .bind(DNS_SOCKET_PORT)
            .map_err(|e| format!("dns socket bind failed: {e:?}"))?;
        let dns_handle = sockets.add(dns_sock);

        let started = Instant::now();
        let mut init_buf = [0u8; 148];
        if let WgChunk::Net(pkt) = take_result(tunn.format_handshake_initiation(&mut init_buf, false)) {
            let _ = udp_tx.send(pkt);
        }

        Ok(Tunnel {
            tunn,
            device,
            iface,
            sockets,
            dns_handle,
            conns: HashMap::new(),
            next_conn_id: 1,
            next_local_port: DHCP_LIKE_FIRST_PORT,
            dns_jobs: HashMap::new(),
            dns_txids: HashMap::new(),
            dns_pending: VecDeque::new(),
            next_dns_id: 1,
            udp_tx,
            log,
            v4,
            v6,
            dns: conf.dns,
            endpoint_ip: endpoint.ip(),
            endpoint_label,
            sm_t0: Instant::now(),
            had_session: false,
            handshake_tries: 1,
            next_handshake_log: started + Duration::from_secs(5),
            last_timers: started.checked_sub(Duration::from_millis(200)).unwrap_or(started),
            stop,
        })
    }

    fn sm_now(&self) -> SmInstant {
        SmInstant::from_micros(self.sm_t0.elapsed().as_micros() as i64)
    }

    async fn run_loop(&mut self, cmd_rx: &mut mpsc::UnboundedReceiver<Event>) {
        loop {
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            while let Ok(ev) = cmd_rx.try_recv() {
                self.handle_event(ev);
            }
            let now = Instant::now();
            self.step(now);
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            {
                let mut cmd_fut = Box::pin(cmd_rx.recv()).fuse();
                let mut tick = Box::pin(tokio::time::sleep(Duration::from_millis(10))).fuse();
                futures::select! {
                    msg = cmd_fut => {
                        match msg {
                            Some(ev) => self.handle_event(ev),
                            None => break,
                        }
                    }
                    _ = tick => {}
                }
            }
        }
    }

    fn handle_event(&mut self, ev: Event) {
        match ev {
            Event::Inbound(pkt) => self.handle_inbound(pkt),
            Event::Dial { remote, shared, reply } => self.handle_dial(remote, shared, reply),
            Event::Resolve { host, reply } => self.handle_resolve(host, reply),
            Event::Wake => {}
        }
    }

    fn handle_inbound(&mut self, data: Vec<u8>) {
        let mut out = vec![0u8; 65536];
        let first = take_result(self.tunn.decapsulate(Some(self.endpoint_ip), &data, &mut out));
        self.emit_wg(first);
        loop {
            let chunk = take_result(self.tunn.decapsulate(None, &[], &mut out));
            match chunk {
                WgChunk::Done => break,
                WgChunk::Net(p) => {
                    let _ = self.udp_tx.send(p);
                }
                WgChunk::Tun(p) => self.device.rx.push_back(p),
                WgChunk::Expired => {
                    self.on_expired();
                    break;
                }
                WgChunk::Err(_) => break,
            }
        }
    }

    fn emit_wg(&mut self, chunk: WgChunk) {
        match chunk {
            WgChunk::Net(p) => {
                let _ = self.udp_tx.send(p);
            }
            WgChunk::Tun(p) => self.device.rx.push_back(p),
            WgChunk::Done | WgChunk::Err(_) => {}
            WgChunk::Expired => self.on_expired(),
        }
    }

    fn on_expired(&mut self) {
        if self.had_session {
            self.had_session = false;
            self.handshake_tries = 1;
            self.next_handshake_log = Instant::now() + Duration::from_secs(5);
            write_log(
                &self.log,
                &format!("{} - Session expired, rehandshaking", self.endpoint_label),
            );
        }
        let mut buf = [0u8; 148];
        if let WgChunk::Net(p) = take_result(self.tunn.format_handshake_initiation(&mut buf, true)) {
            let _ = self.udp_tx.send(p);
        }
    }

    fn step(&mut self, now: Instant) {
        if now.duration_since(self.last_timers) >= Duration::from_millis(100) {
            self.last_timers = now;
            let mut buf = [0u8; 2048];
            let chunk = take_result(self.tunn.update_timers(&mut buf));
            self.emit_wg(chunk);
        }
        self.update_session_log(now);

        self.pump_conns(now);
        self.dns_tick(now);
        let sm_now = self.sm_now();
        let _ = self.iface.poll(sm_now, &mut self.device, &mut self.sockets);
        self.pump_conns(now);
        self.dns_tick(now);
        let sm_now = self.sm_now();
        let _ = self.iface.poll(sm_now, &mut self.device, &mut self.sockets);
        self.drain_device_tx();
    }

    fn update_session_log(&mut self, now: Instant) {
        let has_session = self.tunn.time_since_last_handshake().is_some();
        if has_session {
            if !self.had_session {
                self.had_session = true;
                write_log(
                    &self.log,
                    &format!("{} - Received handshake response", self.endpoint_label),
                );
            }
            return;
        }
        if self.had_session {
            self.had_session = false;
            self.handshake_tries = 1;
            self.next_handshake_log = now + Duration::from_secs(5);
            write_log(
                &self.log,
                &format!("{} - Session expired, rehandshaking", self.endpoint_label),
            );
        }
        if now >= self.next_handshake_log {
            self.handshake_tries += 1;
            write_log(
                &self.log,
                &format!(
                    "{} - Handshake did not complete after 5 seconds, retrying (try {})",
                    self.endpoint_label, self.handshake_tries
                ),
            );
            self.next_handshake_log = now + Duration::from_secs(5);
        }
    }

    fn drain_device_tx(&mut self) {
        while let Some(pkt) = self.device.tx.pop_front() {
            let mut out = vec![0u8; pkt.len() + 148];
            let chunk = take_result(self.tunn.encapsulate(&pkt, &mut out));
            self.emit_wg(chunk);
        }
    }

    fn handle_dial(
        &mut self,
        remote: SocketAddr,
        shared: Arc<ConnShared>,
        reply: oneshot::Sender<Result<(), String>>,
    ) {
        if remote.port() == 0 {
            let _ = reply.send(Err("invalid argument".into()));
            shared.mark_reset();
            return;
        }
        if remote.is_ipv6() && self.v6.is_none() {
            let _ = reply.send(Err("network is unreachable".into()));
            shared.mark_reset();
            return;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]),
            tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]),
        );
        socket.set_timeout(Some(Duration::from_secs(120).into()));
        socket.set_keep_alive(Some(Duration::from_secs(25).into()));
        socket.set_nagle_enabled(false);

        let local_port = self.next_local_port;
        self.next_local_port = if self.next_local_port >= u16::MAX {
            DHCP_LIKE_FIRST_PORT
        } else {
            self.next_local_port + 1
        };
        let remote_ep = IpEndpoint::new(IpAddress::from(remote.ip()), remote.port());
        if let Err(e) = socket.connect(self.iface.context(), remote_ep, local_port) {
            let _ = reply.send(Err(format!("connect failed: {e}")));
            shared.mark_reset();
            return;
        }
        let handle = self.sockets.add(socket);
        let id = self.next_conn_id;
        self.next_conn_id += 1;
        self.conns.insert(
            id,
            ConnEntry {
                handle,
                shared,
                reply: Some(reply),
                deadline: Instant::now() + Duration::from_secs(8),
                established: false,
                tx_closed: false,
                eof_marked: false,
            },
        );
    }

    fn pump_conns(&mut self, now: Instant) {
        let mut ids: Vec<u64> = self.conns.keys().copied().collect();
        ids.sort_unstable();
        let mut remove: Vec<u64> = Vec::new();

        for id in ids {
            let Some(entry) = self.conns.get_mut(&id) else {
                continue;
            };
            let sock = self.sockets.get_mut::<tcp::Socket>(entry.handle);
            let state = sock.state();

            if entry.shared.tx_aborted() {
                if let Some(reply) = entry.reply.take() {
                    let _ = reply.send(Err("connection closed".into()));
                }
                sock.abort();
                entry.shared.mark_reset();
                remove.push(id);
                continue;
            }

            if !entry.established {
                match state {
                    tcp::State::Established => {
                        entry.established = true;
                        if let Some(reply) = entry.reply.take() {
                            let _ = reply.send(Ok(()));
                        }
                    }
                    tcp::State::Closed | tcp::State::TimeWait => {
                        if let Some(reply) = entry.reply.take() {
                            let _ = reply.send(Err("connection refused".into()));
                        }
                        entry.shared.mark_reset();
                        remove.push(id);
                        continue;
                    }
                    _ => {
                        if now >= entry.deadline {
                            if let Some(reply) = entry.reply.take() {
                                let _ = reply.send(Err("i/o timeout".into()));
                            }
                            sock.abort();
                            entry.shared.mark_reset();
                            remove.push(id);
                        }
                        continue;
                    }
                }
            }

            // socket -> shared receive queue
            loop {
                if !sock.can_recv() {
                    break;
                }
                let space = entry.shared.rx_space();
                if space == 0 {
                    break;
                }
                match sock.recv(|buf| {
                    let n = buf.len().min(space);
                    (n, buf[..n].to_vec())
                }) {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            break;
                        }
                        entry.shared.push_rx(&chunk);
                    }
                    Err(_) => break,
                }
            }

            let state = sock.state();
            if state != tcp::State::Closed && state != tcp::State::TimeWait {
                if !sock.may_recv() && !sock.can_recv() && !entry.eof_marked {
                    entry.eof_marked = true;
                    entry.shared.mark_eof();
                }
            }

            // shared transmit queue -> socket
            if !entry.tx_closed && sock.may_send() {
                loop {
                    let chunk = entry.shared.take_tx(16 * 1024);
                    if chunk.is_empty() {
                        break;
                    }
                    match sock.send_slice(&chunk) {
                        Ok(n) => {
                            if n < chunk.len() {
                                entry.shared.put_back_tx(&chunk[n..]);
                                break;
                            }
                        }
                        Err(_) => {
                            entry.shared.put_back_tx(&chunk);
                            break;
                        }
                    }
                }
                if entry.shared.tx_fin_requested() && !entry.shared.has_tx() {
                    sock.close();
                    entry.tx_closed = true;
                }
            }

            let state = sock.state();
            if state == tcp::State::Closed || state == tcp::State::TimeWait {
                if !entry.eof_marked {
                    entry.eof_marked = true;
                    if state == tcp::State::Closed && !entry.tx_closed {
                        entry.shared.mark_reset();
                    } else {
                        entry.shared.mark_eof();
                    }
                }
                remove.push(id);
            }
        }

        for id in remove {
            if let Some(entry) = self.conns.remove(&id) {
                let handle = entry.handle;
                let _ = self.sockets.remove(handle);
                if let Some(reply) = entry.reply {
                    let _ = reply.send(Err("connection closed".into()));
                }
            }
        }
    }

    fn alloc_txid(&self) -> Option<u16> {
        let mut txid = random_u16();
        for _ in 0..32 {
            if !self.dns_txids.contains_key(&txid) {
                return Some(txid);
            }
            txid = txid.wrapping_add(1);
        }
        None
    }

    fn handle_resolve(&mut self, host: String, reply: oneshot::Sender<Result<Vec<IpAddr>, String>>) {
        let host = host.trim().trim_end_matches('.').to_string();
        if host.is_empty() || host.len() > 253 {
            let _ = reply.send(Err("no such host".into()));
            return;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let _ = reply.send(Ok(vec![ip]));
            return;
        }
        if host.split('.').any(|l| l.is_empty() || l.len() > 63) {
            let _ = reply.send(Err("no such host".into()));
            return;
        }
        if self.dns_jobs.len() >= 64 {
            let _ = reply.send(Err("too many DNS queries".into()));
            return;
        }
        let Some(txid) = self.alloc_txid() else {
            let _ = reply.send(Err("dns id exhaustion".into()));
            return;
        };
        let id = self.next_dns_id;
        self.next_dns_id += 1;
        let now = Instant::now();
        self.dns_txids.insert(txid, id);
        self.dns_jobs.insert(
            id,
            DnsJob {
                host: host.clone(),
                reply: Some(reply),
                started: now,
                qtype: 1,
                txid,
                sent_at: now,
                sends: 1,
            },
        );
        self.dns_pending.push_back(DnsPending {
            job_id: id,
            txid,
            qtype: 1,
            host,
        });
    }

    fn finish_dns(&mut self, job_id: u64, result: Result<Vec<IpAddr>, String>) {
        if let Some(job) = self.dns_jobs.remove(&job_id) {
            self.dns_txids.remove(&job.txid);
            if let Some(reply) = job.reply {
                let _ = reply.send(result);
            }
        }
    }

    fn dns_flush_pending(&mut self) {
        loop {
            let Some(front) = self.dns_pending.front().cloned() else {
                break;
            };
            let (exists, txid, qtype) = match self.dns_jobs.get(&front.job_id) {
                Some(j) => (true, j.txid, j.qtype),
                None => (false, 0, 0),
            };
            if !exists || txid != front.txid || qtype != front.qtype {
                self.dns_pending.pop_front();
                continue;
            }
            let local_addr = match self.dns {
                IpAddr::V4(_) => IpAddr::V4(self.v4),
                IpAddr::V6(_) => match self.v6 {
                    Some(v6) => IpAddr::V6(v6),
                    None => {
                        self.dns_pending.pop_front();
                        self.finish_dns(front.job_id, Err("network is unreachable".into()));
                        continue;
                    }
                },
            };
            let can_send = self.sockets.get_mut::<udp::Socket>(self.dns_handle).can_send();
            if !can_send {
                break;
            }
            let query = build_dns_query(front.txid, &front.host, front.qtype);
            let meta = udp::UdpMetadata {
                endpoint: IpEndpoint::new(IpAddress::from(self.dns), 53),
                local_address: Some(IpAddress::from(local_addr)),
                meta: PacketMeta::default(),
            };
            let res = self
                .sockets
                .get_mut::<udp::Socket>(self.dns_handle)
                .send_slice(&query, meta);
            match res {
                Ok(()) => {
                    self.dns_pending.pop_front();
                }
                Err(_) => break,
            }
        }
    }

    fn dns_pop_response(&mut self) -> Option<Vec<u8>> {
        let sock = self.sockets.get_mut::<udp::Socket>(self.dns_handle);
        if !sock.can_recv() {
            return None;
        }
        match sock.recv() {
            Ok((data, _meta)) => Some(data.to_vec()),
            Err(_) => None,
        }
    }

    fn dns_tick(&mut self, now: Instant) {
        self.dns_flush_pending();
        while let Some(pkt) = self.dns_pop_response() {
            self.handle_dns_response(&pkt, now);
        }

        let ids: Vec<u64> = self.dns_jobs.keys().copied().collect();
        for id in ids {
            let info = self.dns_jobs.get(&id).map(|j| {
                (j.started, j.sent_at, j.sends, j.txid, j.qtype, j.host.clone())
            });
            let Some((started, sent_at, sends, txid, qtype, host)) = info else {
                continue;
            };
            if now.duration_since(started) >= Duration::from_secs(5) {
                self.finish_dns(id, Err("i/o timeout".into()));
            } else if now.duration_since(sent_at) >= Duration::from_millis(1500) && sends < 3 {
                if let Some(job) = self.dns_jobs.get_mut(&id) {
                    job.sent_at = now;
                    job.sends += 1;
                }
                self.dns_pending.push_back(DnsPending {
                    job_id: id,
                    txid,
                    qtype,
                    host,
                });
            }
        }
        self.dns_flush_pending();
    }

    fn handle_dns_response(&mut self, data: &[u8], now: Instant) {
        let Some(txid) = parse_dns_txid(data) else {
            return;
        };
        let Some(job_id) = self.dns_txids.get(&txid).copied() else {
            return;
        };
        let (host, qtype) = match self.dns_jobs.get(&job_id) {
            Some(j) if j.txid == txid => (j.host.clone(), j.qtype),
            Some(_) => return,
            None => {
                self.dns_txids.remove(&txid);
                return;
            }
        };
        let Ok((rcode, addrs)) = parse_dns_response(data, txid, qtype) else {
            return;
        };
        if rcode != 0 {
            let msg = if rcode == 3 { "no such host" } else { "server misbehaving" };
            self.finish_dns(job_id, Err(msg.into()));
            return;
        }
        if !addrs.is_empty() {
            self.finish_dns(job_id, Ok(addrs));
            return;
        }
        if qtype == 1 && self.v6.is_some() {
            let Some(new_txid) = self.alloc_txid() else {
                self.finish_dns(job_id, Err("no such host".into()));
                return;
            };
            self.dns_txids.remove(&txid);
            if let Some(job) = self.dns_jobs.get_mut(&job_id) {
                job.qtype = 28;
                job.txid = new_txid;
                job.sends = 1;
                job.sent_at = now;
            }
            self.dns_txids.insert(new_txid, job_id);
            self.dns_pending.push_back(DnsPending {
                job_id,
                txid: new_txid,
                qtype: 28,
                host,
            });
        } else {
            self.finish_dns(job_id, Err("no such host".into()));
        }
    }
}

fn parse_dns_txid(data: &[u8]) -> Option<u16> {
    if data.len() < 12 {
        return None;
    }
    Some(u16::from_be_bytes([data[0], data[1]]))
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= buf.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
}

fn parse_dns_response(data: &[u8], expected_txid: u16, qtype: u16) -> Result<(u8, Vec<IpAddr>), ()> {
    if data.len() < 12 {
        return Err(());
    }
    let txid = u16::from_be_bytes([data[0], data[1]]);
    if txid != expected_txid {
        return Err(());
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos).ok_or(())?;
        pos = pos.checked_add(4).ok_or(())?;
        if pos > data.len() {
            return Err(());
        }
    }
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(data, pos).ok_or(())?;
        if pos + 10 > data.len() {
            return Err(());
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let class = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            return Err(());
        }
        let rdata = &data[pos..pos + rdlen];
        if rcode == 0 && class == 1 {
            if qtype == 1 && rtype == 1 && rdlen == 4 {
                addrs.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])));
            } else if qtype == 28 && rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlen;
    }
    Ok((rcode, addrs))
}

fn build_dns_query(txid: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64 + host.len());
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    for label in host.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn run_thread(
    conf: Conf,
    endpoint: SocketAddr,
    endpoint_label: String,
    listener: TcpListener,
    udp: UdpSocket,
    cmd_tx: mpsc::UnboundedSender<Event>,
    mut cmd_rx: mpsc::UnboundedReceiver<Event>,
    udp_tx: mpsc::UnboundedSender<Vec<u8>>,
    udp_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    log: LogFile,
) {
    let mut tunnel = match Tunnel::new(
        conf,
        endpoint,
        endpoint_label,
        udp_tx,
        log.clone(),
        stop.clone(),
    ) {
        Ok(t) => t,
        Err(e) => {
            write_log(&log, &format!("start tunnel failed: {e}"));
            return;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            write_log(&log, &format!("build runtime failed: {e}"));
            return;
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => {
                write_log(&log, &format!("listener setup failed: {e}"));
                return;
            }
        };
        let udp = match tokio::net::UdpSocket::from_std(udp) {
            Ok(u) => u,
            Err(e) => {
                write_log(&log, &format!("udp setup failed: {e}"));
                return;
            }
        };
        let udp = Arc::new(udp);

        {
            let udp = udp.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let mut rx = udp_rx;
                while let Some(pkt) = rx.recv().await {
                    if let Err(e) = udp.send(&pkt).await {
                        let kind = e.kind();
                        if kind != io::ErrorKind::ConnectionReset
                            && kind != io::ErrorKind::ConnectionRefused
                            && kind != io::ErrorKind::WouldBlock
                        {
                            write_log(&log, &format!("udp send failed: {e}"));
                        }
                    }
                }
            });
        }

        {
            let udp = udp.clone();
            let log = log.clone();
            let cmd_tx = cmd_tx.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    match udp.recv(&mut buf).await {
                        Ok(n) => {
                            let pkt = buf[..n].to_vec();
                            if cmd_tx.send(Event::Inbound(pkt)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let kind = e.kind();
                            if kind == io::ErrorKind::ConnectionReset
                                || kind == io::ErrorKind::ConnectionRefused
                                || kind == io::ErrorKind::WouldBlock
                                || kind == io::ErrorKind::Interrupted
                            {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                                continue;
                            }
                            write_log(&log, &format!("udp recv failed: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            });
        }

        {
            let stop = stop.clone();
            let log = log.clone();
            let ctx = HttpCtx {
                cmd_tx: cmd_tx.clone(),
                log: log.clone(),
            };
            tokio::spawn(async move {
                loop {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
                        Ok(Ok((stream, _peer))) => {
                            let ctx = ctx.clone();
                            tokio::spawn(async move {
                                handle_http_conn(stream, ctx).await;
                            });
                        }
                        Ok(Err(e)) => {
                            write_log(&log, &format!("accept request failed: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        Err(_) => {}
                    }
                }
            });
        }

        tunnel.run_loop(&mut cmd_rx).await;
    });
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    for i in 0..=buf.len() - 4 {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
    }
    None
}

struct RequestHead {
    method: String,
    target: String,
    header_lines: Vec<String>,
    header_end: usize,
}

fn parse_request_head(buf: &[u8]) -> Result<RequestHead, String> {
    let end = find_header_end(buf).ok_or_else(|| "malformed HTTP request".to_string())?;
    let head = String::from_utf8_lossy(&buf[..end - 4]);
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or_else(|| "malformed HTTP request".to_string())?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "malformed HTTP request".to_string())?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| "malformed HTTP request".to_string())?
        .to_string();
    let _version = parts
        .next()
        .ok_or_else(|| "malformed HTTP request".to_string())?;
    let mut header_lines = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_lines.push(line.to_string());
    }
    Ok(RequestHead {
        method,
        target,
        header_lines,
        header_end: end,
    })
}

fn header_value(lines: &[String], wanted: &str) -> Option<String> {
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case(wanted) {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = authority.trim();
    if s.is_empty() {
        return Err("missing host".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| "invalid host".to_string())?;
        let host = &rest[..end];
        if host.is_empty() {
            return Err("missing host".into());
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        if let Some(port_s) = after.strip_prefix(':') {
            let port: u16 = port_s.parse().map_err(|_| "invalid port".to_string())?;
            if port == 0 {
                return Err("invalid port".into());
            }
            return Ok((host.to_string(), port));
        }
        return Err("invalid host".into());
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            let port: u16 = p.parse().map_err(|_| "invalid port".to_string())?;
            if port == 0 || h.is_empty() {
                return Err("invalid host".into());
            }
            return Ok((h.to_string(), port));
        }
    }
    if s.contains(':') {
        return Err("invalid host".into());
    }
    Ok((s.to_string(), default_port))
}

fn parse_get_target(req: &RequestHead) -> Result<(String, u16, String, String), String> {
    let target = req.target.as_str();
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"));
    if let Some(rest) = rest {
        let (authority, path) = match rest.find(|c| c == '/' || c == '?') {
            Some(idx) => {
                if rest.as_bytes()[idx] == b'?' {
                    (&rest[..idx], format!("/{}", &rest[idx..]))
                } else {
                    (&rest[..idx], rest[idx..].to_string())
                }
            }
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() {
            return Err("missing host".into());
        }
        let auth_host = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = split_host_port(auth_host, 80)?;
        let path = if path.is_empty() { "/".to_string() } else { path };
        return Ok((host, port, path, auth_host.to_string()));
    }
    let host_header =
        header_value(&req.header_lines, "host").ok_or_else(|| "missing Host header".to_string())?;
    let (host, port) = split_host_port(&host_header, 80)?;
    let path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    Ok((host, port, path, host_header))
}

async fn resolve_host(ctx: &HttpCtx, host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let (tx, rx) = oneshot::channel();
    if ctx
        .cmd_tx
        .send(Event::Resolve {
            host: host.to_string(),
            reply: tx,
        })
        .is_err()
    {
        return Err("tunnel closed".into());
    }
    match rx.await {
        Ok(r) => r,
        Err(_) => Err("tunnel closed".into()),
    }
}

async fn dial_host(ctx: &HttpCtx, host: &str, port: u16) -> Result<Arc<ConnShared>, String> {
    let addrs = resolve_host(ctx, host).await?;
    if addrs.is_empty() {
        return Err("no such host".into());
    }
    let mut last = String::from("connection refused");
    for ip in addrs.into_iter().take(4) {
        let remote = SocketAddr::new(ip, port);
        let shared = Arc::new(ConnShared::new(ctx.cmd_tx.clone()));
        let (tx, rx) = oneshot::channel();
        if ctx
            .cmd_tx
            .send(Event::Dial {
                remote,
                shared: shared.clone(),
                reply: tx,
            })
            .is_err()
        {
            return Err("tunnel closed".into());
        }
        match rx.await {
            Ok(Ok(())) => return Ok(shared),
            Ok(Err(e)) => last = e,
            Err(_) => return Err("tunnel closed".into()),
        }
    }
    Err(last)
}

async fn handle_http_conn(mut stream: TcpStream, ctx: HttpCtx) {
    let _ = stream.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > HTTP_HEADER_LIMIT {
            write_log(&ctx.log, "read request failed: request header too large");
            return;
        }
        let mut tmp = [0u8; 4096];
        match stream.read(&mut tmp).await {
            Ok(0) => {
                if !buf.is_empty() {
                    write_log(&ctx.log, "read request failed: unexpected EOF");
                }
                return;
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => {
                write_log(&ctx.log, &format!("read request failed: {e}"));
                return;
            }
        }
    };

    let req = match parse_request_head(&buf) {
        Ok(r) => r,
        Err(e) => {
            write_log(&ctx.log, &format!("read request failed: {e}"));
            return;
        }
    };
    let leftover = buf[req.header_end..].to_vec();
    let _ = header_end;

    match req.method.as_str() {
        "CONNECT" => {
            let (host, port) = match split_host_port(&req.target, 443) {
                Ok(v) => v,
                Err(e) => {
                    write_log(
                        &ctx.log,
                        &format!("dial proxy failed: tun tcp dial failed: {e}"),
                    );
                    return;
                }
            };
            let shared = match dial_host(&ctx, &host, port).await {
                Ok(s) => s,
                Err(e) => {
                    write_log(
                        &ctx.log,
                        &format!("dial proxy failed: tun tcp dial failed: {e}"),
                    );
                    return;
                }
            };
            if let Err(e) = stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
            {
                write_log(&ctx.log, &format!("dial proxy failed: conn write failed: {e}"));
                shared.abort();
                return;
            }
            if !leftover.is_empty() && !shared.write_tun(&leftover).await {
                shared.abort();
                return;
            }
            relay_tunnel(stream, shared).await;
        }
        "GET" => {
            let (host, port, origin_path, authority_for_host) = match parse_get_target(&req) {
                Ok(v) => v,
                Err(e) => {
                    write_log(&ctx.log, &format!("read request failed: {e}"));
                    return;
                }
            };
            let shared = match dial_host(&ctx, &host, port).await {
                Ok(s) => s,
                Err(e) => {
                    write_log(
                        &ctx.log,
                        &format!("dial proxy failed: tun tcp dial failed: {e}"),
                    );
                    return;
                }
            };
            let mut out = Vec::with_capacity(256 + leftover.len());
            out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.method, origin_path).as_bytes());
            let has_host = req.header_lines.iter().any(|line| {
                line.split_once(':')
                    .map(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
                    .unwrap_or(false)
            });
            if !has_host {
                out.extend_from_slice(format!("Host: {authority_for_host}\r\n").as_bytes());
            }
            for line in &req.header_lines {
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&leftover);
            if !shared.write_tun(&out).await {
                shared.abort();
                return;
            }
            relay_tunnel(stream, shared).await;
        }
        other => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            write_log(&ctx.log, &format!("unsupported protocol: {other}"));
        }
    }
}

async fn relay_tunnel(mut stream: TcpStream, shared: Arc<ConnShared>) {
    let mut cbuf = vec![0u8; 16 * 1024];
    let mut tbuf = vec![0u8; 16 * 1024];
    enum Next {
        Client(io::Result<usize>),
        Tunnel(RxRead),
    }
    let mut reset = false;
    loop {
        let next = {
            let mut read_client = Box::pin(stream.read(&mut cbuf)).fuse();
            let mut read_tun = Box::pin(shared.read_rx(&mut tbuf)).fuse();
            futures::select! {
                r = read_client => Next::Client(r),
                r = read_tun => Next::Tunnel(r),
            }
        };
        match next {
            Next::Client(Ok(0)) | Next::Client(Err(_)) => break,
            Next::Client(Ok(n)) => {
                if !shared.write_tun(&cbuf[..n]).await {
                    reset = true;
                    break;
                }
            }
            Next::Tunnel(RxRead::Data(n)) => {
                if n == 0 || stream.write_all(&tbuf[..n]).await.is_err() {
                    break;
                }
            }
            Next::Tunnel(RxRead::Eof) => {
                let _ = stream.shutdown().await;
                break;
            }
            Next::Tunnel(RxRead::Reset) => {
                reset = true;
                break;
            }
        }
    }
    if reset {
        shared.abort();
    } else {
        shared.finish();
    }
}
