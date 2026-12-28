use crate::service::{AgentService, SharedTarget};
use ai_dump_protocol::{
    AgentConfig, DISCOVERY_MAGIC, DISCOVERY_PROTOCOL_VERSION, DiscoveryBeacon, DiscoveryProbe,
    RpcRequest, RpcResponse, read_frame, write_frame,
};
use anyhow::Result;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[cfg(unix)]
use std::{
    fs,
    os::unix::{
        fs::PermissionsExt,
        io::{AsRawFd, FromRawFd, OwnedFd},
        net::{UnixListener, UnixStream},
    },
    process::Command,
};

pub fn run_stdio(dump_dir: PathBuf) -> Result<()> {
    let target: SharedTarget = Arc::new(Mutex::new(None));
    let service = AgentService::new(dump_dir, false, target, None);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    serve_stream(&mut reader, &mut writer, &service, false)
}

fn serve_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    service: &AgentService,
    require_auth: bool,
) -> Result<()> {
    let mut authenticated = !require_auth;
    while let Some(req) = read_frame::<_, RpcRequest>(reader)? {
        let resp = service.handle_authed(req, &mut authenticated);
        write_frame(writer, &resp)?;
        if service.stop_requested.load(Ordering::Acquire) {
            break;
        }
    }
    Ok(())
}

fn spawn_discovery_responder(
    config: &AgentConfig,
    tcp_port: u16,
    shared_target: SharedTarget,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    let bind = format!("{}:{}", config.bind_addr, config.discovery_port);
    let socket = UdpSocket::bind(&bind)?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = socket.set_broadcast(true);
    let identity = crate::ksu::device_identity(config.device_name.as_deref());
    let ksu_available = crate::ksu::query_status(false).available;
    let auth_required = config.token.as_deref().is_some_and(|s| !s.is_empty());

    eprintln!(
        "ai-dump-agent discovery responder listening on udp:{bind} (id={}, model='{}', tcp_port={tcp_port})",
        identity.id, identity.model
    );

    let handle = thread::Builder::new()
        .name("lan-discovery".into())
        .spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Acquire) {
                let (n, peer) = match socket.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => continue,
                };
                let Ok(probe) = serde_json::from_slice::<DiscoveryProbe>(&buf[..n]) else {
                    continue;
                };
                if !probe.is_valid() {
                    continue;
                }
                let (active_pid, active_name) = shared_target
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .map(|(p, n)| (Some(p), Some(n)))
                    .unwrap_or((None, None));
                let beacon = DiscoveryBeacon {
                    magic: DISCOVERY_MAGIC.to_owned(),
                    version: DISCOVERY_PROTOCOL_VERSION,
                    device_id: identity.id.clone(),
                    device_model: identity.model.clone(),
                    android_release: identity.android_release.clone(),
                    arch: std::env::consts::ARCH.to_owned(),
                    agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                    tcp_port,
                    ksu_available,
                    auth_required,
                    active_pid,
                    active_name,
                };
                if let Ok(encoded) = serde_json::to_vec(&beacon) {
                    let _ = socket.send_to(&encoded, peer);
                }
            }
        })?;
    Ok(handle)
}

/// Internal unprivileged RPC parsing worker (fd 3 = client socket, fd 4 = supervisor IPC).
/// Only deserializes untrusted client frames and relays typed JSON messages to the supervisor.
#[cfg(unix)]
pub fn run_worker() -> Result<()> {
    crate::ksu::restrict_worker()?;
    let client_fd = unsafe { OwnedFd::from_raw_fd(3) };
    let ipc_fd = unsafe { OwnedFd::from_raw_fd(4) };
    unsafe {
        libc::fcntl(client_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(ipc_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    // File wraps any connected stream socket fd (AF_UNIX or AF_INET) for read/write.
    let mut client = std::fs::File::from(client_fd);
    let mut client_writer = client.try_clone()?;
    let mut ipc = UnixStream::from(ipc_fd);
    let mut ipc_writer = ipc.try_clone()?;

    while let Some(req) = read_frame::<_, RpcRequest>(&mut client)? {
        write_frame(&mut ipc_writer, &req)?;
        let Some(resp) = read_frame::<_, RpcResponse>(&mut ipc)? else {
            break;
        };
        write_frame(&mut client_writer, &resp)?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn run_worker() -> Result<()> {
    anyhow::bail!("privilege-separated worker mode is only available on Linux/Android")
}

#[cfg(unix)]
pub fn run_daemon(
    socket_path: &Path,
    config: AgentConfig,
    dump_dir: PathBuf,
    priv_sep: bool,
) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::create_dir_all(&dump_dir)?;
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let shared_target: SharedTarget = Arc::new(Mutex::new(None));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let service = Arc::new(AgentService::new(
        dump_dir,
        priv_sep,
        shared_target.clone(),
        config.token.clone(),
    ));

    let tcp_listener = if config.lan_tcp {
        let addr = format!("{}:{}", config.bind_addr, config.tcp_port);
        let l = TcpListener::bind(&addr)?;
        l.set_nonblocking(true)?;
        eprintln!(
            "ai-dump-agent listening on unix:{} and tcp:{addr}",
            socket_path.display()
        );
        Some((l, config.tcp_port))
    } else {
        eprintln!("ai-dump-agent listening on unix:{}", socket_path.display());
        None
    };

    let discovery_handle = if config.discovery {
        if let Some((_, tcp_port)) = &tcp_listener {
            match spawn_discovery_responder(&config, *tcp_port, shared_target, stop_flag.clone()) {
                Ok(h) => Some(h),
                Err(e) => {
                    eprintln!("warning: discovery responder failed to start: {e}");
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    while !service.stop_requested.load(Ordering::Acquire) {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_nonblocking(false);
            // Local Unix socket is 0600 (root-only), so it does not require LAN token auth.
            let service = service.clone();
            thread::spawn(move || {
                let fd = stream.as_raw_fd();
                handle_client_fd(fd, stream, &service, priv_sep, false);
            });
            continue;
        }
        if let Some((ref tl, _)) = tcp_listener {
            if let Ok((stream, peer)) = tl.accept() {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let require_auth = service.requires_auth();
                eprintln!("lan client connected from {peer} (auth_required={require_auth})");
                let service = service.clone();
                thread::spawn(move || {
                    let fd = stream.as_raw_fd();
                    handle_client_fd(fd, stream, &service, priv_sep, require_auth);
                });
                continue;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }

    stop_flag.store(true, Ordering::Release);
    if let Some(h) = discovery_handle {
        let _ = h.join();
    }
    let _ = fs::remove_file(socket_path);
    Ok(())
}

#[cfg(unix)]
fn handle_client_fd<S: Read + Write>(
    client_raw: i32,
    mut stream: S,
    service: &AgentService,
    priv_sep: bool,
    require_auth: bool,
) where
    S: TryClone,
{
    if !priv_sep {
        let Ok(mut writer) = stream.try_clone_stream() else {
            return;
        };
        let _ = serve_stream(&mut stream, &mut writer, service, require_auth);
        return;
    }

    let Ok((mut sup_ipc, worker_ipc)) = UnixStream::pair() else {
        return;
    };
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let ipc_raw = worker_ipc.as_raw_fd();

    let mut cmd = Command::new(exe);
    cmd.arg("worker");
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(client_raw, 3) < 0 || libc::dup2(ipc_raw, 4) < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::fcntl(3, libc::F_SETFD, 0);
            libc::fcntl(4, libc::F_SETFD, 0);
            Ok(())
        });
    }
    let Ok(mut child) = cmd.spawn() else {
        let Ok(mut writer) = stream.try_clone_stream() else {
            return;
        };
        let _ = serve_stream(&mut stream, &mut writer, service, require_auth);
        return;
    };
    drop(worker_ipc);
    drop(stream);

    if let Ok(mut ipc_writer) = sup_ipc.try_clone() {
        let _ = serve_stream(&mut sup_ipc, &mut ipc_writer, service, require_auth);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
trait TryClone: Sized {
    fn try_clone_stream(&self) -> io::Result<Self>;
}

#[cfg(unix)]
impl TryClone for UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

#[cfg(unix)]
impl TryClone for std::net::TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

#[cfg(not(unix))]
pub fn run_daemon(
    _socket_path: &Path,
    config: AgentConfig,
    dump_dir: PathBuf,
    _priv_sep: bool,
) -> Result<()> {
    let addr = format!("{}:{}", config.bind_addr, config.tcp_port);
    let listener = TcpListener::bind(&addr)?;
    listener.set_nonblocking(true)?;
    eprintln!("ai-dump-agent (host mode) listening on tcp:{addr}");

    let shared_target: SharedTarget = Arc::new(Mutex::new(None));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let service = Arc::new(AgentService::new(
        dump_dir,
        false,
        shared_target.clone(),
        config.token.clone(),
    ));

    let discovery_handle = if config.discovery {
        spawn_discovery_responder(&config, config.tcp_port, shared_target, stop_flag.clone()).ok()
    } else {
        None
    };

    while !service.stop_requested.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let require_auth = service.requires_auth();
                let service = service.clone();
                thread::spawn(move || {
                    if let Ok(mut writer) = stream.try_clone() {
                        let _ = serve_stream(&mut stream, &mut writer, &service, require_auth);
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    stop_flag.store(true, Ordering::Release);
    if let Some(h) = discovery_handle {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(unix)]
pub fn ctl_request(socket_path: &Path, req: &RpcRequest) -> Result<RpcResponse> {
    let mut stream = UnixStream::connect(socket_path)?;
    write_frame(&mut stream, req)?;
    let resp = read_frame::<_, RpcResponse>(&mut stream)?
        .ok_or_else(|| anyhow::anyhow!("agent closed connection without response"))?;
    Ok(resp)
}

#[cfg(not(unix))]
pub fn ctl_request(_socket_path: &Path, _req: &RpcRequest) -> Result<RpcResponse> {
    anyhow::bail!("Unix control socket is only available on Linux/Android")
}
