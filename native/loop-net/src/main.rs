// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop-net`: Dumb, protocol-agnostic Rust `iroh` QUIC transport sidecar for Loop Layer 0.
//
// Knows ZERO Loop semantics (no services, no grants, no policies, no add-ons):
//   - Outbound: `dial(endpointId)` -> raw bidirectional Unix socket bridged to an iroh QUIC stream
//   - Inbound:  `accept()`         -> emits `(remoteEndpointId, streamSocket)` bridged to a raw stream
//
// Direct QUIC + UDP NAT hole-punching + stateless encrypted relay (n0 default or custom --relay-url).
// All Loop framing, grants, approvals, Vault, and add-ons stay 100% in Node Layer 0.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

const LOOP_NET_ALPN: &[u8] = b"loop-net/1";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlCommand {
    cmd: String,
    #[serde(default)]
    endpoint_id: Option<String>,
    #[serde(default)]
    bridge_socket: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReadyEvent {
    event: &'static str,
    endpoint_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_url: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncomingEvent {
    event: &'static str,
    remote_endpoint_id: String,
    stream_socket: String,
}

#[derive(Debug, Serialize)]
struct ControlReply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct CliArgs {
    data_dir: PathBuf,
    control_sock: PathBuf,
    key_file: Option<PathBuf>,
    relay_url: Option<String>,
}

fn parse_args() -> Result<CliArgs> {
    let mut args = std::env::args().skip(1);
    let mut data_dir: Option<PathBuf> = None;
    let mut control_sock: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut relay_url: Option<String> = std::env::var("LOOP_IROH_RELAY_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                data_dir = Some(PathBuf::from(args.next().context("--data-dir requires a value")?));
            }
            "--control-sock" => {
                control_sock = Some(PathBuf::from(args.next().context("--control-sock requires a value")?));
            }
            "--key-file" => {
                key_file = Some(PathBuf::from(args.next().context("--key-file requires a value")?));
            }
            "--relay-url" => {
                let v = args.next().context("--relay-url requires a value")?;
                relay_url = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
            }
            "-h" | "--help" => {
                println!("Usage: loop-net --data-dir <dir> --control-sock <path> [--key-file <32-byte-seed>] [--relay-url <https://...>]");
                std::process::exit(0);
            }
            other => return Err(anyhow!("Unknown argument: {other}")),
        }
    }
    let dir = data_dir.unwrap_or_else(|| PathBuf::from("."));
    let sock = control_sock.unwrap_or_else(|| dir.join("iroh-ctrl.sock"));
    Ok(CliArgs {
        data_dir: dir,
        control_sock: sock,
        key_file,
        relay_url,
    })
}

fn load_or_create_secret_key(data_dir: &Path, key_file: Option<&Path>) -> Result<SecretKey> {
    std::fs::create_dir_all(data_dir)?;
    let key_path = key_file.map(PathBuf::from).unwrap_or_else(|| data_dir.join("iroh.key"));
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Invalid key file length (expected 32 raw Ed25519 seed bytes)"))?;
        return Ok(SecretKey::from_bytes(&arr));
    }
    let mut rng = rand_bytes_32()?;
    let key = SecretKey::from_bytes(&rng);
    rng.fill(0);
    std::fs::write(&key_path, key.to_bytes())?;
    let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    Ok(key)
}

fn rand_bytes_32() -> Result<[u8; 32]> {
    use std::io::Read;
    let mut buf = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom").context("Failed to open /dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn emit_stdout<T: Serialize>(value: &T) {
    if let Ok(line) = serde_json::to_string(value) {
        println!("{line}");
    }
}

async fn bridge_quic_to_unix(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    unix: UnixStream,
) {
    let (mut u_read, mut u_write) = unix.into_split();
    let c2s = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut u_read, &mut send).await;
        let _ = send.finish();
    });
    let s2c = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut recv, &mut u_write).await;
        let _ = u_write.shutdown().await;
    });
    let _ = tokio::join!(c2s, s2c);
}

async fn handle_incoming_connection(
    conn: iroh::endpoint::Connection,
    data_dir: PathBuf,
    counter: Arc<AtomicU64>,
) {
    let remote_endpoint_id = conn.remote_id().to_string();
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let remote_id = remote_endpoint_id.clone();
        let dir = data_dir.clone();
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            if let Err(err) = handle_incoming_stream(send, recv, remote_id, dir, seq).await {
                eprintln!("[loop-net] incoming stream error: {err:#}");
            }
        });
    }
}

async fn handle_incoming_stream(
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    remote_endpoint_id: String,
    data_dir: PathBuf,
    seq: u64,
) -> Result<()> {
    let sock_dir = data_dir
        .to_str()
        .filter(|s| s.len() <= 70)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let sock_path = sock_dir.join(format!("li-{}-{seq}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)?;
    let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));

    emit_stdout(&IncomingEvent {
        event: "incoming",
        remote_endpoint_id,
        stream_socket: sock_path.to_string_lossy().to_string(),
    });

    let accept_res = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept()).await;
    let _ = std::fs::remove_file(&sock_path);
    let (unix, _) = accept_res.context("Host did not attach to incoming stream socket")??;
    bridge_quic_to_unix(send, recv, unix).await;
    Ok(())
}

type ConnPool = Arc<Mutex<HashMap<EndpointId, iroh::endpoint::Connection>>>;

async fn get_or_connect(
    endpoint: &Endpoint,
    pool: &ConnPool,
    target_id: EndpointId,
) -> Result<iroh::endpoint::Connection> {
    {
        let mut guard = pool.lock().await;
        if let Some(existing) = guard.get(&target_id) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&target_id);
        }
    }
    let addr = EndpointAddr::from(target_id);
    let conn = endpoint.connect(addr, LOOP_NET_ALPN).await.context("iroh connect failed")?;
    pool.lock().await.insert(target_id, conn.clone());
    Ok(conn)
}

async fn handle_control_client(stream: UnixStream, endpoint: Endpoint, pool: ConnPool) {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
        return;
    }
    let cmd: ControlCommand = match serde_json::from_str(line.trim()) {
        Ok(c) => c,
        Err(err) => {
            let reply = serde_json::to_string(&ControlReply { ok: false, error: Some(err.to_string()) }).unwrap();
            let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
            return;
        }
    };

    if cmd.cmd != "dial" {
        let reply = serde_json::to_string(&ControlReply {
            ok: false,
            error: Some(format!("Unknown command: {}", cmd.cmd)),
        })
        .unwrap();
        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
        return;
    }

    let res: Result<()> = async {
        let ep_id_str = cmd.endpoint_id.context("endpointId is required")?;
        let bridge_socket = PathBuf::from(cmd.bridge_socket.context("bridgeSocket is required")?);
        let target_id = EndpointId::from_str(&ep_id_str).context("Invalid target iroh EndpointId")?;

        // Reuse pooled direct QUIC connection when alive; retry once if stale.
        let conn = get_or_connect(&endpoint, &pool, target_id).await?;
        let (send, recv) = match conn.open_bi().await {
            Ok(pair) => pair,
            Err(_) => {
                pool.lock().await.remove(&target_id);
                let fresh = get_or_connect(&endpoint, &pool, target_id).await?;
                fresh.open_bi().await.context("iroh open_bi failed")?
            }
        };

        let _ = std::fs::remove_file(&bridge_socket);
        let listener = UnixListener::bind(&bridge_socket)?;
        let _ = std::fs::set_permissions(&bridge_socket, std::fs::Permissions::from_mode(0o600));

        let reply = serde_json::to_string(&ControlReply { ok: true, error: None })?;
        w.write_all(format!("{reply}\n").as_bytes()).await?;

        tokio::spawn(async move {
            let accept_res = tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept()).await;
            let _ = std::fs::remove_file(&bridge_socket);
            if let Ok(Ok((unix, _))) = accept_res {
                bridge_quic_to_unix(send, recv, unix).await;
            }
        });
        Ok(())
    }
    .await;

    if let Err(err) = res {
        let reply = serde_json::to_string(&ControlReply {
            ok: false,
            error: Some(format!("{err:#}")),
        })
        .unwrap();
        let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let secret_key = load_or_create_secret_key(&args.data_dir, args.key_file.as_deref())?;

    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(vec![LOOP_NET_ALPN.to_vec()]);

    if let Some(ref url_str) = args.relay_url {
        let relay_url = RelayUrl::from_str(url_str).context("Invalid --relay-url")?;
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(relay_url)));
    }

    let endpoint = builder.bind().await.context("Failed to bind iroh QUIC endpoint")?;

    let _ = std::fs::remove_file(&args.control_sock);
    let ctrl_listener = UnixListener::bind(&args.control_sock).context("Failed to bind control socket")?;
    let _ = std::fs::set_permissions(&args.control_sock, std::fs::Permissions::from_mode(0o600));

    emit_stdout(&ReadyEvent {
        event: "ready",
        endpoint_id: endpoint.id().to_string(),
        relay_url: args.relay_url.clone(),
    });

    let accept_ep = endpoint.clone();
    let accept_dir = args.data_dir.clone();
    let stream_counter = Arc::new(AtomicU64::new(1));
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let dir = accept_dir.clone();
            let counter = stream_counter.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => handle_incoming_connection(conn, dir, counter).await,
                    Err(err) => eprintln!("[loop-net] accept error: {err:#}"),
                }
            });
        }
    });

    let conn_pool: ConnPool = Arc::new(Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            accepted = ctrl_listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let ep = endpoint.clone();
                    let pool = conn_pool.clone();
                    tokio::spawn(async move {
                        handle_control_client(stream, ep, pool).await;
                    });
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&args.control_sock);
    endpoint.close().await;
    Ok(())
}
