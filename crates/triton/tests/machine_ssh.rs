//! Run the CLI against a local scheduler and WebSocket.
use std::process::Stdio;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const ID: &str = "0123456789abcdef";
const TOKEN: &str = "test-token";
const LIMIT: Duration = Duration::from_secs(10);

fn cli(dir: &tempfile::TempDir, base: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_triton"));
    cmd.env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("TRITON_TOKEN", TOKEN)
        .env("NO_PROXY", "*")
        .args(["machine", "--api", base])
        .kill_on_drop(true);
    cmd
}

fn auth(h: &HeaderMap) {
    assert_eq!(h["x-token"], TOKEN);
    assert!(!h.contains_key("authorization"));
}

fn machine(status: &str) -> Value {
    json!({"id": ID, "name": "web", "owner":"12345678-1234-1234-1234-123456789abc",
        "spec":{"image":"guest","vcpus":1,"memory_mb":512},"status":status})
}

#[tokio::test]
async fn stdio_is_binary_and_answers_idle_pings() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/test", listener.local_addr().unwrap());
    let mut child = cli(&dir, &base)
        .args(["ssh", "--stdio", &format!("id:{ID}")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    timeout(LIMIT, async {
        let (socket, _) = listener.accept().await.unwrap();
        #[expect(
            clippy::result_large_err,
            reason = "the handshake API fixes the error type"
        )]
        let mut ws =
            tokio_tungstenite::accept_hdr_async(socket, |r: &Request, response: Response| {
                auth(r.headers());
                assert_eq!(r.uri().path(), format!("/test/v1/machines/{ID}/ssh"));
                Ok(response)
            })
            .await
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let ping = b"abcdef".to_vec();
        ws.send(Message::Ping(ping.clone().into())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::Pong(ping.into())
        );
        let raw = [0, 255, 13, 10, 128, 0];
        stdin.write_all(&raw).await.unwrap();
        let mut got = Vec::new();
        while got.len() < raw.len() {
            let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
                panic!()
            };
            got.extend_from_slice(&bytes);
        }
        assert_eq!(got, raw);
        ws.send(Message::binary(got)).await.unwrap();
        use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
        ws.close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "session limit\nreached".into(),
        }))
        .await
        .unwrap();
        // The proxy must finish even while its caller holds the input pipe open.
        let out = child.wait_with_output().await.unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, raw);
        let diagnostic = String::from_utf8(out.stderr).unwrap();
        assert!(diagnostic.contains("1008"), "{diagnostic}");
        assert!(
            diagnostic.contains(r#""session limit\nreached""#),
            "{diagnostic}"
        );
    })
    .await
    .unwrap();
}

async fn serve(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    base
}

#[tokio::test]
async fn proxy_reports_upgrade_errors_on_stderr_only() {
    let dir = tempfile::tempdir().unwrap();
    let base = serve(
        Router::new()
            .route(
                "/v1/machines",
                get(|h: HeaderMap| async move {
                    auth(&h);
                    Json([machine("pending")])
                }),
            )
            .route(
                "/v1/machines/{id}/ssh",
                get(|h: HeaderMap| async move {
                    auth(&h);
                    (axum::http::StatusCode::CONFLICT, TOKEN)
                }),
            ),
    )
    .await;
    let out = cli(&dir, &base)
        .args(["ssh", "--stdio", "web.triton"])
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let why = String::from_utf8(out.stderr).unwrap();
    assert!(why.contains("409"), "{why}");
    assert!(!why.contains(TOKEN));
}

#[cfg(unix)]
#[tokio::test]
async fn native_ssh_pins_the_id_propagates_exit_and_forgets_only_after_restart() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("ssh");
    fs::write(
        &fake,
        r#"#!/bin/sh
case "$2" in
    kex) echo sntrup761x25519-sha512@openssh.com; exit 0 ;;
    key) echo ssh-ed25519; echo ssh-mldsa44-ed25519; exit 0 ;;
esac
printf '%s\n' "$@" "$TRITON_API" "$TRITON_SSH_HOSTS"
echo "0123456789abcdef ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f" > "$TRITON_SSH_HOSTS"
exit 42
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let stopped = Arc::new(AtomicBool::new(false));
    let state = stopped.clone();
    let second_owner = Arc::new(AtomicBool::new(false));
    let changed = second_owner.clone();
    let base = serve(
        Router::new()
            .route(
                "/v1/machines",
                get(move || async move {
                    let mut web = machine("running");
                    if changed.load(Ordering::SeqCst) {
                        web["owner"] = json!("22345678-1234-1234-1234-123456789abc");
                    }
                    Json([web])
                }),
            )
            .route(
                "/v1/machines/{id}",
                get(move || async move {
                    Json(machine(if state.load(Ordering::SeqCst) {
                        "stopped"
                    } else {
                        "running"
                    }))
                }),
            )
            .route(
                "/v1/machines/{id}/start",
                axum::routing::post(|| async { Json(machine("pending")) }),
            ),
    )
    .await;
    let out = cli(&dir, &base)
        .env("PATH", dir.path())
        .args(["ssh", "web", "-i", "id_test", "--", "-V"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let args = String::from_utf8(out.stdout).unwrap();
    assert!(!args.contains(TOKEN));
    assert!(args.contains(&format!("machine ssh --stdio id:{ID}")));
    assert!(args.contains(&format!("-oHostKeyAlias={ID}")));
    assert!(args.contains("-oStrictHostKeyChecking=accept-new"));
    assert!(args.contains(&format!("-i\nid_test\n--\n{ID}.triton\n-V\n{base}")));
    let file = std::path::Path::new(args.lines().last().unwrap());
    assert!(file.is_file());
    second_owner.store(true, Ordering::SeqCst);
    for reset in [false, true] {
        let mut cmd = cli(&dir, &base);
        cmd.env("PATH", dir.path()).args(["ssh", "web"]);
        if reset {
            cmd.arg("--reset-host-key");
        }
        let out = cmd.output().await.unwrap();
        assert_eq!(
            out.status.code(),
            Some(42),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let options = String::from_utf8(out.stdout).unwrap();
        assert_eq!(options.lines().last(), file.to_str());
        assert!(options.contains("-oPubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519,ssh-ed25519\n"));
        let expected = if reset {
            "ssh-mldsa44-ed25519,ssh-ed25519"
        } else {
            "ssh-ed25519"
        };
        assert!(options.contains(&format!("-oHostKeyAlgorithms={expected}\n")));
        assert!(fs::read_to_string(file).unwrap().starts_with(ID));
    }
    for restart in [false, true] {
        stopped.store(restart, Ordering::SeqCst);
        let out = cli(&dir, &base).args(["start", ID]).output().await.unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(file.is_file(), !restart);
    }
}
