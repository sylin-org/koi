#![forbid(unsafe_code)]
use koi::{
    kernel::{Kernel, grant::CallerContext, persist::StateDir},
    surfaces::{cli::tunnel, http},
};
use std::{fs, path::Path, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::{sleep, timeout},
};

#[test]
fn helper_child() {
    let Some(dir) = std::env::var_os("COMPANION_TEST_DIR") else {
        return;
    };
    let dir = Path::new(&dir);
    let vars = [
        "HOST",
        "PORT",
        "KOI_MACHINE",
        "KOI_SUFFIX",
        "KOI_PUBLIC_URL",
        "KOI_SERVICE_NAME",
        "KOI_URL",
        "KOI_TOKEN_FILE",
    ]
    .into_iter()
    .filter_map(|key| std::env::var(key).ok().map(|v| (key, v)))
    .collect::<std::collections::BTreeMap<_, _>>();
    fs::write(dir.join("env"), serde_json::to_vec(&vars).expect("json")).expect("env");
    for _ in 0..600 {
        if dir.join("stop").exists() {
            std::process::exit(37);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("wrapper did not stop");
}
fn cli(addr: std::net::SocketAddr, dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_koi"));
    cmd.env("KOI_DATA_DIR", dir)
        .env("COMPANION_TEST_DIR", dir)
        .args(["--url", &format!("http://{addr}")])
        .kill_on_drop(true)
        .stderr(Stdio::piped());
    cmd
}
fn start(mut cmd: Command, opts: &[&str]) -> tokio::process::Child {
    cmd.args(["run", "api"])
        .args(opts)
        .arg("--")
        .arg(std::env::current_exe().expect("exe"))
        .args(["--exact", "helper_child"])
        .spawn()
        .expect("wrapper")
}
async fn wait(child: &mut tokio::process::Child, ready: impl Fn() -> bool) {
    timeout(Duration::from_secs(12), async {
        while !ready() {
            if let Some(status) = child.try_wait().expect("wait") {
                let mut err = String::new();
                child
                    .stderr
                    .take()
                    .expect("stderr")
                    .read_to_string(&mut err)
                    .await
                    .expect("err");
                panic!("{status} {err}");
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("ready");
}
async fn finish(child: tokio::process::Child, dir: &Path) -> String {
    fs::write(dir.join("stop"), []).expect("release");
    let out = timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .expect("timeout")
        .expect("exit");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(37), "{err}");
    err
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publishes_replays_and_withdraws() {
    let tmp = tempfile::tempdir().expect("temp");
    let dir = tmp.path();
    let state = Arc::new(StateDir::open(dir).expect("state"));
    let first = Kernel::new();
    first.attach_state_dir(state.clone()).expect("attach");
    let server = http::bind_and_serve(
        ([127, 0, 0, 1], 0).into(),
        first.clone(),
        CallerContext::local_operator(),
    )
    .await
    .expect("bind");
    let addr = server.addr;
    let mut child = start(
        cli(addr, dir),
        &["--auto-port", "--workload-token", "--health", "/status"],
    );
    wait(&mut child, || {
        dir.join("env").exists() && !first.store().offers.snapshot().rows.is_empty()
    })
    .await;
    let vars: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("env")).expect("env")).expect("json");
    let port = vars["PORT"]
        .as_str()
        .expect("port")
        .parse::<u16>()
        .expect("numeric");
    assert!(port > 0);
    assert_eq!(vars["HOST"], "127.0.0.1");
    assert_eq!(vars["KOI_SERVICE_NAME"], "api");
    assert_eq!(vars["KOI_URL"], format!("http://{addr}"));
    assert_eq!(vars["KOI_PUBLIC_URL"], format!("http://127.0.0.1:{port}"));
    assert!(vars["KOI_MACHINE"].is_string() && vars["KOI_SUFFIX"].is_string());
    let file = Path::new(vars["KOI_TOKEN_FILE"].as_str().expect("file"));
    assert!(!fs::read(file).expect("token").is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(file.metadata().expect("mode").mode() & 0o777, 0o600);
    }
    let old = first.store().offers.snapshot().rows[0].clone();
    server.shutdown().await;
    let next = Kernel::new();
    next.attach_state_dir(state).expect("attach");
    assert!(next.store().offers.snapshot().rows.is_empty());
    let server = http::bind_and_serve(addr, next.clone(), CallerContext::local_operator())
        .await
        .expect("restart");
    wait(&mut child, || {
        !next.store().offers.snapshot().rows.is_empty()
    })
    .await;
    assert_eq!(
        old.generation,
        next.store().offers.snapshot().rows[0].generation
    );
    assert!(finish(child, dir).await.is_empty());
    assert!(next.store().offers.snapshot().rows.is_empty());
    assert!(!file.exists());
    let saved = fs::read_to_string(dir.join("workload_tokens.json")).expect("saved");
    assert!(!saved.contains("api"), "{saved}");
    server.shutdown().await;
}
#[tokio::test]
async fn offline_fallback_can_be_disabled() {
    let tmp = tempfile::tempdir().expect("temp");
    let dir = tmp.path();
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("port")
        .local_addr()
        .expect("addr");
    let out = start(cli(addr, dir), &["--port", "8200", "--no-koi-fallback"])
        .wait_with_output()
        .await
        .expect("exit");
    assert!(!out.status.success() && !dir.join("env").exists());
    let child = start(cli(addr, dir), &["--port", "8200"]);
    assert_eq!(finish(child, dir).await.matches("offline").count(), 1);
    let vars: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("env")).expect("env")).expect("json");
    assert_eq!(vars["PORT"], "8200");
    assert!(vars["KOI_TOKEN_FILE"].is_null());
}
#[tokio::test]
async fn validates_targets_listeners_and_exact_ack() {
    let tmp = tempfile::tempdir().expect("temp");
    let server = http::bind_and_serve(
        ([127, 0, 0, 1], 0).into(),
        Kernel::new(),
        CallerContext::local_operator(),
    )
    .await
    .expect("bind");
    for args in [
        &["call", "api.host.internal"][..],
        &["call", "http://host"],
        &["call", "api", "/", "-H", "Host: fake"],
        &["tunnel", "api", "--listen", "0.0.0.0:1234"],
    ] {
        assert!(
            !cli(server.addr, tmp.path())
                .args(args)
                .output()
                .await
                .expect("exit")
                .status
                .success()
        );
    }
    server.shutdown().await;
    let id = "a".repeat(64);
    for ack in [id.clone(), "b".repeat(64)] {
        let (mut app, mut daemon) = tokio::io::duplex(1024);
        let request = format!("KOI/2 connect api.host.internal {id}\n");
        let mut got = vec![0; request.len()];
        daemon
            .write_all(format!("READY KOI/2 connect api.host.internal {ack}\n!").as_bytes())
            .await
            .expect("ack");
        assert_eq!(
            tunnel::connect(&mut app, "api.host.internal", &id)
                .await
                .is_ok(),
            id == ack
        );
        daemon.read_exact(&mut got).await.expect("request");
        assert_eq!(got, request.as_bytes());
        assert_eq!(app.read_u8().await.expect("payload"), b'!');
    }
}
