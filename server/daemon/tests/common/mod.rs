use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub fn setup() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let config = r#"
        version = "2"
        domain = "idm.example.com"
        origin = "https://idm.example.com"
        bindaddress = "127.0.0.1:0"
        adminbindpath = "admin.sock"
        db_path = "./kanidm.db"
        tls_chain = "./chain.pem"
        tls_key = "./key.pem"
        thread_count = 1
        role = "WriteReplicaNoUI"
    "#;
    fs::write(dir.path().join("server.toml"), config).unwrap();
    dir
}

pub fn cli(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kanidmd"));
    command
        .env_clear()
        .current_dir(path)
        .args(["--config-path", "server.toml"]);
    command
}

pub fn run(path: &Path, args: &[&str]) -> bool {
    cli(path).args(args).output().unwrap().status.success()
}

pub struct Server(pub Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn start_server(path: &Path) -> Server {
    // A killed fixture can leave a stale socket pathname behind.
    let socket = path.join("admin.sock");
    if socket.exists() {
        fs::remove_file(&socket).unwrap();
    }
    let mut server = Server(
        cli(path)
            .arg("server")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let start = Instant::now();
            while !socket.exists() {
                assert!(server.0.try_wait().unwrap().is_none());
                assert!(start.elapsed() < Duration::from_secs(30));
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });
    server
}
