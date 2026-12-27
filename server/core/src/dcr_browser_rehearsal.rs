//! The Playwright launcher runs this test in a dedicated process with a disposable state directory.

use super::*;
use crate::config::TlsConfiguration;
use kanidmd_lib::idm::oauth2::dynamic::fixtures;
use std::{env, io};

pub(super) async fn initialise_fixture(
    backend: Backend,
    schema: Schema,
    config: &Configuration,
    now: Duration,
) -> Result<QueryServer, OperationError> {
    assert!(config.db_path.is_none());
    let query_server =
        QueryServer::new_oauth2_dcr_test_fixture(backend, schema, config.domain.clone(), now)?;
    let query_server = query_server
        .with_schema_manifest_publisher(config.schema_manifest_publisher.clone(), &config.origin);
    query_server
        .initialise_helper(now, DOMAIN_TGT_LEVEL)
        .await?;
    let mut txn = query_server.write(now).await?;
    fixtures::install_schema(&mut txn);
    txn.commit()?;
    Ok(query_server)
}

#[tokio::test]
#[ignore = "The Playwright development server launches this isolated process"]
#[allow(clippy::expect_used)]
async fn serve() {
    let state = env::current_dir().expect("Missing disposable state directory");
    let server_port = launcher_port("DCR_BROWSER_SERVER_PORT");
    let client_port = launcher_port("DCR_BROWSER_CLIENT_PORT");
    let origin = format!("https://localhost:{client_port}")
        .parse::<Url>()
        .expect("Invalid development client origin");
    let mut config = Configuration::new_for_test();
    config.address = vec![format!("127.0.0.1:{server_port}")];
    config.adminbindpath = "./admin.sock".to_string();
    config.domain = "localhost".to_string();
    config.role = ServerRole::WriteReplica;
    config.origin = origin.clone();
    config.schema_manifest_publisher = Some(origin);
    config.migration_path = Some(state.join("migrations.d"));
    config.tls_config = Some(TlsConfiguration {
        chain: state.join("chain.pem"),
        key: state.join("key.pem"),
        client_ca: None,
    });

    // Use the normal request span setup with local logging only.
    let (_, subscriber) = sketching::pipeline::start_logging_pipeline(&None, config.log_level)
        .expect("Unable to configure rehearsal logging");
    tracing::subscriber::set_global_default(subscriber)
        .expect("Unable to initialise rehearsal logging");

    let mut core = create_server_core_inner(config, false, true)
        .await
        .expect("Unable to start the isolated DCR fixture");
    // The launcher holds the pipe open for the test and closes it on shutdown.
    let stopped = task::spawn_blocking(|| io::copy(&mut io::stdin().lock(), &mut io::sink())).await;
    core.shutdown().await;
    stopped
        .expect("Unable to join the launcher pipe listener")
        .expect("Unable to read the launcher pipe");
}

#[allow(clippy::expect_used)]
fn launcher_port(name: &str) -> u16 {
    let port = env::var(name)
        .expect("Missing launcher port")
        .parse()
        .expect("Invalid launcher port");
    assert_ne!(port, 0);
    port
}
