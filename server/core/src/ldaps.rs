use crate::{
    actors::QueryServerReadV1, config::TcpAddressInfo, tcp::process_client_addr, CoreAction,
};
use futures_util::{sink::SinkExt, stream::StreamExt};
use kanidmd_lib::{
    idm::ldap::{LdapBoundToken, LdapResponseState},
    prelude::*,
};
use ldap3_proto::{
    proto::{LdapMsg, LdapOp},
    LdapCodec,
};
use sketching::LoggerType;
use std::{io::ErrorKind, net::SocketAddr, str::FromStr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::broadcast,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::{FramedRead, FramedWrite};

const LDAP_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(300);
const LDAP_CLIENT_CONN_TIMEOUT: Duration = Duration::from_secs(30);

struct LdapSession {
    uat: Option<LdapBoundToken>,
}

impl LdapSession {
    fn new() -> Self {
        LdapSession {
            // We start un-authenticated
            uat: None,
        }
    }
}

/// The request without the value of a comparison, as clients can compare a password.
fn loggable_request(protomsg: &LdapMsg) -> LdapMsg {
    let mut protomsg = protomsg.clone();
    if let LdapOp::CompareRequest(request) = &mut protomsg.op {
        request.val = b"********".to_vec();
    }
    protomsg
}

// The bound token has the claims of the session, so only its name is recorded.
#[instrument(
    name = "ldap-request",
    skip(uat, client_address, protomsg, qe_r_ref),
    fields(
        spn = uat.as_ref().map(|uat| uat.spn.as_str()),
        protomsg = ?loggable_request(&protomsg)
    )
)]
async fn client_process_msg(
    uat: Option<LdapBoundToken>,
    client_address: SocketAddr,
    protomsg: LdapMsg,
    qe_r_ref: &'static QueryServerReadV1,
    logging_pipeline: LoggerType,
) -> Option<LdapResponseState> {
    let eventid = match logging_pipeline {
        LoggerType::TracingForest => sketching::tracing_forest::id(),
        LoggerType::OpenTelemetry => {
            // try to the current span ID and fail back to generating a Uuid
            tracing::Span::current()
                .id()
                .map(|id| Uuid::from_u64_pair(0, id.into_u64()))
                .unwrap_or(Uuid::new_v4())
        }
    };
    security_info!(
        client_ip = %client_address.ip(),
        client_port = %client_address.port(),
        "LDAP client"
    );
    qe_r_ref
        .handle_ldaprequest(eventid, protomsg, uat, client_address.ip())
        .await
}

async fn client_process<STREAM>(
    stream: STREAM,
    client_address: SocketAddr,
    connection_address: SocketAddr,
    qe_r_ref: &'static QueryServerReadV1,
    logging_pipeline: LoggerType,
) where
    STREAM: AsyncRead + AsyncWrite + AsyncWriteExt + Unpin,
{
    let (r, w) = tokio::io::split(stream);
    let mut r = FramedRead::new(r, LdapCodec::default());
    let mut w = FramedWrite::new(w, LdapCodec::default());

    // This is a connected client session. we need to associate some state to the session
    let mut session = LdapSession::new();
    // Now that we have the session we begin an event loop to process input OR we return.
    loop {
        let protomsg = match timeout(LDAP_CLIENT_IO_TIMEOUT, r.next()).await {
            Ok(Some(Ok(protomsg))) => protomsg,
            Ok(Some(Err(req_err))) => {
                error!(?req_err, "Invalid LDAP request");
                break;
            }
            Ok(None) => {
                debug!("connection closed");
                break;
            }
            Err(_) => {
                debug!("client IO timeout, closing connection");
                break;
            }
        };

        // Start the event
        let uat = session.uat.clone();
        let caddr = client_address;

        debug!(?client_address, ?connection_address);

        match client_process_msg(uat, caddr, protomsg, qe_r_ref, logging_pipeline).await {
            // I'd really have liked to have put this near the [LdapResponseState::Bind] but due
            // to the handing of `audit` it isn't possible due to borrows, etc.
            Some(LdapResponseState::Unbind) => break,
            Some(LdapResponseState::NoResponse) => continue,
            Some(LdapResponseState::Disconnect(rmsg)) => {
                if w.send(rmsg).await.is_err() {
                    break;
                }
                break;
            }
            Some(LdapResponseState::Bind(uat, rmsg)) => {
                session.uat = Some(uat);
                if w.send(rmsg).await.is_err() {
                    break;
                }
            }
            Some(LdapResponseState::BindFailed(uat, rmsg)) => {
                // RFC 4513 Section 4 - if a bind fails, move to
                // the anonymous bind state. This is provided in the returned
                // uat here.
                session.uat = Some(uat);
                if w.send(rmsg).await.is_err() {
                    break;
                }
            }
            Some(LdapResponseState::Respond(rmsg)) => {
                if w.send(rmsg).await.is_err() {
                    break;
                }
            }
            Some(LdapResponseState::MultiPartResponse(v)) => {
                for rmsg in v.into_iter() {
                    if w.send(rmsg).await.is_err() {
                        break;
                    }
                }
            }
            Some(LdapResponseState::BindMultiPartResponse(uat, v)) => {
                session.uat = Some(uat);
                for rmsg in v.into_iter() {
                    if w.send(rmsg).await.is_err() {
                        break;
                    }
                }
            }
            None => {
                error!("Internal server error");
                break;
            }
        };
    }

    // Attempt to close the connection cleanly if possible.

    let r = r.into_inner();
    let w = w.into_inner();

    let mut stream = r.unsplit(w);

    match timeout(LDAP_CLIENT_IO_TIMEOUT, stream.shutdown()).await {
        Ok(Ok(_)) => debug!("Connection closed successfully"),
        Ok(Err(tls_err)) => warn!(?tls_err, "Unable to cleanly shutdown client connection"),
        Err(_) => error!("Timeout attempting to close connection"),
    }
}

async fn client_tls_accept(
    stream: TcpStream,
    tls_acceptor: TlsAcceptor,
    connection_addr: SocketAddr,
    qe_r_ref: &'static QueryServerReadV1,
    trusted_tcp_info_ips: Arc<TcpAddressInfo>,
    logging_pipeline: LoggerType,
) {
    let Ok((stream, client_addr)) = process_client_addr(
        stream,
        connection_addr,
        LDAP_CLIENT_CONN_TIMEOUT,
        trusted_tcp_info_ips.as_ref(),
    )
    .await
    else {
        debug!(%connection_addr, "Unable to process client address");
        return;
    };

    match timeout(LDAP_CLIENT_CONN_TIMEOUT, stream.readable()).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {
            debug!(%client_addr, %connection_addr, "Connection closed before we recieved initial data");
            return;
        }
        Err(_) => {
            debug!(%client_addr, %connection_addr, "LDAP timeout waiting for initial data");
            return;
        }
    };

    let tlsstream = match timeout(LDAP_CLIENT_CONN_TIMEOUT, tls_acceptor.accept(stream)).await {
        Ok(Ok(ta)) => ta,
        Ok(Err(err)) => {
            match err.kind() {
                ErrorKind::ConnectionReset => {
                    debug!(%client_addr, %connection_addr, "Connection reset before we setup TLS")
                }
                _ => error!(?err, %client_addr, %connection_addr, "LDAP TLS setup error"),
            }
            return;
        }
        Err(_) => {
            error!(%client_addr, %connection_addr, "LDAP TLS timeout error");
            return;
        }
    };

    // Start the event handler now that the connection is setup
    tokio::spawn(client_process(
        tlsstream,
        client_addr,
        connection_addr,
        qe_r_ref,
        logging_pipeline,
    ));
}

/// TLS LDAP Listener, hands off to [client_tls_accept]
async fn ldap_tls_acceptor(
    listener: TcpListener,
    mut tls_acceptor: TlsAcceptor,
    qe_r_ref: &'static QueryServerReadV1,
    mut rx: broadcast::Receiver<CoreAction>,
    mut tls_acceptor_reload_rx: broadcast::Receiver<TlsAcceptor>,
    trusted_tcp_info_ips: Arc<TcpAddressInfo>,
    logging_pipeline: LoggerType,
) {
    loop {
        tokio::select! {
            Ok(action) = rx.recv() => {
                match action {
                    CoreAction::Shutdown => break,
                    CoreAction::Reload => {}
                }
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((tcpstream, client_socket_addr)) => {
                        let clone_tls_acceptor = tls_acceptor.clone();
                        tokio::spawn(client_tls_accept(tcpstream, clone_tls_acceptor, client_socket_addr, qe_r_ref, trusted_tcp_info_ips.clone(), logging_pipeline));
                    }
                    Err(err) => {
                        warn!(?err, "LDAP acceptor error, continuing");
                    }
                }
            }
            Ok(mut new_tls_acceptor) = tls_acceptor_reload_rx.recv() => {
                std::mem::swap(&mut tls_acceptor, &mut new_tls_acceptor);
                info!("Reloaded ldap tls acceptor");
            }
        }
    }
    info!("Stopped {}", super::TaskName::LdapActor);
}

/// PLAIN LDAP Listener, hands off to [client_process]
async fn ldap_plaintext_acceptor(
    listener: TcpListener,
    qe_r_ref: &'static QueryServerReadV1,
    mut rx: broadcast::Receiver<CoreAction>,
    logging_pipeline: LoggerType,
) {
    loop {
        tokio::select! {
            Ok(action) = rx.recv() => {
                match action {
                    CoreAction::Shutdown => break,
                    CoreAction::Reload => {}
                }
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((tcpstream, client_socket_addr)) => {
                        tokio::spawn(client_process(tcpstream, client_socket_addr, client_socket_addr, qe_r_ref, logging_pipeline));
                    }
                    Err(e) => {
                        error!("LDAP acceptor error, continuing -> {:?}", e);
                    }
                }
            }
        }
    }
    info!("Stopped {}", super::TaskName::LdapActor);
}

pub(crate) async fn create_ldap_server(
    addresses: &[String],
    opt_ssl_acceptor: Option<TlsAcceptor>,
    qe_r_ref: &'static QueryServerReadV1,
    server_message_tx: &broadcast::Sender<CoreAction>,
    tls_acceptor_reload_tx: &broadcast::Sender<TlsAcceptor>,
    trusted_tcp_info_ips: Arc<TcpAddressInfo>,
    logging_pipeline: LoggerType,
) -> Result<Vec<tokio::task::JoinHandle<()>>, ()> {
    let mut ldap_acceptor_handles = Vec::with_capacity(addresses.len());

    for address in addresses {
        if address.starts_with(":::") {
            // takes :::xxxx to xxxx
            let port = address.replacen(":::", "", 1);
            error!("Address '{}' looks like an attempt to wildcard bind with IPv6 on port {} - please try using ldapbindaddress = '[::]:{}'", address, port, port);
        };

        let addr = SocketAddr::from_str(address).map_err(|e| {
            error!("Could not parse LDAP server address {} -> {:?}", address, e);
        })?;

        let listener = TcpListener::bind(&addr).await.map_err(|e| {
            error!(
                "Could not bind to LDAP server address {} -> {:?}",
                address, e
            );
        })?;

        let tls_acceptor_reload_rx = tls_acceptor_reload_tx.subscribe();
        let rx = server_message_tx.subscribe();

        let ldap_acceptor_handle = match &opt_ssl_acceptor {
            Some(ssl_acceptor) => {
                info!("Starting LDAPS interface ldaps://{} ...", address);

                let trusted_tcp_info_ips = trusted_tcp_info_ips.clone();
                let ssl_acceptor = ssl_acceptor.clone();

                tokio::spawn(ldap_tls_acceptor(
                    listener,
                    ssl_acceptor,
                    qe_r_ref,
                    rx,
                    tls_acceptor_reload_rx,
                    trusted_tcp_info_ips,
                    logging_pipeline,
                ))
            }
            None => tokio::spawn(ldap_plaintext_acceptor(
                listener,
                qe_r_ref,
                rx,
                logging_pipeline,
            )),
        };

        info!("Created LDAP interface");
        ldap_acceptor_handles.push(ldap_acceptor_handle);
    }

    Ok(ldap_acceptor_handles)
}
