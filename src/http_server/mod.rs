//! A hyper based http(s) server that serves the "ui" directory. It also provides a server-send-event
//! endpoint at /events for live updates on discovered access points.
//!
//! ## Crossmodule usage
//! This module uses the crates error type and uses the
//! *NetworkManagerEvent*, *WifiConnections* and *WifiConnectionEvent* structs
//! of the network manager module.
//!
use http_body_util::Empty;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{body::Bytes, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder;
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::sleep;
use tokio_rustls::TlsAcceptor;

use crate::{network_interface, Security};
use futures_util::future::try_select;
use futures_util::future::Either;
use validator::{Validate, ValidationError};

use super::errors::CaptivePortalError;
use super::network_backend::NetworkBackend;
use super::network_interface::{WifiConnectionEvent, WifiConnectionEventType, WifiConnections};

mod file_serve;
pub(crate) mod sse;

/// Generate a self-signed certificate
fn generate_self_signed_cert() -> Result<(Vec<u8>, Vec<u8>), CaptivePortalError> {
    use rcgen::BasicConstraints;
    use rcgen::{CertificateParams, DnType, KeyPair};

    let mut params = CertificateParams::new(vec!["leocommon.local".to_string(), "192.168.42.1".to_string()])
        .map_err(|e| CaptivePortalError::Generic(format!("Failed to create cert params: {}", e)))?;

    // Add distinguished name
    params.distinguished_name.push(DnType::CommonName, "leocommon.local");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "LeoCommon Network");

    // Make it a CA certificate (helps some clients trust it more)
    params.is_ca = rcgen::IsCa::Ca(BasicConstraints::Unconstrained);

    // Generate key pair
    let key_pair =
        KeyPair::generate().map_err(|e| CaptivePortalError::Generic(format!("Failed to generate key pair: {}", e)))?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CaptivePortalError::Generic(format!("Failed to generate certificate: {}", e)))?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    Ok((cert_pem.into_bytes(), key_pem.into_bytes()))
}

/// Load TLS configuration with self-signed certificate
fn load_tls_config() -> Result<Arc<ServerConfig>, CaptivePortalError> {
    use rustls_pemfile::{certs, pkcs8_private_keys};
    use std::io::BufReader;

    let (cert_pem, key_pem) = generate_self_signed_cert()?;

    let cert_chain = certs(&mut BufReader::new(&cert_pem[..]))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CaptivePortalError::Generic(format!("Failed to parse cert: {}", e)))?;

    let mut keys = pkcs8_private_keys(&mut BufReader::new(&key_pem[..]))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CaptivePortalError::Generic(format!("Failed to parse key: {}", e)))?;

    if keys.is_empty() {
        return Err(CaptivePortalError::Generic("No private key found".to_string()));
    }

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, keys.remove(0).into())
        .map_err(|e| CaptivePortalError::Generic(format!("Invalid cert/key: {}", e)))?;

    Ok(Arc::new(config))
}

#[derive(Deserialize, Debug, Validate)]
#[validate(schema(function = "validate_wifi_request"))]
pub struct WifiConnectionRequest {
    #[validate(length(min = 1, max = 32))]
    pub ssid: String,

    pub mode: Security,

    pub identity: Option<String>,
    pub passphrase: Option<String>,

    pub hw: Option<String>,
}

fn validate_wifi_request(request: &WifiConnectionRequest) -> Result<(), ValidationError> {
    network_interface::validate_credentials(&request.passphrase, &request.identity, request.mode)
        .map_err(|e| ValidationError::new("credentials").with_message(e.to_string().into()))
}

pub struct HttpServer {
    exit_handler: tokio::sync::oneshot::Receiver<()>,
    connection_receiver: tokio::sync::oneshot::Receiver<Option<WifiConnectionRequest>>,
    pub state: HttpServerStateSync,
    pub server_addr: SocketAddrV4,
    pub ui_path: PathBuf,
    pub use_https: bool,
}

pub struct HttpServerState {
    connection_sender: Option<tokio::sync::oneshot::Sender<Option<WifiConnectionRequest>>>,
    pub connections: WifiConnections,
    pub server_addr: SocketAddrV4,
    pub sse: sse::Clients,
    pub network_manager: NetworkBackend,
}

pub type HttpServerStateSync = Arc<Mutex<HttpServerState>>;

pub async fn user_requests_wifi_list_refresh(state: HttpServerStateSync) -> StatusCode {
    let nm = match state.try_lock() {
        Ok(state) => state.network_manager.clone(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    };
    if let Ok(_) = nm.scan_networks().await {
        StatusCode::OK
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
pub struct CaptivePortalInfo {
    captive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_portal_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    venue_info_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    can_extend_session: Option<bool>,
}

async fn http_router(
    state: HttpServerStateSync,
    ui_path: PathBuf,
    req: Request<Incoming>,
    src: SocketAddr,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, CaptivePortalError> {
    if req.method() == Method::POST {
        match req.uri().path() {
            "/connect" => {
                let body = req.collect().await?.to_bytes();
                let parsed: WifiConnectionRequest = serde_json::from_slice(&body)?;

                // Validate and return error response if validation fails
                if let Err(e) = parsed.validate() {
                    let error_json = serde_json::json!({
                        "error": "validation_failed",
                        "details": e.to_string()
                    });

                    return Ok(Response::new(full(error_json.to_string())));
                }

                let sender = state
                    .lock()
                    .expect("http state mutex lock")
                    .connection_sender
                    .take()
                    .expect("connection sender missing");

                sender
                    .send(Some(parsed))
                    .map_err(|_| CaptivePortalError::HttpRoutingFailed)?;

                let mut empty_ok = Response::new(empty());
                *empty_ok.status_mut() = StatusCode::OK;
                return Ok(empty_ok);
            },
            _ => {
                let mut not_found = Response::new(empty());
                *not_found.status_mut() = StatusCode::NOT_FOUND;
                return Ok(not_found);
            },
        }
    } else if req.method() == Method::GET {
        match req.uri().path() {
            "/networks" => {
                let state = state.lock().expect("http state mutex lock");
                let data = serde_json::to_string(&state.connections)?;
                drop(state);

                let mut r = Response::new(full(data));
                r.headers_mut()
                    .append("content-type", HeaderValue::from_static("application/json"));
                return Ok(r);
            },
            "/events" => {
                let mut state = state.lock().expect("http state mutex lock");
                let result = sse::create_stream(&mut state.sse, src.ip());
                let (parts, body) = result.into_parts();
                return Ok(Response::from_parts(
                    parts,
                    body.map_err(|never| match never {}).boxed(),
                ));
            },
            "/refresh" => {
                let mut empty = Response::new(empty());
                *empty.status_mut() = user_requests_wifi_list_refresh(state.clone()).await;
                return Ok(empty);
            },
            "/api/cap_info" => {
                let state = state.lock().expect("http state mutex lock");
                let cap_info = CaptivePortalInfo {
                    captive: true,
                    venue_info_url: Some("https://leocommon.local/index.html".to_owned()),
                    user_portal_url: Some("https://leocommon.local/index.html".to_owned()),
                    seconds_remaining: None,
                    can_extend_session: None,
                };
                drop(state);

                let mut r = Response::new(full(serde_json::to_string(&cap_info)?));
                r.headers_mut()
                    .append("content-type", HeaderValue::from_static("application/json"));
                return Ok(r);
            },
            _ => {
                let file_response = file_serve::serve_file(&ui_path, req, &state)?;
                let (parts, body) = file_response.into_parts();
                let boxed_body = body.map_err(|never| match never {}).boxed();
                return Ok(Response::from_parts(parts, boxed_body));
            },
        }
    }

    let mut not_found = Response::new(empty());
    *not_found.status_mut() = StatusCode::NOT_FOUND;
    return Ok(not_found);
}

fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into()).map_err(|never| match never {}).boxed()
}

impl HttpServer {
    pub fn into(
        self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<Option<WifiConnectionRequest>>,
        HttpServerStateSync,
        SocketAddrV4,
        PathBuf,
        bool,
    ) {
        (
            self.exit_handler,
            self.connection_receiver,
            self.state,
            self.server_addr,
            self.ui_path,
            self.use_https,
        )
    }

    /// Create a new http/https server
    pub fn new(
        server_addr: SocketAddrV4,
        nm: NetworkBackend,
        ui_path: PathBuf,
        use_https: bool, // New parameter
    ) -> (HttpServer, tokio::sync::oneshot::Sender<()>) {
        let (tx, exit_handler) = tokio::sync::oneshot::channel::<()>();
        let (connection_sender, connection_receiver) = tokio::sync::oneshot::channel::<Option<WifiConnectionRequest>>();

        (
            HttpServer {
                exit_handler,
                connection_receiver,
                server_addr: server_addr.clone(),
                state: Arc::new(Mutex::new(HttpServerState {
                    connection_sender: Some(connection_sender),
                    network_manager: nm,
                    connections: WifiConnections(Vec::new()),
                    server_addr,
                    sse: sse::new(),
                })),
                ui_path,
                use_https,
            },
            tx,
        )
    }

    pub async fn run(self: HttpServer) -> Result<Option<WifiConnectionRequest>, super::CaptivePortalError> {
        let (exit_handler, connection_receiver, state, server_addr, ui_path, use_https) = self.into();

        let state_for_ping = state.clone();

        // HTTP listener (port from server_addr)
        let http_listener = TcpListener::bind(SocketAddr::V4(server_addr.clone())).await?;

        // HTTPS listener (port from server_addr + 363, or use 443 if you prefer)
        let https_addr = SocketAddrV4::new(*server_addr.ip(), server_addr.port() + 363);
        let https_listener = if use_https {
            Some(TcpListener::bind(SocketAddr::V4(https_addr)).await?)
        } else {
            None
        };

        // Load TLS config if HTTPS is enabled
        let tls_acceptor = if use_https {
            let tls_config = load_tls_config()?;
            Some(TlsAcceptor::from(tls_config))
        } else {
            None
        };

        if use_https {
            info!(
                "Started HTTP server on {} and HTTPS server on {}",
                server_addr, https_addr
            );
        } else {
            info!("Started HTTP server on {}", server_addr);
        }

        type GracefulShutdownRequestState = Option<WifiConnectionRequest>;
        let graceful_shutdown_state = Arc::new(Mutex::new(GracefulShutdownRequestState::None));
        let graceful_shutdown_state_clone = graceful_shutdown_state.clone();

        let (keep_alive_exit, keep_alive_exit_handler) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            use pin_utils::pin_mut;
            let mut keep_alive_exit_handler = keep_alive_exit_handler;
            loop {
                let sleep = sleep(Duration::from_secs(2));
                pin_mut!(sleep);
                let r = futures_util::future::select(sleep, &mut keep_alive_exit_handler).await;
                if let Either::Right(_) = r {
                    break;
                }
                let mut state = state_for_ping.lock().expect("http state mutex lock");
                sse::ping(&mut state.sse);
            }
            let mut state = state_for_ping.lock().expect("http state mutex lock");
            sse::close_all(&mut state.sse);
        });

        let server_task = tokio::spawn(async move {
            loop {
                // Accept from either HTTP or HTTPS listener
                tokio::select! {
                    result = http_listener.accept() => {
                        let (stream, remote_addr) = match result {
                            Ok(x) => x,
                            Err(e) => {
                                error!("Failed to accept HTTP connection: {}", e);
                                continue;
                            }
                        };

                        let state = state.clone();
                        let ui_path = ui_path.clone();

                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let service = service_fn(move |req| {
                                http_router(state.clone(), ui_path.clone(), req, remote_addr)
                            });

                            if let Err(err) = Builder::new(hyper_util::rt::TokioExecutor::new())
                                .serve_connection(io, service)
                                .await
                            {
                                error!("Error serving HTTP connection: {:?}", err);
                            }
                        });
                    }

                    result = async {
                        match &https_listener {
                            Some(listener) => listener.accept().await,
                            None => std::future::pending().await, // Never resolves if HTTPS disabled
                        }
                    } => {
                        let (stream, remote_addr) = match result {
                            Ok(x) => x,
                            Err(e) => {
                                error!("Failed to accept HTTPS connection: {}", e);
                                continue;
                            }
                        };

                        let state = state.clone();
                        let ui_path = ui_path.clone();
                        let tls_acceptor = tls_acceptor.clone().unwrap(); // Safe because https_listener only exists if tls_acceptor does

                        tokio::spawn(async move {
                            match tls_acceptor.accept(stream).await {
                                Ok(tls_stream) => {
                                    let io = TokioIo::new(tls_stream);
                                    let service = service_fn(move |req| {
                                        http_router(state.clone(), ui_path.clone(), req, remote_addr)
                                    });

                                    if let Err(err) = Builder::new(hyper_util::rt::TokioExecutor::new())
                                        .serve_connection(io, service)
                                        .await
                                    {
                                        error!("Error serving HTTPS connection: {:?}", err);
                                    }
                                }
                                Err(_) => {
                                    // Self-signed cert rejections are expected in captive portal, silently ignore all errors
                                }
                            }
                        });
                    }
                }
            }
        });

        let r = try_select(exit_handler, connection_receiver).await;

        match r {
            Err(_) => {},
            Ok(r) => {
                match r {
                    Either::Right((f, _receiver)) => {
                        let mut shutdown_state = graceful_shutdown_state_clone
                            .lock()
                            .expect("Mutex lock for http server state on graceful shutdown");
                        *shutdown_state = f;
                        info!("Received connect state {:?}", *shutdown_state);
                    },
                    _ => (),
                };
            },
        }

        let _ = keep_alive_exit.send(());
        server_task.abort();

        if use_https {
            info!("Stopped HTTP/HTTPS servers on {} and {}", server_addr, https_addr);
        } else {
            info!("Stopped HTTP server on {}", server_addr);
        }

        let mut state: MutexGuard<GracefulShutdownRequestState> = graceful_shutdown_state
            .lock()
            .expect("http server mutex lock for return value");
        Ok(state.take())
    }
}

pub async fn update_network(http_state: HttpServerStateSync, event: WifiConnectionEvent) {
    let mut state = http_state.lock().expect("Mutex lock for http state on update_network");
    info!("Add network {}", &event.access_point.ssid);
    let ref mut connections = state.connections.0;
    match connections.iter().position(|n| n.ssid == event.access_point.ssid) {
        Some(pos) => {
            match event.event {
                WifiConnectionEventType::Added => {
                    use std::mem;
                    let dest = connections
                        .get_mut(pos)
                        .expect("update_network: Vector access on connections");
                    let _ = mem::replace(dest, event.access_point.clone());
                },
                WifiConnectionEventType::Removed => {
                    connections.remove(pos);
                },
            };
        },
        None => {
            state.connections.0.push(event.access_point.clone());
            info!("Added new network: {}", &event.access_point.ssid);
            info!(
                "All networks: {:?}",
                state.connections.0.iter().map(|n| &n.ssid).collect::<Vec<_>>()
            );
        },
    };
    sse::send_wifi_connection(&mut state.sse, &event).expect("json encoding failed");
}
