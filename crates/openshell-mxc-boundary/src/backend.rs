// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! MXC registration and audit interpretation over the shared Sandbox Protocol.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use openshell_isolation_interface::contract::{
    BackendError, BoundBoundary, BoundaryDuplexStream, IsolationBackend, SandboxContext,
    VerifiedBackendDescriptor,
};
use openshell_sandbox_backend::{
    BoundaryTransportConnector,
    boundary_protocol::{SandboxRuntimeDescriptor, SandboxTransport},
};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OnceCell, mpsc};
use tokio::task::{JoinHandle, JoinSet};

use crate::launch::{CONTROL_PREFACE_LEN, MxcControlRoutingTag};

/// Accepts reverse control and outbound proxy connections on the supervisor's
/// shared TCP listener and routes each socket to its consumer.
#[derive(Debug)]
pub struct MxcReverseTcpConnector {
    // Routing tag for this sandbox launch. The dispatcher uses it to recognize
    // matching control prefaces.
    control_routing_tag: MxcControlRoutingTag,
    // Holds the inputs to the control and proxy socket queues until startup. start() moves the
    // pair (control sender, proxy sender) into the accept task, leaving this field as None.
    senders: tokio::sync::Mutex<Option<(mpsc::Sender<TcpStream>, mpsc::Sender<TcpStream>)>>,
    // Output of the control socket queue. accept_control() receives each
    // TcpStream after the routing task has consumed its control preface.
    control_streams: tokio::sync::Mutex<mpsc::Receiver<TcpStream>>,
    // Keeps the bound address and accept task together across reconnects.
    running: OnceCell<RunningDispatcher>,
}

#[derive(Debug)]
struct RunningDispatcher {
    // Keep the port reserved until the connector drops, even if the accept loop exits.
    listener: Arc<TcpListener>,
    // Aborted on drop to stop the accept loop and its pending classifiers.
    accept_task: JoinHandle<()>,
}

impl MxcReverseTcpConnector {
    // Only the boundary opens control connections. Leave a small backlog for reconnects.
    const CONTROL_QUEUE_CAPACITY: usize = 8;
    // Several applications can open proxy connections at once. Bound the number of
    // accepted sockets that can wait for the proxy to read them.
    const PROXY_QUEUE_CAPACITY: usize = 64;
    const MAX_PENDING_CLASSIFIERS: usize = 128;
    const MAX_CONSECUTIVE_ACCEPT_ERRORS: usize = 10;
    const CONTROL_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

    /// Creates the connector and the egress proxy's receiver for routed sockets.
    pub fn new(control_routing_tag: MxcControlRoutingTag) -> (Self, mpsc::Receiver<TcpStream>) {
        let (control_sender, control_streams) = mpsc::channel(Self::CONTROL_QUEUE_CAPACITY);
        let (proxy_sender, proxy_streams) = mpsc::channel(Self::PROXY_QUEUE_CAPACITY);
        (
            Self {
                control_routing_tag,
                senders: tokio::sync::Mutex::new(Some((control_sender, proxy_sender))),
                control_streams: tokio::sync::Mutex::new(control_streams),
                running: OnceCell::new(),
            },
            proxy_streams,
        )
    }

    /// Starts a background task that accepts and routes new TCP streams.
    /// `RunningDispatcher::accept_task` lets the connector stop it on drop.
    async fn start(&self, address: SocketAddr) -> io::Result<SocketAddr> {
        // Cache the bound listener and accept task together in self.running
        // so later connect() calls reuse both.
        let running = self
            .running
            .get_or_try_init(|| async {
                let listener = Arc::new(TcpListener::bind(address).await?);
                let accept_listener = Arc::clone(&listener);
                let (control, proxy) = self.senders.lock().await.take().expect("router starts once");
                let control_preface = self.control_routing_tag.preface();
                let accept_task = tokio::spawn(async move {
                    // Track routing tasks to limit accepted sockets waiting for classification.
                    // When the accept loop exits, it aborts any unfinished routing tasks.
                    let mut pending = JoinSet::new();
                    let mut accept_errors = 0;
                    loop {
                        let can_accept = pending.len() < Self::MAX_PENDING_CLASSIFIERS;
                        tokio::select! {
                            incoming = accept_listener.accept(), if can_accept => {
                                match incoming {
                                    Ok((stream, _)) => {
                                        accept_errors = 0;
                                        pending.spawn(route_stream(
                                            stream,
                                            control_preface,
                                            control.clone(),
                                            proxy.clone(),
                                        ));
                                    }
                                    Err(error) => {
                                        accept_errors += 1;
                                        if accept_errors >= Self::MAX_CONSECUTIVE_ACCEPT_ERRORS {
                                            tracing::error!(%error, "MXC shared listener stopped accepting connections");
                                            break;
                                        }
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                    }
                                }
                            }
                            _ = pending.join_next(), if !pending.is_empty() => {}
                        }
                    }
                });
                Ok::<_, io::Error>(RunningDispatcher {
                    listener,
                    accept_task,
                })
            })
            .await?;
        running.listener.local_addr()
    }

    async fn accept_control(&self) -> io::Result<TcpStream> {
        let stream = self.control_streams.lock().await.recv().await;
        stream
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "MXC control router stopped"))
    }
}

impl Drop for RunningDispatcher {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Routes proxy streams intact and consumes the preface of matching control streams.
/// Drops sockets with a mismatched control preface or a full or closed destination queue.
async fn route_stream(
    mut stream: TcpStream,
    control_preface: [u8; CONTROL_PREFACE_LEN],
    control: mpsc::Sender<TcpStream>,
    proxy: mpsc::Sender<TcpStream>,
) {
    // Bound the wait for the first byte and any remaining control preface bytes.
    const STREAM_CLASSIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
    let destination = tokio::time::timeout(STREAM_CLASSIFICATION_TIMEOUT, async {
        let mut first_byte = [0];
        if stream.peek(&mut first_byte).await? == 0 {
            // The peer closed before sending any bytes, so there is no stream to route.
            return Ok(None);
        }

        // control_preface[0] is NUL. Any other first byte goes to the proxy
        // with the request bytes still on the socket.
        if first_byte[0] != control_preface[0] {
            return Ok(Some(proxy));
        }

        let mut preface = [0; CONTROL_PREFACE_LEN];
        stream.read_exact(&mut preface).await?;
        if !bool::from(preface.ct_eq(&control_preface)) {
            tracing::debug!(
                "MXC dispatcher dropped a control connection with a mismatched preface"
            );
            return Ok(None);
        }
        Ok::<_, io::Error>(Some(control))
    })
    .await;

    match destination {
        Ok(Ok(Some(queue))) => {
            if let Err(error) = queue.try_send(stream) {
                tracing::debug!(%error, "MXC dispatcher could not queue connection");
            }
        }
        Ok(Ok(None)) => {}
        Ok(Err(error)) => {
            tracing::debug!(%error, "MXC dispatcher could not read connection preface");
        }
        Err(_) => tracing::debug!("MXC dispatcher timed out waiting for connection preface"),
    }
}

#[async_trait]
impl BoundaryTransportConnector for MxcReverseTcpConnector {
    async fn connect(
        &self,
        descriptor: &SandboxRuntimeDescriptor,
    ) -> Result<BoundaryDuplexStream, BackendError> {
        // The boundary dials the supervisor over reverse TCP. Require one
        // loopback address with a specific port for the supervisor to bind.
        let control_transport = descriptor.resource_claims.get("mxc.control_transport");
        if control_transport.map(String::as_str) != Some("reverse_tcp") {
            return Err(BackendError::Descriptor(
                "MXC reverse control provisioning is required".into(),
            ));
        }
        let SandboxTransport::Tcp { addresses, .. } = &descriptor.transport else {
            return Err(BackendError::Descriptor(
                "MXC reverse control requires TCP".into(),
            ));
        };
        let [address] = addresses.as_slice() else {
            return Err(BackendError::Descriptor(
                "MXC reverse control requires one address".into(),
            ));
        };
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(BackendError::Descriptor(
                "MXC reverse control requires a concrete loopback endpoint".into(),
            ));
        }
        let bound_address = self.start(*address).await.map_err(|error| {
            BackendError::Unavailable(format!("bind MXC reverse control: {error}"))
        })?;
        // A reconnect using a descriptor for a new launch could name a different
        // port. This connector is already tied to the original launch's listener.
        if bound_address != *address {
            return Err(BackendError::Descriptor(
                "MXC reverse control endpoint changed".into(),
            ));
        }
        let accept = tokio::time::timeout(Self::CONTROL_ACCEPT_TIMEOUT, self.accept_control());
        let stream = match accept.await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                return Err(BackendError::Unavailable(format!(
                    "accept MXC reverse control: {error}"
                )));
            }
            Err(_) => {
                return Err(BackendError::Unavailable(
                    "MXC reverse control accept timed out".into(),
                ));
            }
        };
        openshell_core::net::set_tcp_nodelay_best_effort(&stream);
        // TLS peer verification and JWT authentication remain shared and mandatory.
        Ok(Box::new(stream))
    }
}

/// The host-side MXC isolation backend. The compute driver owns provisioning;
/// this backend owns attachment and interpretation of Windows confirmation.
#[derive(Debug)]
pub struct MxcRuntimeBackend {
    transport: openshell_sandbox_backend::OpenShellRuntimeBackend,
}

impl MxcRuntimeBackend {
    /// Compose authenticated transport with the MXC-specific evidence validator.
    #[must_use]
    pub fn new(
        ca_file_paths: Arc<Mutex<Option<(PathBuf, PathBuf)>>>,
        provider_credentials: openshell_core::provider_credentials::ProviderCredentialState,
        sandbox_bearer: openshell_core::jwt::SessionBearerTokenSlot,
        connector: Arc<dyn BoundaryTransportConnector>,
    ) -> Self {
        Self {
            transport: openshell_sandbox_backend::OpenShellRuntimeBackend::new(
                ca_file_paths,
                provider_credentials,
                sandbox_bearer,
            )
            .with_audit_validator(Arc::new(crate::audit::MxcBoundaryAuditValidator))
            .with_transport_connector(connector),
        }
    }
}

#[async_trait]
impl IsolationBackend for MxcRuntimeBackend {
    fn backend_name(&self) -> &str {
        crate::BACKEND_NAME
    }

    async fn attach(
        &self,
        descriptor: VerifiedBackendDescriptor,
        sandbox: SandboxContext,
    ) -> Result<Box<dyn BoundBoundary>, BackendError> {
        if descriptor.backend_name() != crate::BACKEND_NAME {
            return Err(BackendError::Descriptor(
                "MXC backend requires MXC admission".into(),
            ));
        }
        // Keep shared validation of session, generation, identity, resource
        // claims, TLS and outer-fence guarantees; only native audit differs.
        self.transport.attach(descriptor, sandbox).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_isolation_interface::contract::{BackendDescriptor, BackendRegistry};

    // Exercise both queues on one loopback listener with a fixed routing tag.
    #[tokio::test]
    async fn connector_routes_control_preface_and_retains_proxy_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let selector = MxcControlRoutingTag::from_bytes([31; 32]);
        let (connector, mut proxy_streams) = MxcReverseTcpConnector::new(selector);
        let address = connector.start(([127, 0, 0, 1], 0).into()).await.unwrap();

        // Close a connection that sends the wrong routing tag.
        let mut different_generation = TcpStream::connect(address).await.unwrap();
        different_generation
            .write_all(&MxcControlRoutingTag::from_bytes([32; 32]).preface())
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), different_generation.read_u8())
            .await
            .expect("unmatched selector should close the socket");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        // Send both kinds of traffic to the same listener before reading either queue.
        let mut control_client = TcpStream::connect(address).await.unwrap();
        control_client.write_all(&selector.preface()).await.unwrap();
        control_client.write_all(b"tls").await.unwrap();
        let mut proxy_client = TcpStream::connect(address).await.unwrap();
        proxy_client
            .write_all(b"CONNECT host.test:22 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();

        // A matching tag reaches the control queue with the preface removed.
        let mut control = tokio::time::timeout(Duration::from_secs(3), connector.accept_control())
            .await
            .expect("control stream was not routed")
            .unwrap();
        assert_eq!(
            control.peer_addr().unwrap(),
            control_client.local_addr().unwrap()
        );
        let mut evidence = [0; 3];
        control.read_exact(&mut evidence).await.unwrap();
        assert_eq!(&evidence, b"tls");

        // The proxy queue retains the client's address and the HTTP bytes.
        let mut proxy = tokio::time::timeout(Duration::from_secs(3), proxy_streams.recv())
            .await
            .expect("proxy stream was not routed")
            .unwrap();
        assert_eq!(
            proxy.peer_addr().unwrap(),
            proxy_client.local_addr().unwrap()
        );
        let mut method = [0; 7];
        proxy.read_exact(&mut method).await.unwrap();
        assert_eq!(&method, b"CONNECT");

        // Stopping the accept task closes both queues.
        connector.running.get().unwrap().accept_task.abort();
        let result = tokio::time::timeout(Duration::from_secs(3), connector.accept_control())
            .await
            .expect("control stream should close when routing stops");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(proxy_streams.recv().await.is_none());
    }

    fn backend() -> Arc<MxcRuntimeBackend> {
        let (connector, _) = MxcReverseTcpConnector::new(MxcControlRoutingTag::generate());
        Arc::new(MxcRuntimeBackend::new(
            Arc::new(Mutex::new(None)),
            openshell_core::provider_credentials::ProviderCredentialState::from_environment(
                0,
                std::collections::HashMap::default(),
                std::collections::HashMap::default(),
                std::collections::HashMap::default(),
            ),
            openshell_core::jwt::SessionBearerTokenSlot::empty(),
            Arc::new(connector),
        ))
    }

    #[test]
    fn registry_requires_exact_mxc_admission_and_never_falls_back() {
        let mut registry = BackendRegistry::new();
        registry.register(backend()).unwrap();
        let descriptor = || BackendDescriptor {
            backend_name: crate::BACKEND_NAME.into(),
            payload: Vec::new(),
        };
        let (selected, verified) = registry.resolve(descriptor(), crate::BACKEND_NAME).unwrap();
        assert_eq!(selected.backend_name(), "openshell-mxc");
        assert_eq!(verified.backend_name(), selected.backend_name());
        assert!(matches!(
            registry.resolve(descriptor(), "openshell-sandbox"),
            Err(BackendError::Descriptor(_))
        ));
        assert!(matches!(
            registry.resolve(
                BackendDescriptor {
                    backend_name: "openshell-sandbox".into(),
                    payload: Vec::new(),
                },
                "openshell-sandbox"
            ),
            Err(BackendError::NotRegistered(_))
        ));
    }

    #[test]
    fn duplicate_mxc_backend_registration_is_rejected() {
        let mut registry = BackendRegistry::new();
        registry.register(backend()).unwrap();
        assert!(matches!(
            registry.register(backend()),
            Err(BackendError::Descriptor(_))
        ));
    }

    #[tokio::test]
    async fn reverse_connector_reuses_listener_and_rejects_endpoint_changes() {
        use openshell_isolation_interface::contract::{
            OuterFenceGuarantees, ResolvedWorkloadIdentity,
        };
        use openshell_sandbox_backend::boundary_protocol::SandboxTlsClientConfig;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let descriptor = SandboxRuntimeDescriptor {
            boundary_id: "test".into(),
            generation: "test".into(),
            session_id: "550e8400-e29b-41d4-a716-446655440000".parse().unwrap(),
            workload_identity: ResolvedWorkloadIdentity::new(
                1,
                1,
                Vec::new(),
                "test".into(),
                "test".into(),
            )
            .unwrap(),
            transport: SandboxTransport::Tcp {
                authority: address.to_string(),
                addresses: vec![address],
            },
            tls: SandboxTlsClientConfig {
                server_name: "test".into(),
                trust_anchor_pem: "test".into(),
            },
            host_gateway_ip: None,
            resource_claims: std::collections::BTreeMap::from([(
                "mxc.control_transport".into(),
                "reverse_tcp".into(),
            )]),
            outer_fence: OuterFenceGuarantees::from_enforcement_evidence("test", [], b"test")
                .unwrap(),
        };
        let selector = MxcControlRoutingTag::generate();
        let (connector, _proxy_streams) = MxcReverseTcpConnector::new(selector);
        let connector = Arc::new(connector);
        assert!(matches!(
            connector.connect(&descriptor).await,
            Err(BackendError::Unavailable(error)) if error.starts_with("bind MXC reverse control:")
        ));
        drop(reservation);

        for _ in 0..2 {
            let host_connector = connector.clone();
            let host_descriptor = descriptor.clone();
            let host =
                tokio::spawn(
                    async move { host_connector.connect(&host_descriptor).await.unwrap() },
                );
            let mut peer = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(stream) = TcpStream::connect(address).await {
                        break stream;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            peer.write_all(&selector.preface()).await.unwrap();
            let mut stream = host.await.unwrap();
            peer.write_all(b"hello").await.unwrap();
            let mut received = [0; 5];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"hello");
        }
        let mut other = descriptor.clone();
        let SandboxTransport::Tcp { addresses, .. } = &mut other.transport else {
            unreachable!()
        };
        addresses[0] = "127.0.0.1:1".parse().unwrap();
        assert!(matches!(
            connector.connect(&other).await,
            Err(BackendError::Descriptor(_))
        ));
        other.resource_claims.clear();
        assert!(matches!(
            connector.connect(&other).await,
            Err(BackendError::Descriptor(_))
        ));
    }
}
