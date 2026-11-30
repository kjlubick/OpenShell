// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! MXC registration and audit interpretation over the shared Sandbox Protocol.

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
use tokio::task::JoinSet;

use crate::launch::{CONTROL_PREFACE_LEN, MxcControlSelector};

/// The Windows relay establishes control outward from MXC; preserve that
/// direction without embedding supervision or policy in the compute driver.
#[derive(Debug)]
pub struct MxcReverseTcpConnector {
    listener: OnceCell<Arc<TcpListener>>,
    shared: SharedListener,
}

impl MxcReverseTcpConnector {
    pub fn new(control_selector: MxcControlSelector) -> Self {
        Self {
            listener: Default::default(),
            shared: SharedListener::new(control_selector),
        }
    }

    pub fn proxy_streams(&self) -> Arc<tokio::sync::Mutex<mpsc::Receiver<TcpStream>>> {
        self.shared.proxy_streams.clone()
    }
}

#[derive(Debug)]
struct SharedListener {
    control_selector: MxcControlSelector,
    senders: tokio::sync::Mutex<Option<(mpsc::Sender<TcpStream>, mpsc::Sender<TcpStream>)>>,
    control_streams: tokio::sync::Mutex<mpsc::Receiver<TcpStream>>,
    proxy_streams: Arc<tokio::sync::Mutex<mpsc::Receiver<TcpStream>>>,
    dispatcher: OnceCell<tokio::task::JoinHandle<()>>,
}

impl SharedListener {
    fn new(control_selector: MxcControlSelector) -> Self {
        let (control_sender, control_streams) = mpsc::channel(8);
        let (proxy_sender, proxy_streams) = mpsc::channel(64);
        Self {
            control_selector,
            senders: tokio::sync::Mutex::new(Some((control_sender, proxy_sender))),
            control_streams: tokio::sync::Mutex::new(control_streams),
            proxy_streams: Arc::new(tokio::sync::Mutex::new(proxy_streams)),
            dispatcher: OnceCell::new(),
        }
    }

    async fn start(&self, listener: Arc<TcpListener>) {
        self.dispatcher
            .get_or_init(|| async {
                let (control, proxy) = self.senders.lock().await.take().expect("router starts once");
                let control_preface = self.control_selector.preface();
                tokio::spawn(async move {
                    let mut pending = JoinSet::new();
                    let mut accept_errors = 0;
                    loop {
                        tokio::select! {
                            incoming = listener.accept(), if pending.len() < 128 => {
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
                                        if accept_errors >= 10 {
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
                })
            })
            .await;
    }

    async fn accept_control(&self) -> std::io::Result<TcpStream> {
        self.control_streams
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "MXC control router stopped")
            })
    }
}

impl Drop for SharedListener {
    fn drop(&mut self) {
        if let Some(dispatcher) = self.dispatcher.get() {
            dispatcher.abort();
        }
    }
}

async fn route_stream(
    mut stream: TcpStream,
    control_preface: [u8; CONTROL_PREFACE_LEN],
    control: mpsc::Sender<TcpStream>,
    proxy: mpsc::Sender<TcpStream>,
) {
    let classify = async {
        let mut first_byte = [0];
        if stream.peek(&mut first_byte).await? == 0 {
            return Ok(None);
        }
        if first_byte[0] != control_preface[0] {
            return Ok(Some(proxy));
        }
        let mut preface = [0; CONTROL_PREFACE_LEN];
        stream.read_exact(&mut preface).await?;
        Ok::<_, std::io::Error>(bool::from(preface.ct_eq(&control_preface)).then_some(control))
    };
    if let Ok(Ok(Some(destination))) = tokio::time::timeout(Duration::from_secs(2), classify).await
    {
        let _ = destination.try_send(stream);
    }
}

#[async_trait]
impl BoundaryTransportConnector for MxcReverseTcpConnector {
    async fn connect(
        &self,
        descriptor: &SandboxRuntimeDescriptor,
    ) -> Result<BoundaryDuplexStream, BackendError> {
        if descriptor
            .resource_claims
            .get("mxc.control_transport")
            .map(String::as_str)
            != Some("reverse_tcp")
        {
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
        let listener = self
            .listener
            .get_or_try_init(|| async {
                TcpListener::bind(address).await.map(Arc::new).map_err(|e| {
                    BackendError::Unavailable(format!("bind MXC reverse control: {e}"))
                })
            })
            .await?;
        if listener
            .local_addr()
            .map_err(|e| BackendError::Unavailable(e.to_string()))?
            != *address
        {
            return Err(BackendError::Descriptor(
                "MXC reverse control endpoint changed".into(),
            ));
        }
        self.shared.start(Arc::clone(listener)).await;
        let stream = tokio::time::timeout(Duration::from_secs(30), self.shared.accept_control())
            .await
            .map_err(|_| BackendError::Unavailable("MXC reverse control accept timed out".into()))?
            .map_err(|e| BackendError::Unavailable(format!("accept MXC reverse control: {e}")))?;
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

    #[tokio::test]
    async fn shared_listener_routes_control_preface_and_retains_proxy_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let selector = MxcControlSelector::new([31; 32]);
        let shared = SharedListener::new(selector);
        shared.start(listener).await;

        let mut different_generation = TcpStream::connect(address).await.unwrap();
        different_generation
            .write_all(&MxcControlSelector::new([32; 32]).preface())
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), different_generation.read_u8())
            .await
            .expect("unmatched selector should close the socket");
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );

        let mut control_client = TcpStream::connect(address).await.unwrap();
        control_client.write_all(&selector.preface()).await.unwrap();
        control_client.write_all(b"tls").await.unwrap();
        let mut proxy_client = TcpStream::connect(address).await.unwrap();
        proxy_client
            .write_all(b"CONNECT host.test:22 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();

        let mut control = tokio::time::timeout(Duration::from_secs(3), shared.accept_control())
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

        let mut proxy = tokio::time::timeout(Duration::from_secs(3), async {
            shared.proxy_streams.lock().await.recv().await
        })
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

        shared.dispatcher.get().unwrap().abort();
        let result = tokio::time::timeout(Duration::from_secs(3), shared.accept_control())
            .await
            .expect("control stream should close when routing stops");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
        assert!(shared.proxy_streams.lock().await.recv().await.is_none());
    }

    fn backend() -> Arc<MxcRuntimeBackend> {
        Arc::new(MxcRuntimeBackend::new(
            Arc::new(Mutex::new(None)),
            openshell_core::provider_credentials::ProviderCredentialState::from_environment(
                0,
                std::collections::HashMap::default(),
                std::collections::HashMap::default(),
                std::collections::HashMap::default(),
            ),
            openshell_core::jwt::SessionBearerTokenSlot::empty(),
            Arc::new(MxcReverseTcpConnector::new(MxcControlSelector::new(
                [31; 32],
            ))),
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
        drop(reservation);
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
        let selector = MxcControlSelector::new([31; 32]);
        let connector = Arc::new(MxcReverseTcpConnector::new(selector));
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
