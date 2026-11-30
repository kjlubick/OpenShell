// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Trusted Windows composition of the MXC isolation backend.

use super::{BackendServices, BackendSetup, BuiltBackend, LaunchIdentity, PreparedBackend};
use openshell_core::jwt::SessionBearerTokenSlot;
use openshell_isolation_interface::contract::{
    BackendError, BinaryIdentity, ExecutableIdentity, ResolveError,
};
use openshell_mxc_boundary::backend::{MxcReverseTcpConnector, MxcRuntimeBackend};
use openshell_mxc_boundary::launch::MxcLaunchDescriptor;
use openshell_supervisor_network::identity::BinaryIdentityCache;
use openshell_supervisor_network::identity_source::ProxyIdentityResolver;
use openshell_supervisor_network::run::ProxyListenerConfig;
use std::net::SocketAddr;
use std::sync::Arc;

pub(super) struct MxcBackendSetup;

impl BackendSetup for MxcBackendSetup {
    fn backend_name(&self) -> &str {
        openshell_mxc_boundary::BACKEND_NAME
    }

    /// Decodes the JSON from `runtime-descriptor.json` written by the MXC driver.
    fn decode(
        &self,
        payload: &[u8],
    ) -> Result<(LaunchIdentity, Box<dyn PreparedBackend>), BackendError> {
        let descriptor = MxcLaunchDescriptor::decode(payload)?;
        let identity = LaunchIdentity {
            sandbox_id: descriptor.runtime.boundary_id.clone(),
            generation: descriptor.runtime.generation.clone(),
            session_id: descriptor.runtime.session_id,
            workload_identity: descriptor.runtime.workload_identity.clone(),
            vm_policy_identity: None,
        };
        Ok((identity, Box::new(MxcLaunch { descriptor })))
    }
}

struct MxcLaunch {
    descriptor: MxcLaunchDescriptor,
}

#[tonic::async_trait]
impl PreparedBackend for MxcLaunch {
    async fn discover_policy(
        &self,
        _bearer: SessionBearerTokenSlot,
    ) -> Result<(Option<String>, bool), BackendError> {
        // MXC launches a command without a rootfs image to supply a policy.
        // Attachment establishes the authenticated control connection.
        Ok((None, false))
    }

    /// Build the runtime backend and proxy config around one shared listener.
    /// The proxy receives the original sockets so it can identify the executable
    /// that owns each connection.
    fn build(self: Box<Self>, services: BackendServices) -> Result<BuiltBackend, BackendError> {
        let payload = self.descriptor.runtime.backend_descriptor()?.payload;
        let (connector, streams) = MxcReverseTcpConnector::new(self.descriptor.control_routing_tag);
        let identity_resolver: Arc<dyn ProxyIdentityResolver> =
            Arc::new(MxcProxyIdentityResolver {
                cache: BinaryIdentityCache::new(),
            });
        Ok(BuiltBackend {
            payload,
            proxy_listener: Some(ProxyListenerConfig {
                bind_addr: self.descriptor.proxy.bind_addr,
                host_services: self.descriptor.proxy.host_services,
                authorization: self.descriptor.proxy.authorization,
                identity_resolver,
                streams,
            }),
            backend: Arc::new(MxcRuntimeBackend::new(
                services.ca_file_paths,
                services.provider_credentials,
                services.sandbox_bearer,
                Arc::new(connector),
            )),
        })
    }
}

struct MxcProxyIdentityResolver {
    cache: BinaryIdentityCache,
}

// Use both TCP endpoints to find the Windows process and hash its executable.
impl ProxyIdentityResolver for MxcProxyIdentityResolver {
    fn resolve(
        &self,
        workload: SocketAddr,
        proxy: SocketAddr,
    ) -> Result<BinaryIdentity, ResolveError> {
        let path = openshell_mxc_boundary::socket_owner::resolve_connection_owner(workload, proxy)
            .map_err(ResolveError::Failed)?;
        let hash = self
            .cache
            .verify_or_cache(&path)
            .map_err(|error| ResolveError::Failed(error.to_string()))?;
        let digest = hash
            .parse()
            .map_err(|error| ResolveError::Failed(format!("invalid executable digest: {error}")))?;
        Ok(BinaryIdentity {
            executable: ExecutableIdentity {
                path,
                digest: Some(digest),
            },
            // MXC makes each socket owner need its own matching rule
            // even if its parent is allowed, so we leave these empty.
            ancestors: Vec::new(),
            cmdline_paths: Vec::new(),
        })
    }
}
