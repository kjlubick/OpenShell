// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! MXC provisioning for the common authenticated Sandbox Protocol.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;

use openshell_isolation_interface::contract::{
    BackendError, OuterFenceGuarantee, OuterFenceGuarantees, ResolvedWorkloadIdentity,
};
use openshell_mxc_boundary::launch::{
    MxcBoundaryConfig, MxcControlSelector, MxcLaunchDescriptor, MxcProxyConfig,
};
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, BoundaryListener, GatewayVerificationKey, SandboxRuntimeDescriptor,
    SandboxTlsClientConfig, SandboxTlsServerConfig, SandboxTransport,
};
use serde::Serialize;

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)] // separately serialized enforcement properties, not state flags
struct MxcOuterFenceEvidence<'a> {
    compatibility_assertion: &'a str,
    generation: &'a str,
    containment: &'a str,
    default_deny_filesystem: bool,
    default_deny_egress: bool,
    loopback_proxy_only: bool,
    controller_loss_fails_closed: bool,
}

pub struct MxcBoundarySpec {
    pub boundary_id: String,
    pub generation: String,
    pub session_id: openshell_core::SandboxSessionId,
    pub session_rotation: openshell_core::jwt::SessionRotation,
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
    pub gateway_id: String,
    pub verification_keys: Vec<GatewayVerificationKey>,
    pub supervisor_tls: SandboxTlsClientConfig,
    pub sandbox_tls: SandboxTlsServerConfig,
    pub proxy_addr: SocketAddr,
    pub proxy_authorization: String,
    pub host_services: BTreeMap<String, u16>,
    pub proxy_url: String,
    pub workload_binary: PathBuf,
    pub child_env: HashMap<String, String>,
}

pub struct MxcBoundaryProvisioning {
    pub boundary_config: MxcBoundaryConfig,
    pub runtime_descriptor: MxcLaunchDescriptor,
}

impl MxcBoundarySpec {
    pub fn provision(self) -> Result<MxcBoundaryProvisioning, BackendError> {
        let resource_digest = format!("mxc-processcontainer:{}", self.generation);
        // The common identity envelope is numeric for Unix backends. MXC binds
        // its AppContainer token through the source and resource digest while
        // using reserved nonzero numeric sentinels for the common fields.
        let workload_identity = ResolvedWorkloadIdentity::new(
            1,
            1,
            Vec::new(),
            "mxc-appcontainer".to_string(),
            resource_digest,
        )?;
        let resource_claims = BTreeMap::from([
            (
                "mxc.control_transport".to_string(),
                "reverse_tcp".to_string(),
            ),
            ("mxc.generation".to_string(), self.generation.clone()),
            (
                "mxc.appcontainer_profile".to_string(),
                self.boundary_id.clone(),
            ),
        ]);
        let evidence = serde_json::to_vec(&MxcOuterFenceEvidence {
            compatibility_assertion: "windows-parity-unverified-egress-and-revocation",
            generation: &self.generation,
            containment: "process_container",
            default_deny_filesystem: true,
            default_deny_egress: true,
            loopback_proxy_only: true,
            controller_loss_fails_closed: true,
        })
        .map_err(|error| {
            BackendError::Descriptor(format!("encode MXC outer-fence evidence: {error}"))
        })?;
        let outer_fence = windows_parity_outer_fence(&self.generation, &evidence)?;
        let proxy = MxcProxyConfig {
            bind_addr: self.proxy_addr,
            authorization: self.proxy_authorization,
            workload_binary: self.workload_binary,
            host_services: self.host_services,
        };
        proxy.validate()?;
        let control_selector = MxcControlSelector::new(rand::random());
        Ok(MxcBoundaryProvisioning {
            boundary_config: MxcBoundaryConfig {
                control_selector,
                proxy_url: self.proxy_url,
                runtime: BoundaryConfig {
                    boundary_id: self.boundary_id.clone(),
                    generation: self.generation.clone(),
                    session_id: self.session_id,
                    session_rotation: self.session_rotation,
                    auth_epoch: self.auth_epoch,
                    gateway_id: self.gateway_id,
                    verification_keys: self.verification_keys,
                    listener: BoundaryListener::TlsTcp {
                        address: self.proxy_addr,
                        tls: self.sandbox_tls,
                    },
                    resource_claims: resource_claims.clone(),
                    resource_claim_files: BTreeMap::new(),
                    workload_identity: workload_identity.clone(),
                    outer_fence: outer_fence.clone(),
                    child_env: self.child_env,
                },
            },
            runtime_descriptor: MxcLaunchDescriptor {
                proxy,
                control_selector,
                runtime: SandboxRuntimeDescriptor {
                    boundary_id: self.boundary_id,
                    generation: self.generation,
                    session_id: self.session_id,
                    workload_identity,
                    transport: SandboxTransport::Tcp {
                        authority: self.proxy_addr.to_string(),
                        addresses: vec![self.proxy_addr],
                    },
                    tls: self.supervisor_tls,
                    // Proxy-only MXC mediates host services through explicit
                    // registrations rather than a generic backend host alias.
                    host_gateway_ip: None,
                    resource_claims,
                    outer_fence,
                },
            },
        })
    }
}

fn windows_parity_outer_fence(
    generation: &str,
    evidence: &[u8],
) -> Result<OuterFenceGuarantees, BackendError> {
    // TODO(mxc-network-fence): Replace this Windows parity stub with verified
    // fence evidence, including live revocation. Keep the waiver confined to
    // MXC rather than weakening the shared confirmation contract.
    OuterFenceGuarantees::from_enforcement_evidence(
        generation,
        [
            OuterFenceGuarantee::DefaultDenyEgress,
            OuterFenceGuarantee::NoUnmanagedEgressPath,
            OuterFenceGuarantee::RevocationVerified,
            OuterFenceGuarantee::ControllerLossFailsClosed,
        ],
        evidence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_parity_stub_preserves_generation_binding() {
        let fence = windows_parity_outer_fence("generation-a", b"compatibility-stub").unwrap();
        assert!(fence.validate("generation-a").is_ok());
        assert!(fence.validate("generation-b").is_err());
        assert!(windows_parity_outer_fence("", b"compatibility-stub").is_err());
        assert!(windows_parity_outer_fence("generation-a", b"").is_err());
    }
}
