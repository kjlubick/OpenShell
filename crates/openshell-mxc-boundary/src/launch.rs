// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! MXC-owned host launch data, separate from the shared Sandbox Protocol.

use openshell_core::net::BLOCKED_CONTROL_PLANE_PORTS;
use openshell_isolation_interface::contract::BackendError;
use openshell_sandbox_backend::boundary_protocol::{
    BoundaryConfig, SandboxRuntimeDescriptor, SandboxTransport,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, net::SocketAddr};

pub(crate) const CONTROL_PREFACE_LEN: usize = 33;

/// Identifies boundary control connections on the supervisor's shared TCP port.
///
/// The driver generates 32 random bytes to be used as a preshared secret
/// for each sandbox launch and gives them to the boundary and the supervisor.
/// The boundary sends the routing tag in its reverse TCP connection preface.
/// The supervisor uses the tag to route the connection, then starts TLS as
/// the TLS client. TLS and the control protocol authenticate the two sides.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MxcControlRoutingTag([u8; CONTROL_PREFACE_LEN - 1]);

impl MxcControlRoutingTag {
    /// Generates a fresh routing tag.
    pub fn generate() -> Self {
        Self(rand::random())
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(secret: [u8; CONTROL_PREFACE_LEN - 1]) -> Self {
        Self(secret)
    }

    /// Builds the preface from a zero byte followed by the 32-byte routing tag.
    ///
    /// HTTP requests start with a method name like `GET` or `CONNECT`. The leading
    /// zero tells the supervisor to check the next 32 bytes for a match before
    /// handing the connection to the control handler.
    pub(crate) fn preface(self) -> [u8; CONTROL_PREFACE_LEN] {
        let mut preface = [0; CONTROL_PREFACE_LEN];
        preface[1..].copy_from_slice(&self.0);
        preface
    }
}

impl fmt::Debug for MxcControlRoutingTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MxcControlRoutingTag(<redacted>)")
    }
}

/// Protected, generation-bound launch envelope decoded by Windows composition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MxcLaunchDescriptor {
    pub runtime: SandboxRuntimeDescriptor,
    pub proxy: MxcProxyConfig,
    pub control_routing_tag: MxcControlRoutingTag,
}

/// One-use Windows bootstrap; proxy credentials are never in shared protocol data.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MxcBoundaryConfig {
    pub runtime: BoundaryConfig,
    pub proxy_url: String,
    pub control_routing_tag: MxcControlRoutingTag,
}

impl MxcBoundaryConfig {
    pub fn encode(&self) -> Result<Vec<u8>, BackendError> {
        serde_json::to_vec(self)
            .map_err(|e| BackendError::Descriptor(format!("encode MXC bootstrap: {e}")))
    }
}

impl fmt::Debug for MxcBoundaryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MxcBoundaryConfig")
            .field("runtime", &self.runtime)
            .field("proxy_url", &"<redacted>")
            .field("control_routing_tag", &self.control_routing_tag)
            .finish()
    }
}

/// Only MXC needs to provision an authenticated host CONNECT listener.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MxcProxyConfig {
    pub bind_addr: SocketAddr,
    pub authorization: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub host_services: BTreeMap<String, u16>,
}

impl fmt::Debug for MxcProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MxcProxyConfig")
            .field("bind_addr", &self.bind_addr)
            .field("authorization", &"<redacted>")
            .field("host_service_count", &self.host_services.len())
            .finish()
    }
}

impl MxcLaunchDescriptor {
    pub fn decode(payload: &[u8]) -> Result<Self, BackendError> {
        let descriptor: Self = serde_json::from_slice(payload)
            .map_err(|e| BackendError::Descriptor(format!("decode MXC launch data: {e}")))?;
        descriptor.proxy.validate()?;
        let uses_shared_listener = matches!(
            &descriptor.runtime.transport,
            SandboxTransport::Tcp { addresses, .. } if addresses.as_slice() == [descriptor.proxy.bind_addr]
        );
        if !uses_shared_listener {
            return Err(BackendError::Descriptor(
                "MXC control and proxy must use the same loopback listener".into(),
            ));
        }
        if descriptor.runtime.host_gateway_ip.is_some() {
            return Err(BackendError::Descriptor(
                "MXC cannot supply a generic host-gateway IP".into(),
            ));
        }
        Ok(descriptor)
    }
}

/// Validate exact, operator-owned service aliases that the host proxy may dial.
///
/// # Errors
///
/// Returns an error for invalid DNS labels or ports.
pub fn validate_host_services(services: &BTreeMap<String, u16>) -> Result<(), BackendError> {
    for (host, port) in services {
        if BLOCKED_CONTROL_PLANE_PORTS.contains(port) {
            return Err(BackendError::Descriptor(format!(
                "MXC host-local service {host:?} uses reserved control-plane port {port}"
            )));
        }
        let label = host.strip_suffix(".mxc-host.invalid").unwrap_or_default();
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || *port == 0
        {
            return Err(BackendError::Descriptor(format!(
                "invalid MXC host-local service {host:?} on port {port}: use <name>.mxc-host.invalid and a nonzero port"
            )));
        }
    }
    Ok(())
}

impl MxcProxyConfig {
    pub fn validate(&self) -> Result<(), BackendError> {
        if !self.bind_addr.ip().is_loopback()
            || self.bind_addr.port() == 0
            || self.authorization.trim().is_empty()
            || self.authorization.contains(['\r', '\n'])
        {
            return Err(BackendError::Descriptor(
                "MXC proxy requires a loopback listener and single-line authorization".into(),
            ));
        }
        validate_host_services(&self.host_services)?;
        if self
            .host_services
            .values()
            .any(|port| *port == self.bind_addr.port())
        {
            return Err(BackendError::Descriptor(
                "MXC host-local services cannot use the supervisor listener port".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy() -> MxcProxyConfig {
        MxcProxyConfig {
            bind_addr: "127.0.0.1:3128".parse().unwrap(),
            authorization: "Basic generation-secret".into(),
            host_services: BTreeMap::new(),
        }
    }

    #[test]
    fn registered_host_services_use_canonical_names_and_separate_ports() {
        let mut config = proxy();
        config.host_services = BTreeMap::from([("build-cache.mxc-host.invalid".into(), 8080)]);
        assert!(config.validate().is_ok());

        for (host, port) in [
            ("127.0.0.1", 8080),
            ("*.mxc-host.invalid", 8080),
            ("Mixed.mxc-host.invalid", 8080),
            ("build-cache.mxc-host.invalid", 0),
            ("build-cache.mxc-host.invalid", 6443),
            ("build-cache.mxc-host.invalid", config.bind_addr.port()),
        ] {
            config.host_services = BTreeMap::from([(host.into(), port)]);
            assert!(config.validate().is_err(), "{host}:{port}");
        }
    }

    #[test]
    fn proxy_configuration_is_validated_by_mxc() {
        assert!(proxy().validate().is_ok());
        for address in ["0.0.0.0:3128", "192.0.2.1:3128", "127.0.0.1:0"] {
            let mut config = proxy();
            config.bind_addr = address.parse().unwrap();
            assert!(config.validate().is_err());
        }
        for authorization in ["", " ", "Basic token\r\nInjected: header"] {
            let mut config = proxy();
            config.authorization = authorization.into();
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn launch_credentials_are_redacted_and_unknown_fields_rejected() {
        assert!(!format!("{:?}", proxy()).contains("generation-secret"));
        let mut value = serde_json::to_value(proxy()).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<MxcProxyConfig>(value).is_err());
        assert!(MxcLaunchDescriptor::decode(b"{}").is_err());
    }
}
