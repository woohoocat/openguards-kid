"""Windows OS adapters implementing ``agent.core.ports`` and platform helpers."""

from agent.win.acl import (
    ADMINISTRATORS_SID,
    SYSTEM_SID,
    USERS_SID,
    apply_secure_file_acl,
    configure_service_logging,
    default_data_dir,
    ensure_secure_data_dir,
)
from agent.win.activity import WindowsActivitySource, is_protected_process
from agent.win.dns_host import DnsHost, DnsProxyServer, default_udp_forwarder
from agent.win.dpapi import DpapiProtector
from agent.win.enforcer import WindowsEnforcer
from agent.win.machine import compute_fingerprint_hash, read_machine_guid
from agent.win.tls import (
    AgentConfig,
    PinnedHTTPTransport,
    build_pinned_http_client,
    build_pinned_ssl_context,
    load_agent_config,
    spki_sha256_from_der,
    verify_peer_spki,
    verify_spki_pins,
)

__all__ = [
    "ADMINISTRATORS_SID",
    "AgentConfig",
    "DnsHost",
    "DnsProxyServer",
    "DpapiProtector",
    "PinnedHTTPTransport",
    "SYSTEM_SID",
    "USERS_SID",
    "WindowsActivitySource",
    "WindowsEnforcer",
    "apply_secure_file_acl",
    "build_pinned_http_client",
    "build_pinned_ssl_context",
    "compute_fingerprint_hash",
    "configure_service_logging",
    "default_data_dir",
    "default_udp_forwarder",
    "ensure_secure_data_dir",
    "is_protected_process",
    "load_agent_config",
    "read_machine_guid",
    "spki_sha256_from_der",
    "verify_peer_spki",
    "verify_spki_pins",
]