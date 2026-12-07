"""Parse a user-supplied target and resolve it safely (SSRF guard).

Rules:
- Only hostnames or public IP literals; ports from an allowlist.
- Every resolved address must be globally routable. If any is private, loopback,
  link-local, multicast, reserved or a cloud metadata address, the target is refused.
- The caller connects to the resolved IP literal (never re-resolves), so DNS
  rebinding between check and connect is not possible.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_PORTS = {443, 8443}
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """Raised for targets that are malformed or not allowed."""


@dataclass(frozen=True)
class Target:
    host: str  # normalised hostname (ASCII/IDNA) or IP literal
    port: int
    ip: str = ""  # resolved, vetted address to connect to

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def is_ip_literal(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def parse_target(raw: str) -> Target:
    raw = (raw or "").strip()
    if not raw or len(raw) > 300:
        raise TargetError("Enter a domain such as example.com or https://example.com")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as e:
        raise TargetError(f"Invalid URL: {e}") from None
    if parts.scheme.lower() != "https":
        raise TargetError("Only https targets are supported")
    if parts.username or parts.password:
        raise TargetError("URLs with credentials are not allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise TargetError("Missing host name")
    port = port or 443
    if port not in ALLOWED_PORTS:
        raise TargetError(f"Port {port} is not allowed (allowed: {', '.join(map(str, sorted(ALLOWED_PORTS)))})")

    try:
        ipaddress.ip_address(host)
        return Target(host=host, port=port)
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("Invalid international domain name") from None
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(lbl) for lbl in labels):
        raise TargetError("Invalid host name")
    if labels[-1].isdigit():
        raise TargetError("Invalid host name")
    if host.endswith((".local", ".localhost", ".internal", ".home.arpa", ".lan")) or host == "localhost":
        raise TargetError("Internal host names are not allowed")
    return Target(host=host, port=port)


def is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def resolve(target: Target, allow_private: bool = False) -> Target:
    """Resolve and vet. Returns a Target with `ip` set to a safe address."""
    if target.is_ip_literal:
        addrs = [target.host]
    else:
        try:
            infos = socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise TargetError("Host name does not resolve") from None
        addrs = list(dict.fromkeys(info[4][0] for info in infos))
    if not addrs:
        raise TargetError("Host name does not resolve")
    if not allow_private:
        bad = [a for a in addrs if not is_public(a)]
        if bad:
            raise TargetError("Target resolves to a private or reserved address; refused")
    ipv4 = [a for a in addrs if ":" not in a]
    return Target(host=target.host, port=target.port, ip=(ipv4 or addrs)[0])
