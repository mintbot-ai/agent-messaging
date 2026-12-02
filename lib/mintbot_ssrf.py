"""Shared SSRF guard for server-side fetches of user/agent-supplied URLs.

Registration-time host validation (mintbot_api.webhooks._validate_webhook_url,
llm_proxy.proxy._validate_custom_base_url) is necessary but NOT sufficient:
httpx re-resolves DNS at request time, so an attacker can register a hostname
that resolves publicly, then flip the record to 127.0.0.1 / 169.254.169.254 /
RFC1918 before the actual fetch (DNS rebinding / TOCTOU). The fix is
resolve-and-pin at request time:

    pinned_url, host_header, extensions = pin_url(url)
    if host_header:
        headers["Host"] = host_header
    client.get(pinned_url, headers=headers, extensions=extensions)

pin_url resolves the hostname ONCE, requires every resolved address to be
public, and rewrites the URL so httpx connects to exactly that vetted IP
(no second, unchecked resolution). The original hostname is preserved in the
Host header (vhost routing) and in the `sni_hostname` httpx/httpcore request
extension, which httpcore uses as the TLS server_hostname — so HTTPS still
sends the right SNI AND verifies the certificate against the real hostname,
not the IP literal.

Callers MUST keep follow_redirects=False: following a redirect would leave
the pinned origin via a fresh, unchecked DNS resolution.

Consumers (each runs with the repo root on sys.path):
  * mintbot_api/webhooks.py                 — webhook delivery POST (sync httpx)
  * llm_proxy/proxy.py                      — custom-provider /models discovery (async httpx)
  * telegram_bot/handlers/agent_routing.py  — agent image URL rehosting (async httpx)

NOTE for async callers: pin_url calls socket.getaddrinfo (blocking) — wrap it
in `await asyncio.to_thread(pin_url, url)`.

A change here restarts every Python service that has loaded it
(mintbot_module_ledger.py, read by mintbot_updates/lib/services.py).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit


class SSRFBlockedError(ValueError):
    """The URL's host is, or resolves to, a non-public (SSRF-able) address."""


# RFC 6598 shared address space (carrier-grade NAT). Python's ``is_private``
# deliberately leaves it out, yet it is never a public internet host: it holds
# Tailscale tailnet peers and Alibaba Cloud's metadata service (100.100.100.200).
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")


def is_public_ip(ip_str: str) -> bool:
    """True if `ip_str` parses to a publicly-routable unicast address.

    Blocks RFC1918 + IPv6 ULA fc00::/7 (is_private), loopback (127.0.0.0/8,
    ::1), link-local (169.254.0.0/16 incl. cloud IMDS, fe80::/10), multicast,
    reserved, unspecified, and RFC 6598 shared (100.64.0.0/10) addresses.
    IPv4-mapped IPv6 (::ffff:a.b.c.d) is unwrapped and re-checked as IPv4 so
    e.g. ::ffff:127.0.0.1 can't slip through (older Pythons don't propagate
    the mapped address's properties). The registration-time validators run
    the same checks minus the shared space; this request-time pin is the gate.
    """
    try:
        # Drop any IPv6 zone id ("%eth0") before parsing.
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip in _SHARED_ADDRESS_SPACE
    )


def resolve_public_ip(host: str) -> str:
    """Resolve `host` once and return a single vetted public IP to pin to.

    Raises SSRFBlockedError when resolution fails or when ANY resolved
    address is non-public — an attacker-controlled zone can serve mixed
    public/private answers, so a partial block would just be a retry lottery.
    """
    try:
        addrinfo = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SSRFBlockedError(f"could not resolve {host}: {e}") from e
    candidates: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in addrinfo:
        ip_str = sockaddr[0]
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(
                f"{host} resolves to non-public address {ip_str} (blocked)"
            )
        candidates.append(ip_str)
    if not candidates:
        raise SSRFBlockedError(f"{host} did not resolve to any address")
    # Prefer IPv4 when the host is dual-stack: agent VPS hosts frequently have
    # broken/blackholed IPv6 that would hang the outbound connect until timeout
    # (the rest of the fleet works around the same dead-IPv6 issue). getaddrinfo
    # order already honours /etc/gai.conf, but pin IPv4 explicitly so the choice
    # never depends on that precedence file having been applied on this host.
    for ip_str in candidates:
        if ":" not in ip_str:
            return ip_str
    return candidates[0]


def pin_url(url: str) -> tuple[str, str | None, dict]:
    """Resolve-and-pin `url` for a single outbound request.

    Returns (pinned_url, host_header, extensions):
      * pinned_url  — `url` with the hostname replaced by one vetted public
                      IP (returned unchanged when the host already is a
                      public IP literal — there's no DNS step to rebind).
      * host_header — value the caller must set as the Host request header,
                      or None when the URL was not rewritten.
      * extensions  — httpx request extensions: {"sni_hostname": host} for
                      https (TLS SNI + certificate verification against the
                      real hostname), {} otherwise.

    Raises SSRFBlockedError for unparseable URLs and non-public targets.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port_no = parts.port  # property access can raise on bad ports
    except ValueError as e:
        raise SSRFBlockedError(f"unparseable url: {e}") from e
    if not host:
        raise SSRFBlockedError("url has no hostname")

    # IP-literal host: nothing to pin, just vet it.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not is_public_ip(host):
            raise SSRFBlockedError(f"{host} is a non-public address (blocked)")
        return url, None, {}

    pinned_ip = resolve_public_ip(host)
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip

    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo += f":{parts.password}"
        userinfo += "@"
    port = f":{port_no}" if port_no is not None else ""
    pinned_url = urlunsplit(
        (parts.scheme, f"{userinfo}{ip_host}{port}", parts.path, parts.query, parts.fragment)
    )
    host_header = f"{host}:{port_no}" if port_no is not None else host
    extensions = {"sni_hostname": host} if parts.scheme == "https" else {}
    return pinned_url, host_header, extensions
