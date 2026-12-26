# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shared test constants: IP addresses, domains, and URLs.

RFC 5737 TEST-NET addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
are reserved for documentation and testing.  They are guaranteed non-routable —
no real host will ever have them, and packets will be dropped at the network edge.

Public DNS IPs (Cloudflare, Google, Quad9) are used in integration tests that
verify real network connectivity.  Centralizing them here means SonarCloud only
flags the constant definition, not every usage.
"""

# ── Container networking constants ──

CONTAINER_HOSTNAME = "host.containers.internal"
"""Hostname Podman exposes for reaching services on the host."""

DOCKER_HOSTNAME = "host.docker.internal"
"""Second hostname Podman exposes for the host."""

LOCALHOST_GRANT_PORT = 9931
LOCALHOST_GRANT = f"localhost:{LOCALHOST_GRANT_PORT}"
"""A ``+localhost:PORT`` host-service grant target, as a profile authors it."""

# ── Test domains (used as mock compose_profiles return value) ──

TEST_DOMAIN = "github.com"
TEST_DOMAIN2 = "example.org"  # Secondary test domain for multi-domain tests
CUSTOM_DOMAIN = "custom.example.com"  # Fixture domain for user-override profile tests
BLOCKED_DOMAIN = "evil.example.com"  # Domain NOT in any allowlist (for watch tests)
BLOCKED_SUBDOMAIN = "api.evil.example.com"  # Subdomain of BLOCKED_DOMAIN

# Developer-grade egress probe used to assert tight allowlists (e.g.
# ``krun_guest``) have not silently grown a developer-class destination.
DEV_PYPI_DOMAIN = "pypi.org"

# Security-tier (t20) names: a vault-relayed provider host the orchestrator
# denies direct egress to, a name under it, and the domain above it.
VAULT_HOST = "api.vault.example.net"  # A security-tier host — refused by name
VAULT_SUBDOMAIN = "eu.api.vault.example.net"  # Under VAULT_HOST — refused by suffix
VAULT_PARENT_DOMAIN = "vault.example.net"  # Above VAULT_HOST — not refused by name

# RFC 6761: every name under .localhost stays on the loopback — never rotates.
LOCALHOST_SUBDOMAIN = "app.localhost"

# Adversarial domain shapes used by the wire-format sanitiser tests.
# Centralised here so SonarCloud only flags the constant definitions,
# not every call site that needs to verify defence against them.
TEST_DOMAIN_ATTACK = "evil\x1b[31mfake\x00.example.com"  # Control-byte injection probe
TEST_DOMAIN_MARKUP = "<a&b>.example.com"  # Pango-markup chars (printable ASCII)

# ── RFC 5737 TEST-NET addresses (non-routable, safe for unit tests) ──

# TEST-NET-1 (192.0.2.0/24)
TEST_IP1 = "192.0.2.1"
TEST_IP2 = "192.0.2.2"
TEST_IP99 = "192.0.2.99"

# TEST-NET-2 (198.51.100.0/24)
TEST_IP3 = "198.51.100.1"

# TEST-NET-3 (203.0.113.0/24)
TEST_IP4 = "203.0.113.1"

# CIDR form for tests that need network notation
TEST_NET1 = "192.0.2.0/24"
TEST_NET1_HOST = "192.0.2.77"  # Inside TEST_NET1 — a host a wider override covers

# The default routes the timed bypass window adds — "every destination" per family
ANY_IPV4 = "0.0.0.0/0"
ANY_IPV6 = "::/0"
BROAD_CIDR_8 = "203.0.0.0/8"  # Broad CIDR (prefix <= 16) for classification tests

# ── RFC 1918 / link-local addresses (used to test blocking rules) ──

RFC1918_HOST = "10.0.0.1"  # Single host in 10.0.0.0/8
RFC1918_CIDR_10: str = "10.0.0.0/8"  # Broad RFC1918 CIDR (prefix <= 16)
RFC1918_CIDR_192: str = "192.168.1.0/24"  # Narrow RFC1918 CIDR (prefix > 16)
LAN_HOST = "192.168.1.50"  # A LAN host inside RFC1918_CIDR_192 — what a pinned allow opens
LAN_DOMAIN = "buildbox.lan.example"  # A name the host's resolver answers with LAN_HOST
SHARED_SPACE_HOST = "100.64.0.9"  # A host in RFC 6598 space, as an overlay network numbers them
PINNED_PORT = 2222  # The port a ``host:port`` project allow is held to
PINNED_PORT2 = 8443  # A second port, for one host with several port entries
LINK_LOCAL_DNS = "169.254.0.1"  # Link-local DNS forwarder (pasta-style)
KRUN_DNSMASQ_BIND = "169.254.1.3"  # Link-local dnsmasq bind under the krun runtime

# ── slirp4netns default network (10.0.2.0/24) ──

SLIRP4NETNS_GATEWAY = "10.0.2.2"  # Default slirp4netns gateway
SLIRP4NETNS_GATEWAY_V6 = (
    "fd00::2"  # slirp4netns IPv6 gateway (fd00:: + 2) — the host's loopback too
)
SLIRP4NETNS_DNS = "10.0.2.3"  # Default slirp4netns DNS forwarder
SLIRP4NETNS_CIDR_DEFAULT = "10.0.2.0/24"  # Default slirp4netns CIDR

# Pasta's built-in link-local DNS forwarder address — the only resolver
# reachable from inside a krun guest under terok-shield's nft policy
# (see ``terok_shield.nft.constants.PASTA_DNS``).
PASTA_LINK_LOCAL_DNS = "169.254.1.1"

# Custom CIDR examples used to exercise the slirp4netns CIDR parser.
TEST_CUSTOM_CIDR_192 = "192.168.0.0/24"
TEST_CUSTOM_GATEWAY_192 = "192.168.0.2"
TEST_CUSTOM_CIDR_172 = "172.16.0.0/24"
TEST_CUSTOM_CIDR_10_1 = "10.1.0.0/16"

# --8<-- [start:outbound-targets]
# ── Allowed target: Cloudflare (anycast 1.1.1.1 + 1.0.0.1) ──
# Both IPs must be in the allow set because Cloudflare's anycast may respond
# from either address.  The domain resolves to both IPs.

ALLOWED_TARGET_IPS = ["1.1.1.1", "1.0.0.1"]  # Cloudflare anycast pair
ALLOWED_TARGET_DOMAIN = "one.one.one.one"  # Resolves to both IPs above
ALLOWED_TARGET_DNS_PORT = 53
ALLOWED_TARGET_HTTP = "http://1.1.1.1/"  # Plain HTTP (port 80)
ALLOWED_TARGET_HTTPS = f"https://{ALLOWED_TARGET_DOMAIN}/"  # HTTPS (port 443)
ALLOWED_TARGET_HTTPS_PORT = 443  # Direct TCP probe, without HTTP redirects or DNS exceptions
ALLOWED_TARGET_DOMAIN_HTTP = f"http://{ALLOWED_TARGET_DOMAIN}/"  # HTTP by name (cold-start tests)

# ── Blocked target: Google DNS (used as a non-allowed destination) ──

BLOCKED_TARGET_IP = "8.8.8.8"  # Google Public DNS
BLOCKED_TARGET_NET: str = "8.8.8.0/24"  # Public network CIDR (for classification tests)
BLOCKED_TARGET_HTTP = (
    f"http://{BLOCKED_TARGET_IP}/"  # No HTTP server on port 80; for assert_blocked only
)
BLOCKED_TARGET_DNS_PORT = 53  # DNS port (always open on BLOCKED_TARGET_IP)
BLOCKED_TARGET_HTTPS_PORT = 443  # Open there too; the DOWN posture refuses the DNS port

# ── Connectivity check targets (non-allowed, respond on HTTP/HTTPS) ──
# Purpose-built endpoints for internet reachability testing while the shield is down.
# They resolve to IPs NOT in the default allow set.

CONNCHECK_HTTP = "http://connectivitycheck.gstatic.com/generate_204"  # Google, HTTP 204
CONNCHECK_HTTPS = "https://dns.google/"  # Google DNS-over-HTTPS (resolves to 8.8.8.8/8.8.4.4)

# ── Other public DNS resolvers (used in add-elements / multi-IP tests) ──

GOOGLE_DNS_IP = "8.8.8.8"  # Google Public DNS (same as BLOCKED_TARGET_IP)
QUAD9_DNS_IP = "9.9.9.9"  # Quad9 DNS

# ── Well-known domains (used for DNS resolution tests) ──

CLOUDFLARE_DOMAIN = "one.one.one.one"  # Cloudflare DNS (always resolves)
GOOGLE_DNS_DOMAIN = "dns.google"  # Google DNS (always resolves)
NONEXISTENT_DOMAIN = "this-domain-does-not-exist.invalid"  # RFC 2606 reserved
ALIAS_DOMAIN = "alias.example.com."  # CNAME-style answer for dig output filtering tests
DNSMASQ_DOMAIN = "example.com"  # Generic domain for dnsmasq log parsing tests
DNSMASQ_DOMAIN2 = "other.com"  # Secondary domain for dnsmasq cache tests
STALE_DOMAIN = "old.com"  # Domain used to test cache rotation (replaced by new entries)
FRESH_DOMAIN = "new.com"  # Domain used to test cache rotation (replaces stale entries)
KEPT_DOMAIN = "kept.com"  # Domain that should survive OSError during cache refresh

# ── IPv6 targets (used to verify IPv6 allowlisting and blocking) ──

IPV6_LOOPBACK = "::1"  # IPv6 loopback address
IPV6_CLOUDFLARE = "2606:4700:4700::1111"  # Cloudflare DNS over IPv6
IPV6_NET1 = "2001:db8::/32"  # RFC 3849 documentation prefix (CIDR form)
IPV6_GOOGLE = "2001:4860:4860::8888"  # Google Public DNS over IPv6
IPV6_HTTP_URL = f"http://[{IPV6_CLOUDFLARE}]/"  # HTTP via IPv6 literal

# ── IPv6 private ranges (used for private-range classification tests) ──

IPV6_ULA = "fd00::1"  # Unique Local Address (RFC 4193, fc00::/7)
IPV6_ULA_CIDR = "fc00::/7"  # Unique Local Address CIDR (RFC 4193)
IPV6_LINK_LOCAL = "fe80::1"  # Link-local address (RFC 4291, fe80::/10)

# ── IPv6 link-local multicast (used to test clearance-noise filtering) ──
IPV6_MCAST_ALL_ROUTERS = "ff02::2"  # IPv6 all-routers link-local multicast
IPV6_MCAST_MLDV2 = "ff02::16"  # MLDv2-capable routers link-local multicast

# ── Expected private ranges (test-owned, independent from implementation) ──
# These duplicate the implementation constants intentionally so tests catch
# accidental removal of a range from the production code.
EXPECTED_PRIVATE_RANGES: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
# ── Cloud metadata (IMDS) endpoints — the absolute hard-deny floor ──
AWS_IMDS_V4 = "169.254.169.254"  # Cloud metadata endpoint (IPv4 link-local)
AWS_IMDS_V6 = "fd00:ec2::254"  # AWS IPv6 metadata endpoint (ULA space)

# ── Normalization test pairs (non-canonical → canonical) ──

IPV6_VERBOSE = "2001:0db8:0000:0000:0000:0000:0000:0001"  # Verbose IPv6 form
IPV6_VERBOSE_CANONICAL = "2001:db8::1"  # Expected canonical form after normalization
IPV4_CIDR_HOST_BITS = "192.168.1.5/24"  # CIDR with host bits set
IPV4_CIDR_HOST_BITS_CANONICAL = "192.168.1.0/24"  # Expected network address after normalization

# --8<-- [end:outbound-targets]
