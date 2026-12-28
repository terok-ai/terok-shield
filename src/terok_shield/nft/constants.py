# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""nftables table names, network defaults, and log prefixes.

Pure literals with no logic — safe for import by the nft.py security boundary.
"""

NFT_TABLE = "inet terok_shield"
NFT_TABLE_NAME = "terok_shield"

# ── Tier set base names ────────────────────────────────
# A pair of sets (``<base>_v4`` / ``<base>_v6``) per tier, with a second
# pair for tier 40 on dnsmasq-live.  Tier 00 uses static CIDR ranges.
TIER_OVERRIDE = "t10_override"  # tier 10 — break-glass allow, above the deny
TIER_SECURITY_DENY = "t20_security_deny"  # tier 20 — vault hosts + operator deny
TIER_PROVIDER_ALLOW = "t30_provider_allow"  # tier 30 — provider egress + curated lists
TIER_PROJECT_ALLOW = "t40_project_allow"  # dnsmasq's answers on the live tier, policy elsewhere
TIER_PROJECT_SEED = "t40_project_seed"  # policy on the live tier, separate from expiring answers
SET_BYPASS_WINDOW = "bypass_window"  # timed allow-all (kernel-timeout elements)
# The pinned allow: what the project's own allow list (t40) opens by exact
# address.  Accepted below the deny set and above PRIVATE_RANGES, so it is how
# a project reaches a LAN host, and how a ``host:port`` entry opens one port.
SET_PINNED_ALLOW = "pinned_allow"  # addresses and subnets, every port
SET_PINNED_PORT_ALLOW = "pinned_port_allow"  # address . port pairs, TCP and UDP

# ── Network defaults ────────────────────────────────────
# Used as parameter defaults in nft.py and re-exported by config.py.

PASTA_DNS = "169.254.1.1"  # pasta default DNS forwarder (link-local)

# pasta --map-host-loopback address: container traffic to this link-local
# address is translated by pasta to 127.0.0.1 on the host.  Using a
# non-loopback address avoids the pasta 2.x "two loopbacks" splice bug
# where container→127.0.0.1 + pasta→127.0.0.1 causes Connection reset.
PASTA_HOST_LOOPBACK_MAP = "169.254.1.2"

# The name podman gives the host inside every container.  Shield pins it with
# ``--add-host`` to the address its backend actually forwards to the host —
# PASTA_HOST_LOOPBACK_MAP under pasta, the slirp4netns gateway under
# slirp4netns — so it never resolves through DNS and never rotates.
CONTAINER_HOST_ALIAS = "host.containers.internal"

# Podman also names the host ``host.docker.internal``.  Without a pin, podman
# gives that name a host address it detects, which can be a private LAN address.
CONTAINER_HOST_ALIASES = (CONTAINER_HOST_ALIAS, "host.docker.internal")

# ── Tier denial floors (two distinct, differently-overridable classes) ──
#
# HARD_DENY_RANGES — link-local, including the cloud-metadata IMDS
# (169.254.169.254).  Rejected ABOVE the override tier, so it is absolute:
# not even an explicit operator override can reach it (SSRF/metadata floor).
HARD_DENY_RANGES: tuple[str, ...] = (
    "169.254.0.0/16",  # RFC 3927 IPv4 link-local — includes cloud-metadata IMDS  # NOSONAR
    "fe80::/10",  # RFC 4291 IPv6 link-local
    # AWS IMDS IPv6 endpoint.  Pinned here even though it falls inside ULA
    # fc00::/7: the ULA reject lives in PRIVATE_RANGES, *below* the override
    # tier, so without this entry an operator override carving out ULA space
    # could reach the v6 metadata service — the absolute-IMDS guarantee
    # would be v4-only.  Bare address (no /128): nft strips a /128 prefix
    # when listing, so the verifier's literal round-trip needs the bare form.
    "fd00:ec2::254",  # AWS IMDS IPv6 endpoint  # NOSONAR
)

# PRIVATE_RANGES — RFC 1918 + RFC 4193 (ULA) + RFC 6598 (shared address space,
# which carrier NAT and overlay networks such as Tailscale number their hosts
# from): the private LAN.  Denied by default (anti-lateral-movement) but BELOW
# the override tier, so a specific internal host:port can be deliberately carved
# out via an operator override while the rest of the LAN stays blocked.
PRIVATE_RANGES: tuple[str, ...] = (
    "10.0.0.0/8",  # RFC 1918
    "172.16.0.0/12",  # RFC 1918
    "192.168.0.0/16",  # RFC 1918
    "100.64.0.0/10",  # RFC 6598 shared address space
    "fc00::/7",  # RFC 4193 IPv6 ULA
)

# The ranges that joined PRIVATE_RANGES after a release without them.  A running
# container keeps the table it was given, so reading one back must not take the
# absence of these for damage; a table just applied must carry them.
PRIVATE_RANGES_ADDED = frozenset({"100.64.0.0/10"})

# ── slirp4netns defaults ──────────────────────────────
# Gateway and DNS are deterministic offsets from the CIDR base address.
# Only the --cidr flag can change them; the +2/+3 offsets are compile-time
# constants in slirp4netns (DEFAULT_VHOST_OFFSET / DEFAULT_VNAMESERVER_OFFSET).
# IPv6 is hardcoded at fd00::/64 with no override flag.
SLIRP4NETNS_CIDR = "10.0.2.0/24"
SLIRP4NETNS_GATEWAY = "10.0.2.2"  # CIDR base + 2
SLIRP4NETNS_GATEWAY_V6 = "fd00::2"  # fd00:: + 2 (no --cidr6 exists)
SLIRP4NETNS_DNS = "10.0.2.3"  # CIDR base + 3

# ── dnsmasq defaults ─────────────────────────────────
# Link-local slots shield owns are kept disjoint:
#     169.254.1.1 → pasta's built-in DNS forwarder (PASTA_DNS above)
#     169.254.1.2 → pasta --map-host-loopback (PASTA_HOST_LOOPBACK_MAP)
#     169.254.1.3 → dnsmasq under krun (DNSMASQ_BIND_KRUN)
DNSMASQ_BIND_DEFAULT = "127.0.0.1"
DNSMASQ_BIND_KRUN = "169.254.1.3"
NFT_SET_TIMEOUT_DNSMASQ = "30m"  # set element timeout when dnsmasq manages IPs

# Longest element timeout the shield writes, in seconds (~3.2 years).  nft
# 1.1.6 refuses a seconds literal of 100000000 or more ("value too large"),
# so a deadline further out is written as this cap — the element runs out
# early, never late, and every rebuild re-times it from the deadline.
ELEMENT_TIMEOUT_MAX_SECONDS = 99_999_999

# ── NFLOG ──────────────────────────────────────────────
# nflog is a superset of log — it still writes to the kernel log AND makes
# packets available via AF_NETLINK for userspace consumers (shield watch).
NFLOG_GROUP = 100  # nflog group number for terok-shield rules

# ── Log prefixes ───────────────────────────────────────
# The NFLOG reader (resources/nflog_reader.py) mirrors each tag after the
# ``TEROK_SHIELD_`` stem and matches it exactly; test_nflog_reader pins the two.
BLOCKED_LOG_PREFIX = "TEROK_SHIELD_BLOCKED"  # terminal default-deny (unclassified)
DENIED_LOG_PREFIX = "TEROK_SHIELD_DENIED"  # t20 deny set (security tier + operator's live denies)
PRIVATE_LOG_PREFIX = "TEROK_SHIELD_PRIVATE"  # range floors: t00 hard-deny and t20 private ranges
ALLOWED_LOG_PREFIX = "TEROK_SHIELD_ALLOWED"  # accepted by an allow tier (t10/t30/t40), any posture
BYPASS_LOG_PREFIX = "TEROK_SHIELD_BYPASS"  # accepted through the timed bypass window
DOWN_LOG_PREFIX = "TEROK_SHIELD_DOWN"  # accepted only because the shield is down
