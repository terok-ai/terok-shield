# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for nft.py -- the auditable security boundary.

These tests intentionally optimize for explicit security-property checks over
maximum DRYness. Small helpers and parametrization are used only when they make
the asserted invariant clearer; they should never hide rule ordering,
allow-vs-deny semantics, or input-validation guarantees.
"""

import ipaddress
import re
import signal
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial

import pytest

from terok_shield.nft.constants import (
    BLOCKED_LOG_PREFIX,
    BYPASS_LOG_PREFIX,
    DOWN_LOG_PREFIX,
    ELEMENT_TIMEOUT_MAX_SECONDS,
    HARD_DENY_RANGES,
    NFT_TABLE,
    PASTA_HOST_LOOPBACK_MAP,
    PRIVATE_RANGES,
    PRIVATE_RANGES_ADDED,
)
from terok_shield.nft.rules import (
    RulesetBuilder,
    _is_v4,
    _outermost,
    _safe_timeout,
    add_deny_elements_dual,
    add_elements,
    add_learned_elements_dual,
    add_override_elements_dual,
    add_pinned_elements_dual,
    arm_bypass_window,
    disarm_bypass_window,
    flush_pinned_sets,
    flush_sets,
    learned_addresses,
    parse_window_expiry,
    safe_ip,
)

from ..testnet import (
    ANY_IPV4,
    ANY_IPV6,
    AWS_IMDS_V6,
    IPV4_CIDR_HOST_BITS,
    IPV4_CIDR_HOST_BITS_CANONICAL,
    IPV6_CLOUDFLARE,
    IPV6_NET1,
    IPV6_ULA,
    IPV6_VERBOSE,
    IPV6_VERBOSE_CANONICAL,
    LAN_HOST,
    LINK_LOCAL_DNS,
    LOCALHOST_GRANT_PORT,
    PINNED_PORT,
    PINNED_PORT2,
    RFC1918_CIDR_10,
    RFC1918_CIDR_192,
    RFC1918_HOST,
    SLIRP4NETNS_DNS,
    SLIRP4NETNS_GATEWAY,
    SLIRP4NETNS_GATEWAY_V6,
    TEST_DOMAIN,
    TEST_IP1,
    TEST_IP2,
    TEST_IP3,
    TEST_NET1,
    TEST_NET1_HOST,
)

_ALLOW_V4_SET = "set t40_project_allow_v4 { type ipv4_addr; flags interval; }"
_ALLOW_V6_SET = "set t40_project_allow_v6 { type ipv6_addr; flags interval; }"
_DENY_V4_SET = "set t20_security_deny_v4 { type ipv4_addr; flags interval; }"
_DENY_V6_SET = "set t20_security_deny_v6 { type ipv6_addr; flags interval; }"
_ALLOW_LOG_PREFIX = "TEROK_SHIELD_ALLOWED"
_DENY_LOG_PREFIX = "TEROK_SHIELD_DENIED"
_ALLOWED_LOG_PREFIX = "TEROK_SHIELD_ALLOWED"
_BYPASS_LOG_PREFIX = "TEROK_SHIELD_BYPASS"
_DOWN_LOG_PREFIX = "TEROK_SHIELD_DOWN"
_BLOCKED_LOG_PREFIX = "TEROK_SHIELD_BLOCKED"
_PRIVATE_LOG_PREFIX = "TEROK_SHIELD_PRIVATE"
_ADMIN_PROHIBITED = "admin-prohibited"
_INPUT_CHAIN = "chain input"
_OUTPUT_CHAIN = "chain output"
_LOOPBACK_ACCEPT = 'oifname "lo" accept'
_UNSAFE_SET_NAME = "t40_project_allow_v4; drop"
_UNSAFE_TABLE_NAME = f"{NFT_TABLE}; drop"


def _private_reject_rule(net: str) -> str:
    """Return the expected reject rule fragment for one private range."""
    selector = "ip" if "." in net else "ip6"
    return f"{selector} daddr {net} reject with icmpx admin-prohibited"


def _private_reject_rules(ranges: tuple[str, ...] = PRIVATE_RANGES) -> str:
    """Render the private-range reject rules expected by verification tests."""
    return "\n".join(_private_reject_rule(net) for net in ranges)


def _add_element_command(set_name: str, *ips: str) -> str:
    """Build the exact add-element command expected from nft.py."""
    return f"add element {NFT_TABLE} {set_name} {{ {', '.join(ips)} }}\n"


def _dns_accept_rules(ruleset: str) -> set[str]:
    """Return the exact DNS exception lines from a rendered ruleset."""
    lines = (line.strip() for line in ruleset.splitlines())
    return {line for line in lines if "dport 53" in line and line.endswith(" accept")}


# ── safe_ip() ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param(TEST_IP1, TEST_IP1, id="ipv4-address"),
        pytest.param(TEST_NET1, TEST_NET1, id="ipv4-cidr"),
        pytest.param(f"  {TEST_IP1}  ", TEST_IP1, id="strips-whitespace"),
        pytest.param(IPV6_CLOUDFLARE, IPV6_CLOUDFLARE, id="ipv6-address"),
        pytest.param(IPV6_NET1, IPV6_NET1, id="ipv6-cidr"),
        pytest.param(IPV6_VERBOSE, IPV6_VERBOSE_CANONICAL, id="normalizes-ipv6"),
        pytest.param(
            IPV4_CIDR_HOST_BITS,
            IPV4_CIDR_HOST_BITS_CANONICAL,
            id="normalizes-ipv4-cidr-host-bits",
        ),
        pytest.param(f"{TEST_IP1}/32", TEST_IP1, id="ipv4-network-of-one"),
        pytest.param(f"{IPV6_CLOUDFLARE}/128", IPV6_CLOUDFLARE, id="ipv6-network-of-one"),
    ],
)
def test_safe_ip_accepts_and_normalizes_valid_input(raw: str, expected: str) -> None:
    """safe_ip() accepts only valid IPs/CIDRs and returns canonical forms."""
    assert safe_ip(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(TEST_DOMAIN, id="hostname"),
        pytest.param(f"{TEST_IP1}; drop", id="command-injection"),
        pytest.param("", id="empty-string"),
        pytest.param("not-an-ip", id="nonsense"),
        pytest.param(f"{IPV6_CLOUDFLARE}%eth0", id="ipv6-zone"),
        pytest.param(f"{IPV6_CLOUDFLARE}%eth0/128", id="ipv6-zone-with-prefix"),
    ],
)
def test_safe_ip_rejects_invalid_input(raw: str) -> None:
    """safe_ip() rejects hostnames, injections, malformed addresses and IPv6 zones."""
    with pytest.raises(ValueError, match="Invalid IP/CIDR"):
        safe_ip(raw)


# ── _is_v4() -------------------------------------------------------------


def test_is_v4_returns_false_for_garbage() -> None:
    """_is_v4() returns False (not raises) for unparseable input."""
    assert _is_v4("not-an-ip") is False


# ── build_up() ------------------------------------------------------


@pytest.mark.parametrize(
    "fragment",
    [
        pytest.param("policy drop", id="output-policy-drop"),
        pytest.param(_OUTPUT_CHAIN, id="output-chain"),
        pytest.param(_INPUT_CHAIN, id="input-chain"),
        pytest.param(_ALLOW_V4_SET, id="allow-v4-set"),
        pytest.param(_ALLOW_V6_SET, id="allow-v6-set"),
        pytest.param(_DENY_V4_SET, id="deny-v4-set"),
        pytest.param(_DENY_V6_SET, id="deny-v6-set"),
        pytest.param(_LOOPBACK_ACCEPT, id="loopback-accept"),
        pytest.param(_ALLOW_LOG_PREFIX, id="allow-log-prefix"),
        pytest.param(_DENY_LOG_PREFIX, id="deny-log-prefix"),
        pytest.param(_ADMIN_PROHIBITED, id="reject-type"),
    ],
)
def test_hook_ruleset_contains_required_fragments(fragment: str) -> None:
    """The enforcing ruleset contains the expected top-level invariants."""
    assert fragment in RulesetBuilder().build_up()


def test_hook_ruleset_blocks_all_private_and_hard_deny_ranges() -> None:
    """Every hard-deny (link-local/IMDS) and private (RFC1918/ULA) range is rejected."""
    rs = RulesetBuilder().build_up()
    for net in HARD_DENY_RANGES + PRIVATE_RANGES:
        assert net in rs, f"Range {net!r} missing from hook ruleset"


def test_hook_ruleset_accepts_dns_to_the_configured_forwarder() -> None:
    """Only the configured DNS forwarder is granted the DNS exception."""
    ruleset = RulesetBuilder(dns=LINK_LOCAL_DNS).build_up()
    assert _dns_accept_rules(ruleset) == {
        f"udp dport 53 ip daddr {LINK_LOCAL_DNS} accept",
        f"tcp dport 53 ip daddr {LINK_LOCAL_DNS} accept",
    }


def test_hook_ruleset_default_tcp_rules_are_dns_only() -> None:
    """Without loopback ports, TCP port rules must be limited to DNS.

    The pinned-allow pair rules match a port too, but against a set: they
    open what the set holds, and a default ruleset seeds none.
    """
    tcp_rules = [
        line.strip()
        for line in RulesetBuilder().build_up().splitlines()
        if line.strip().startswith("tcp dport")
    ]
    assert tcp_rules
    assert all(line.startswith("tcp dport 53 ") for line in tcp_rules)


@pytest.mark.parametrize(
    ("ports", "expected_rules"),
    [
        pytest.param(
            (9418,),
            [f"tcp dport 9418 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept"],
            id="single-loopback-port",
        ),
        pytest.param(
            (8080, 9090),
            [
                f"tcp dport 8080 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept",
                f"tcp dport 9090 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept",
            ],
            id="multiple-loopback-ports",
        ),
    ],
)
def test_hook_ruleset_emits_one_rule_per_loopback_port(
    ports: tuple[int, ...],
    expected_rules: list[str],
) -> None:
    """Each configured loopback port gets its own accept rule before private-range reject."""
    ruleset = RulesetBuilder(loopback_ports=ports).build_up()
    for rule in expected_rules:
        assert rule in ruleset
        # Loopback port rules must fire before the 169.254.0.0/16 private-range reject
        assert ruleset.index(rule) < ruleset.index("169.254.0.0/16")


def test_hook_ruleset_tier_order_is_authority_order() -> None:
    """Tier order is the authority order: hard-deny < override < deny < private < allow.

    The deny tier sits ABOVE the allow tier, so an explicit deny wins over an
    allow; the override tier sits above the deny (the only way past a
    security-deny); and the hard-deny floor (link-local/IMDS) sits above the
    override — absolute, not even override-able.
    """
    rs = RulesetBuilder().build_up()
    hard_deny = rs.index(HARD_DENY_RANGES[0])  # 169.254.0.0/16
    override = rs.index("@t10_override_v4")
    deny = rs.index("@t20_security_deny_v4")
    private = rs.index(PRIVATE_RANGES[0])  # 10.0.0.0/8
    allow = rs.index("@t40_project_allow_v4")
    assert hard_deny < override < deny < private < allow


def test_the_window_sits_below_every_deny() -> None:
    """The timed window widens only what the allowlist refuses — never t00 or t20.

    So a ``bypass`` record is always an allowlist miss: vault hosts, private
    ranges and the floor stay refused (and recorded as such) while it is open.
    """
    rs = RulesetBuilder().build_up()
    window = rs.index("@bypass_window_v4")
    for deny in (HARD_DENY_RANGES[0], "@t20_security_deny_v4", PRIVATE_RANGES[0]):
        assert rs.index(deny) < window, deny
    assert window < rs.index(f'prefix "{_BLOCKED_LOG_PREFIX}: " counter reject')


def test_v6_imds_floor_is_absolute() -> None:
    """The AWS v6 metadata endpoint is hard-denied ABOVE the override tier.

    It lives inside ULA ``fc00::/7``, whose reject sits *below* the override
    — so without its own t00 entry, a deliberate ULA carve-out override
    would reach the v6 metadata service and the absolute-IMDS guarantee
    would be v4-only.
    """
    rs = RulesetBuilder().build_up()
    imds = rs.index(f"ip6 daddr {AWS_IMDS_V6} ")
    assert imds < rs.index("@t10_override_v4")
    # Bare-address form: nft strips /128 on listing, so verification
    # round-trips only the bare literal.
    assert f"{AWS_IMDS_V6}/128" not in rs


# ── Terminal deny rule (BLOCKED prefix) ───────────────


def test_hook_ruleset_uses_blocked_prefix() -> None:
    """Terminal deny rule uses the BLOCKED prefix for unclassified connections."""
    ruleset = RulesetBuilder().build_up()
    assert _BLOCKED_LOG_PREFIX in ruleset


def test_hook_ruleset_terminal_rule_is_standalone_log_reject() -> None:
    """Terminal deny rule is a standalone log+reject (no daddr selector)."""
    lines = RulesetBuilder().build_up().splitlines()
    terminal = [
        ln.strip()
        for ln in lines
        if ln.strip().startswith("log group") and _BLOCKED_LOG_PREFIX in ln and "reject" in ln
    ]
    assert len(terminal) == 1, "Exactly one terminal BLOCKED rule expected"


def test_hook_ruleset_deny_sets_use_denied_prefix() -> None:
    """Deny set rules use the DENIED prefix (not BLOCKED)."""
    ruleset = RulesetBuilder().build_up()
    assert "@t20_security_deny_v4" in ruleset, "t20_security_deny_v4 set rule missing from ruleset"
    assert "@t20_security_deny_v6" in ruleset, "t20_security_deny_v6 set rule missing from ruleset"
    # Deny set rules have a daddr selector + DENIED prefix
    lines = [
        ln
        for ln in ruleset.splitlines()
        if "@t20_security_deny_v4" in ln or "@t20_security_deny_v6" in ln
    ]
    assert all(_DENY_LOG_PREFIX in ln for ln in lines)
    assert not any(_BLOCKED_LOG_PREFIX in ln for ln in lines)


def test_hook_ruleset_has_no_queued_prefix() -> None:
    """Hook ruleset must not contain the legacy QUEUED log prefix."""
    assert "QUEUED" not in RulesetBuilder().build_up()


def test_verify_ruleset_checks_deny_sets() -> None:
    """verify_ruleset() requires t20_security_deny_v4 and t20_security_deny_v6 sets."""
    minimal = (
        f"policy drop {_ADMIN_PROHIBITED} "
        f'log group 100 prefix "{_BLOCKED_LOG_PREFIX}" '
        f"t40_project_allow_v4 t40_project_allow_v6 {_OUTPUT_CHAIN} {_INPUT_CHAIN}\n"
        f"{_private_reject_rules()}"
    )
    errors = RulesetBuilder().verify_up(minimal)
    assert "t20_security_deny_v4 set missing" in errors
    assert "t20_security_deny_v6 set missing" in errors


def test_ruleset_builder_rejects_invalid_dns() -> None:
    """RulesetBuilder rejects non-IP DNS values before interpolation."""
    with pytest.raises(ValueError):
        RulesetBuilder(dns="not-an-ip")


@pytest.mark.parametrize(
    "ports",
    [
        pytest.param((0,), id="port-too-low"),
        pytest.param((99999,), id="port-too-high"),
        pytest.param((True,), id="bool-port"),
    ],
)
def test_ruleset_builder_rejects_invalid_loopback_ports(
    ports: tuple[int, ...],
) -> None:
    """RulesetBuilder rejects out-of-range and boolean loopback ports."""
    with pytest.raises(ValueError):
        RulesetBuilder(loopback_ports=ports)


# ── add_elements() / add_learned_elements_dual() ----------------------


@pytest.mark.parametrize(
    ("ips", "expected"),
    [
        pytest.param(
            [TEST_IP1, TEST_IP2],
            _add_element_command("t40_project_allow_v4", TEST_IP1, TEST_IP2),
            id="valid-ipv4s",
        ),
        pytest.param(
            [TEST_IP1, "invalid", TEST_IP2],
            _add_element_command("t40_project_allow_v4", TEST_IP1, TEST_IP2),
            id="skips-invalid-inputs",
        ),
        pytest.param(
            [IPV4_CIDR_HOST_BITS],
            _add_element_command("t40_project_allow_v4", IPV4_CIDR_HOST_BITS_CANONICAL),
            id="canonicalizes-cidrs",
        ),
    ],
)
def test_add_elements_emits_only_valid_canonicalized_values(ips: list[str], expected: str) -> None:
    """add_elements() filters invalid values and normalizes the rest."""
    assert add_elements("t40_project_allow_v4", ips) == expected


@pytest.mark.parametrize(
    "ips",
    [pytest.param([], id="empty-list"), pytest.param(["bad", "worse"], id="all-invalid")],
)
def test_add_elements_returns_empty_when_no_ips_survive_validation(ips: list[str]) -> None:
    """add_elements() returns no command when every candidate is invalid."""
    assert add_elements("t40_project_allow_v4", ips) == ""


@pytest.mark.parametrize(
    ("set_name", "table"),
    [
        pytest.param(_UNSAFE_SET_NAME, NFT_TABLE, id="unsafe-set-name"),
        pytest.param("t40_project_allow_v4", _UNSAFE_TABLE_NAME, id="unsafe-table-name"),
    ],
)
def test_add_elements_rejects_unsafe_identifiers(set_name: str, table: str) -> None:
    """Set names and table names are validated against nft injection."""
    with pytest.raises(ValueError):
        add_elements(set_name, [TEST_IP1], table=table)


@pytest.mark.parametrize(
    ("ips", "expected"),
    [
        pytest.param(
            [TEST_IP1, TEST_IP2],
            _add_element_command("t40_project_allow_v4", TEST_IP1, TEST_IP2),
            id="ipv4-only",
        ),
        pytest.param(
            [IPV6_CLOUDFLARE],
            _add_element_command("t40_project_allow_v6", IPV6_CLOUDFLARE),
            id="ipv6-only",
        ),
        pytest.param(
            [TEST_IP1, IPV6_CLOUDFLARE],
            _add_element_command("t40_project_allow_v4", TEST_IP1)
            + _add_element_command("t40_project_allow_v6", IPV6_CLOUDFLARE),
            id="mixed-families",
        ),
        pytest.param(
            [TEST_IP1, "invalid", IPV6_CLOUDFLARE],
            _add_element_command("t40_project_allow_v4", TEST_IP1)
            + _add_element_command("t40_project_allow_v6", IPV6_CLOUDFLARE),
            id="skips-invalid-and-preserves-family-order",
        ),
        pytest.param(
            [IPV4_CIDR_HOST_BITS, IPV6_VERBOSE],
            _add_element_command("t40_project_allow_v4", IPV4_CIDR_HOST_BITS_CANONICAL)
            + _add_element_command("t40_project_allow_v6", IPV6_VERBOSE_CANONICAL),
            id="canonicalizes-both-families",
        ),
    ],
)
def test_learned_elements_split_by_address_family(ips: list[str], expected: str) -> None:
    """A restore emits IPv4 commands before IPv6 commands."""
    assert add_learned_elements_dual(ips) == expected


@pytest.mark.parametrize(
    "ips",
    [pytest.param([], id="empty-list"), pytest.param(["bad", "worse"], id="all-invalid")],
)
def test_no_learned_elements_when_no_valid_ips_remain(ips: list[str]) -> None:
    """A restore emits nothing when all inputs are invalid."""
    assert add_learned_elements_dual(ips) == ""


# ── add_deny_elements_dual() ----------------------------------------


def _deny_add_element_command(set_name: str, *ips: str) -> str:
    """Build the exact add-element command expected for deny sets."""
    return f"add element {NFT_TABLE} {set_name} {{ {', '.join(ips)} }}\n"


@pytest.mark.parametrize(
    ("ips", "expected"),
    [
        pytest.param(
            [TEST_IP1, TEST_IP2],
            _deny_add_element_command("t20_security_deny_v4", TEST_IP1, TEST_IP2),
            id="ipv4-only",
        ),
        pytest.param(
            [IPV6_CLOUDFLARE],
            _deny_add_element_command("t20_security_deny_v6", IPV6_CLOUDFLARE),
            id="ipv6-only",
        ),
        pytest.param(
            [TEST_IP1, IPV6_CLOUDFLARE],
            _deny_add_element_command("t20_security_deny_v4", TEST_IP1)
            + _deny_add_element_command("t20_security_deny_v6", IPV6_CLOUDFLARE),
            id="mixed-families",
        ),
        pytest.param(
            [TEST_IP1, "invalid", IPV6_CLOUDFLARE],
            _deny_add_element_command("t20_security_deny_v4", TEST_IP1)
            + _deny_add_element_command("t20_security_deny_v6", IPV6_CLOUDFLARE),
            id="skips-invalid",
        ),
    ],
)
def test_add_deny_elements_dual_classifies_by_family(ips: list[str], expected: str) -> None:
    """add_deny_elements_dual() emits IPv4 deny commands before IPv6 deny commands."""
    assert add_deny_elements_dual(ips) == expected


@pytest.mark.parametrize(
    "ips",
    [pytest.param([], id="empty-list"), pytest.param(["bad", "worse"], id="all-invalid")],
)
def test_add_deny_elements_dual_returns_empty_when_no_valid_ips(ips: list[str]) -> None:
    """add_deny_elements_dual() returns empty when all inputs are invalid."""
    assert add_deny_elements_dual(ips) == ""


def test_add_elements_leaves_out_an_address_inside_a_range_it_adds() -> None:
    """nft refuses a transaction with overlapping interval elements.  Neighbours are not joined."""
    ips = [TEST_NET1_HOST, TEST_NET1, TEST_IP3, IPV6_CLOUDFLARE, TEST_IP1]
    assert add_deny_elements_dual(ips) == (
        _deny_add_element_command("t20_security_deny_v4", TEST_NET1, TEST_IP3)
        + _deny_add_element_command("t20_security_deny_v6", IPV6_CLOUDFLARE)
    )
    neighbours = [TEST_IP2, str(ipaddress.ip_address(TEST_IP2) + 1)]
    assert add_deny_elements_dual(neighbours) == _deny_add_element_command(
        "t20_security_deny_v4", *neighbours
    )


def test_outermost_keeps_the_order_of_its_input_across_families() -> None:
    """A network inside another one goes, at any depth, and equal starts put the wider one first."""
    wider = str(ipaddress.ip_network(TEST_NET1).supernet(prefixlen_diff=8))
    ips = [ANY_IPV6, TEST_IP1, TEST_NET1_HOST, IPV6_CLOUDFLARE, wider, TEST_NET1, TEST_IP3]
    assert _outermost(ips) == [ANY_IPV6, wider, TEST_IP3]
    assert _outermost([TEST_IP3, IPV6_CLOUDFLARE, TEST_NET1]) == [
        TEST_IP3,
        IPV6_CLOUDFLARE,
        TEST_NET1,
    ]


def test_outermost_takes_a_policy_of_many_ranges() -> None:
    """One sweep over thousands of ranges: comparing each pair would take many seconds."""
    nets = list(ipaddress.ip_network(RFC1918_CIDR_10).subnets(new_prefix=24))[5000:0:-1]
    ranges = [str(net) for net in nets]

    assert _outermost([str(net[7]) for net in nets] + ranges) == ranges


# ── override set + bypass window ─────────────────────────


def test_add_override_elements_dual_targets_the_override_set() -> None:
    """add_override_elements_dual() routes IPs to the tier-10 override sets."""
    cmd = add_override_elements_dual([TEST_IP1, IPV6_CLOUDFLARE])
    assert _add_element_command("t10_override_v4", TEST_IP1) in cmd
    assert _add_element_command("t10_override_v6", IPV6_CLOUDFLARE) in cmd


def test_override_elements_carry_the_seconds_their_override_has_left() -> None:
    """A timed override is an element with a kernel timeout; one that never expires has none."""
    cmd = add_override_elements_dual(
        [TEST_IP1, TEST_IP2, IPV6_VERBOSE], timeouts={TEST_IP1: 86399, IPV6_VERBOSE: 60}
    )
    assert (
        f"add element {NFT_TABLE} t10_override_v4 {{ {TEST_IP1} timeout 86399s, {TEST_IP2} }}"
        in cmd
    )
    # Keys in any notation safe_ip accepts find their (canonical) element.
    assert f"t10_override_v6 {{ {IPV6_VERBOSE_CANONICAL} timeout 60s }}" in cmd


@pytest.mark.parametrize(
    "seconds",
    [
        pytest.param(0, id="zero-means-never"),
        pytest.param(-5, id="negative"),
        pytest.param(True, id="bool"),
        pytest.param(1.5, id="float"),
        pytest.param(ELEMENT_TIMEOUT_MAX_SECONDS + 1, id="past-nft-seconds-literal"),
    ],
)
def test_override_element_timeouts_are_validated(seconds: object) -> None:
    """``timeout 0s`` is no timeout at all — the opposite of an override about to run out."""
    with pytest.raises(ValueError):
        add_override_elements_dual([TEST_IP1], timeouts={TEST_IP1: seconds})  # type: ignore[dict-item]


def test_the_override_sets_carry_their_own_element_timeouts() -> None:
    """t10 declares the ``timeout`` flag with no default: each element brings its own, or none."""
    for rs in (RulesetBuilder().build_up(), RulesetBuilder(set_timeout="30m").build_down()):
        assert "set t10_override_v4 { type ipv4_addr; flags interval, timeout; }" in rs
        assert "set t10_override_v6 { type ipv6_addr; flags interval, timeout; }" in rs


@pytest.mark.parametrize("base", ["t10_override", "t20_security_deny", "t40_project_seed"])
def test_flush_sets_empties_both_families(base: str) -> None:
    """The head of an atomic reseed: a family left out would keep its old elements."""
    assert flush_sets(base) == (
        f"flush set inet terok_shield {base}_v4\nflush set inet terok_shield {base}_v6\n"
    )


def test_flush_sets_takes_only_a_set_name() -> None:
    """The name goes into the nft command as it is."""
    with pytest.raises(ValueError, match="Unsafe"):
        flush_sets("t10_override_v4; delete table inet terok_shield")


def test_flush_pinned_sets_empties_the_address_sets_and_the_pair_sets() -> None:
    """The head of a swap of the pinned allow: all four sets, so no pin of the old state stays."""
    assert flush_pinned_sets() == (
        f"flush set {NFT_TABLE} pinned_allow_v4\nflush set {NFT_TABLE} pinned_allow_v6\n"
        f"flush set {NFT_TABLE} pinned_port_allow_v4\nflush set {NFT_TABLE} pinned_port_allow_v6\n"
    )


def test_arm_bypass_window_adds_default_routes_with_timeout() -> None:
    """arm_bypass_window() adds 0.0.0.0/0 and ::/0 to the timed sets with the timeout."""
    cmd = arm_bypass_window("30m")
    assert f"add element {NFT_TABLE} bypass_window_v4 {{ {ANY_IPV4} timeout 30m }}" in cmd
    assert f"add element {NFT_TABLE} bypass_window_v6 {{ {ANY_IPV6} timeout 30m }}" in cmd


def test_arm_bypass_window_flushes_before_it_adds() -> None:
    """A re-arm replaces the countdown, even on a kernel that keeps an element's timeout on a plain add."""
    cmd = arm_bypass_window("1m")
    assert cmd.startswith(disarm_bypass_window())
    assert cmd.count("add element") == 2


def test_arm_bypass_window_rejects_bad_timeout() -> None:
    """arm_bypass_window() validates the timeout before interpolating it."""
    with pytest.raises(ValueError):
        arm_bypass_window("30m; drop")


@pytest.mark.parametrize("duration", ["0s", "0m", "0h", "00d"])
def test_arm_bypass_window_refuses_a_zero_duration(duration: str) -> None:
    """``timeout 0s`` is no timeout at all: a zero-length window would be a permanent allow-all."""
    with pytest.raises(ValueError, match="never expires"):
        arm_bypass_window(duration)


# nft refuses a seconds literal of nine digits or more ("Error: value too
# large", nft 1.1.6 in a throwaway user netns: ``timeout 99999999s`` loads,
# ``timeout 100000000s`` does not).  Pinned apart from the constant it bounds,
# so raising both copies of the cap together cannot pass unnoticed — a far
# deadline would then fail the hook's one ``nft -f`` transaction, and the start.
NFT_SECONDS_LITERAL_LIMIT = 100_000_000


def test_the_element_timeout_cap_is_one_nft_accepts() -> None:
    """The longest timeout the shield writes is a seconds literal nft still takes."""
    assert ELEMENT_TIMEOUT_MAX_SECONDS < NFT_SECONDS_LITERAL_LIMIT


def test_disarm_bypass_window_flushes_both_families() -> None:
    """disarm_bypass_window() flushes the v4 and v6 timed sets."""
    cmd = disarm_bypass_window()
    assert f"flush set {NFT_TABLE} bypass_window_v4" in cmd
    assert f"flush set {NFT_TABLE} bypass_window_v6" in cmd


# ── verify_up() -----------------------------------------------------

_builder = RulesetBuilder()


def test_verify_up_accepts_the_generated_hook_ruleset() -> None:
    """verify_up() accepts the enforcing ruleset generated by RulesetBuilder."""
    assert _builder.verify_up(_builder.build_up()) == []


@pytest.mark.parametrize(
    ("window", "permanent"),
    [
        pytest.param(f"{ANY_IPV4} timeout 300s expires 299s", False, id="timed"),
        pytest.param(f"{ANY_IPV4} timeout 5m expires 4m59s693ms", False, id="timed-compound"),
        pytest.param("", False, id="closed"),
        pytest.param(ANY_IPV4, True, id="no-timeout"),
        pytest.param(f"{TEST_IP1} timeout 60s expires 59s, {ANY_IPV4}", True, id="one-of-two"),
    ],
)
def test_verify_up_refuses_a_window_that_never_expires(window: str, permanent: bool) -> None:
    """A window element with no timeout is a permanent allow-all below the deny tiers.

    It prints with no countdown, so a reader would call the window closed and
    the posture the trusted UP: verify_up() names it instead, and the posture
    reads as an error.
    """
    errors = _builder.verify_up(_builder.build_up() + _table_listing(window=window))
    assert any("no timeout" in error for error in errors) is permanent


def test_verify_up_reads_the_v6_window_too() -> None:
    """``::/0`` with no timeout is as permanent as its v4 twin."""
    listing = _table_listing().replace(
        "\tset bypass_window_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n\t}\n",
        "\tset bypass_window_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n"
        f"\t\telements = {{ {ANY_IPV6} }}\n\t}}\n",
    )
    assert ANY_IPV6 in listing
    assert any("no timeout" in error for error in _builder.verify_up(_builder.build_up() + listing))


@pytest.mark.parametrize(
    ("nft_output", "expected_error"),
    [
        pytest.param("some random text", "policy is not drop", id="missing-policy-drop"),
        pytest.param(
            "chain input { policy drop;\nTEROK_SHIELD_DENIED admin-prohibited t40_project_allow_v4 t40_project_allow_v6 }",
            "output chain missing",
            id="missing-output-chain",
        ),
        pytest.param(
            "chain output { policy drop;\nTEROK_SHIELD_DENIED admin-prohibited t40_project_allow_v4 t40_project_allow_v6 }",
            "input chain missing",
            id="missing-input-chain",
        ),
        pytest.param(
            "chain output { type filter hook output priority filter; policy drop;\n"
            "chain input { policy drop;\n"
            f"{_DENY_LOG_PREFIX} admin-prohibited\n{_private_reject_rules()}\n@t40_project_allow_v6 }}",
            "t40_project_allow_v4 set missing",
            id="missing-allow-v4-set",
        ),
        pytest.param(
            "chain output { type filter hook output priority filter; policy drop;\n"
            "chain input { policy drop;\n"
            f"{_DENY_LOG_PREFIX} admin-prohibited\n{_private_reject_rules()}\n@t40_project_allow_v4 }}",
            "t40_project_allow_v6 set missing",
            id="missing-allow-v6-set",
        ),
    ],
)
def test_verify_up_reports_missing_top_level_invariants(
    nft_output: str,
    expected_error: str,
) -> None:
    """verify_up() names the missing high-level up-posture invariant."""
    assert expected_error in _builder.verify_up(nft_output)


def test_verify_up_reports_each_missing_private_range_rule() -> None:
    """Every missing private-range reject rule should produce its own error."""
    errors = _builder.verify_up(
        f"policy drop {_ADMIN_PROHIBITED} {_DENY_LOG_PREFIX} t40_project_allow_v4 t40_project_allow_v6 {_OUTPUT_CHAIN} {_INPUT_CHAIN}"
    )
    range_errors = [error for error in errors if "Private-range" in error]
    assert len(range_errors) == len(PRIVATE_RANGES)


def test_verify_up_reports_missing_ipv6_private_ranges_independently() -> None:
    """Missing IPv6 private-range rejects are reported separately from IPv4 ones."""
    ipv4_private = tuple(n for n in PRIVATE_RANGES if "." in n)
    ipv6_private = tuple(n for n in PRIVATE_RANGES if ":" in n)
    errors = _builder.verify_up(
        "chain output { type filter hook output priority filter; policy drop;\n"
        "chain input { policy drop;\n"
        f"{_DENY_LOG_PREFIX} {_ADMIN_PROHIBITED} t40_project_allow_v4 t40_project_allow_v6\n"
        f"{_private_reject_rules(ipv4_private)}\n@t40_project_allow_v4 }}"
    )
    ipv6_errors = [e for e in errors if "Private-range" in e and ":" in e]
    assert len(ipv6_errors) == len(ipv6_private)


def test_verify_up_rejects_a_down_ruleset() -> None:
    """A down ruleset must not satisfy up-posture verification."""
    errors = _builder.verify_up(_builder.build_down())
    assert errors
    assert any("terminal reject-all rule" in error for error in errors)


def test_verify_up_rejects_silent_drop_terminal() -> None:
    """A BLOCKED terminal that silently drops (no reject) fails verification."""
    ruleset = _builder.build_up()
    silent = ruleset.replace(
        f'prefix "{_BLOCKED_LOG_PREFIX}: " counter reject with icmpx {_ADMIN_PROHIBITED}',
        f'prefix "{_BLOCKED_LOG_PREFIX}: " counter drop',
    )
    assert silent != ruleset  # sanity: the terminal reject was rewritten to drop
    assert "terminal reject-all rule missing" in _builder.verify_up(silent)


def test_verify_up_accepts_prefix_before_group_ordering() -> None:
    """verify_up() handles nft output where prefix appears before group.

    Newer nft versions reorder log statement attributes: ``log prefix "..." group N``
    instead of ``log group N prefix "..."``.  The terminal deny-all check must
    accept both orderings.
    """
    ruleset = _builder.build_up()
    # Simulate newer nft output ordering: swap group/prefix in log lines
    reordered = ruleset.replace(
        f'log group 100 prefix "{_BLOCKED_LOG_PREFIX}: "',
        f'log prefix "{_BLOCKED_LOG_PREFIX}: " group 100',
    )
    assert reordered != ruleset  # sanity: replacement happened
    assert _builder.verify_up(reordered) == []


def test_verify_up_checks_private_ranges_by_rule_not_by_position() -> None:
    """Private-range rejects pass verification even if moved after the allow-set match."""
    ruleset = (
        f"policy drop {_ADMIN_PROHIBITED} {_DENY_LOG_PREFIX} @t40_project_allow_v4 accept t40_project_allow_v6\n"
        f"{_private_reject_rules()}"
    )
    range_errors = [error for error in _builder.verify_up(ruleset) if "Private-range" in error]
    assert range_errors == []


def test_verify_up_reports_errors_for_empty_input() -> None:
    """Empty nft output should fail up-posture verification."""
    assert _builder.verify_up("")


# ── The rules in their place: one check for every posture -----------


def _as_listed(ruleset: str) -> str:
    """*ruleset* the way ``nft list table`` prints it back (nft 1.1.6)."""
    listed = re.sub(r'log group (\d+) prefix ("[^"]*")', r"log prefix \2 group \1", ruleset)
    return listed.replace(" counter ", " counter packets 3 bytes 180 ")


def _move(ruleset: str, rule: str, *, before: str) -> str:
    """Move the one line holding *rule* to just before the first line holding *before*."""
    lines = ruleset.splitlines()
    moved = lines.pop(next(i for i, line in enumerate(lines) if rule in line))
    lines.insert(next(i for i, line in enumerate(lines) if before in line), moved)
    return "\n".join(lines)


def _drop(ruleset: str, rule: str) -> str:
    """Remove every line holding *rule*."""
    return "\n".join(line for line in ruleset.splitlines() if rule not in line)


_FIRST_RULE = 'oifname "lo" accept'
_FOREIGN_ACCEPT = f"ip daddr {TEST_NET1} accept"
_FOREIGN_DNS_RULES = tuple(
    f"{proto} dport {port} log" for port in (53, 853) for proto in ("udp", "tcp")
)

_TAMPERED = [
    pytest.param(
        lambda rs: rs.replace(_FIRST_RULE, f"{_FOREIGN_ACCEPT}\n{_FIRST_RULE}", 1),
        id="accept-added",
    ),
    pytest.param(
        lambda rs: rs.replace(_FIRST_RULE, f"jump elsewhere\n{_FIRST_RULE}", 1), id="jump-added"
    ),
    pytest.param(
        lambda rs: _move(rs, "ip daddr @t40_project_allow_v4", before="@t20_security_deny_v4"),
        id="allow-above-deny",
    ),
    pytest.param(
        lambda rs: _move(rs, "ip daddr @pinned_allow_v4", before=f"ip daddr {HARD_DENY_RANGES[0]}"),
        id="pin-above-floor",
    ),
    pytest.param(lambda rs: _drop(rs, "ip6 daddr @t20_security_deny_v6"), id="deny-set-dropped"),
    pytest.param(
        lambda rs: rs.replace(
            "hook input priority filter; policy drop", "hook input priority filter; policy accept"
        ),
        id="input-policy",
    ),
    pytest.param(
        lambda rs: rs.replace("type filter hook output priority filter; ", ""), id="output-unhooked"
    ),
]


@pytest.mark.parametrize("exact", [True, False], ids=["exact", "read-back"])
@pytest.mark.parametrize("tamper", _TAMPERED)
@pytest.mark.parametrize(
    ("build", "verify"),
    [
        pytest.param(RulesetBuilder.build_up, RulesetBuilder.verify_up, id="up"),
        pytest.param(RulesetBuilder.build_down, RulesetBuilder.verify_down, id="down"),
    ],
)
def test_a_changed_rule_fails_verification(
    build: Callable[..., str],
    verify: Callable[..., list[str]],
    tamper: Callable[[str], str],
    exact: bool,
) -> None:
    """Each check takes the rules in their place, so no edit of a chain passes for the posture."""
    applied = _as_listed(build(_builder))
    assert verify(_builder, applied, exact=exact) == []
    changed = tamper(applied)
    assert changed != applied
    assert verify(_builder, changed, exact=exact)


def test_verify_up_reads_the_policy_of_the_output_chain_itself() -> None:
    """An output chain that accepts is not UP, whatever policy the input chain has."""
    opened = _builder.build_up().replace(
        "hook output priority filter; policy drop", "hook output priority filter; policy accept"
    )
    assert "policy drop" in opened
    assert "policy is not drop" in _builder.verify_up(opened)


@pytest.mark.parametrize(
    ("build", "verify"),
    [
        pytest.param(RulesetBuilder.build_up, RulesetBuilder.verify_up, id="up"),
        pytest.param(RulesetBuilder.build_down, RulesetBuilder.verify_down, id="down"),
    ],
)
def test_a_table_read_back_may_be_another_builders(
    build: Callable[..., str], verify: Callable[..., list[str]]
) -> None:
    """A status poll knows neither the container's ports, nor its gateway, nor the release that applied it.

    So those differences pass a read-back, and only there: a table this
    builder applied has to be the one it generated.
    """
    theirs = _as_listed(build(_slirp4netns_builder()))
    for net in PRIVATE_RANGES_ADDED:
        theirs = _drop(theirs, f"daddr {net} ")
    for rule in _FOREIGN_DNS_RULES:
        theirs = _drop(theirs, rule)
    assert verify(_builder, theirs, exact=False) == []
    assert verify(_builder, theirs, exact=True)


@pytest.mark.parametrize("posture", ["up", "down", "disengaged"])
def test_read_back_accepts_policy_seeds_only_at_the_project_tier(posture: str) -> None:
    """A status poll does not know whether dnsmasq keeps learned addresses apart."""
    live = RulesetBuilder(set_timeout="30m")
    if posture == "up":
        listed = _as_listed(live.build_up())
        verify = _builder.verify_up
    else:
        disengaged = posture == "disengaged"
        listed = _as_listed(live.build_down(disengaged=disengaged))
        verify = partial(_builder.verify_down, disengaged=disengaged)
    assert verify(listed, exact=False) == []
    assert verify(listed, exact=True)
    moved = _move(listed, "@t40_project_seed_v4", before="@t30_provider_allow_v4")
    assert verify(moved, exact=False)


@pytest.mark.parametrize("net", PRIVATE_RANGES_ADDED)
def test_read_back_allows_an_absent_but_not_a_displaced_private_reject(net: str) -> None:
    """A newer reject can be absent on an old table, but never below a project allow."""
    listed = _as_listed(_builder.build_up())
    reject = f"daddr {net} "
    assert _builder.verify_up(_drop(listed, reject), exact=False) == []
    moved = _move(listed, reject, before="@bypass_window_v4")
    assert _builder.verify_up(moved, exact=False)


def test_a_read_back_port_opens_ahead_of_every_reject_only() -> None:
    """The control-plane exception ends where the policy starts: below a deny tier it is a hole."""
    port = f"tcp dport {LOCALHOST_GRANT_PORT} ip daddr {LAN_HOST} accept"
    ruleset = _builder.build_up()
    ahead = ruleset.replace(_FIRST_RULE, f"{_FIRST_RULE}\n{port}", 1)
    below = ruleset.replace(
        "ip daddr @t30_provider_allow_v4", f"{port}\nip daddr @t30_provider_allow_v4", 1
    )
    assert _builder.verify_up(ahead, exact=False) == []
    assert _builder.verify_up(ahead)
    assert _builder.verify_up(below, exact=False)


def test_a_read_back_port_opens_for_one_address_only() -> None:
    """DNS to whatever a set holds is not the resolver a preamble names."""
    ruleset = _builder.build_up().replace(
        _FIRST_RULE, f"{_FIRST_RULE}\nudp dport 53 ip daddr @t40_project_allow_v4 accept", 1
    )
    assert _builder.verify_up(ruleset, exact=False)


@pytest.mark.parametrize("name", ["input", "output"])
def test_an_emptied_chain_is_reported(name: str) -> None:
    """The chain is there with its policy, so only its missing rules can tell."""
    emptied = re.sub(rf"(chain {name} {{\n[^\n]*\n)[^}}]*?(\n\s*}})", r"\1\2", _builder.build_up())
    assert emptied != _builder.build_up()
    assert any(f"{name} chain" in error for error in _builder.verify_up(emptied, exact=False))


def test_a_listing_cut_short_is_not_a_posture() -> None:
    """The rules that are missing from the end count as missing, blank lines or not."""
    cut, _, _ = _builder.build_up().partition("ip daddr @t30_provider_allow_v4")
    assert _builder.verify_up(f"{cut}\n\n", exact=False)


# ── build_down() ----------------------------------------------------


@pytest.mark.parametrize(
    "fragment",
    [
        pytest.param("policy accept", id="output-policy-accept"),
        pytest.param("policy drop", id="input-policy-drop"),
        pytest.param(_ALLOW_V4_SET, id="allow-v4-set"),
        pytest.param(_ALLOW_V6_SET, id="allow-v6-set"),
        pytest.param(DOWN_LOG_PREFIX, id="down-log-prefix"),
        pytest.param("ct state new log group", id="logs-new-connections"),
    ],
)
def test_down_ruleset_contains_required_fragments(fragment: str) -> None:
    """The down ruleset preserves the expected top-level invariants."""
    assert fragment in RulesetBuilder().build_down()


def test_down_ruleset_blocks_all_private_ranges_by_default() -> None:
    """The down posture still rejects all private-range traffic unless disengaged=True."""
    rs = RulesetBuilder().build_down()
    for net in PRIVATE_RANGES:
        assert net in rs, f"Private range {net!r} missing from down ruleset"


def test_down_ruleset_disengaged_enforces_nothing() -> None:
    """disengaged=True drops every reject: hard-deny floor, private ranges, and the deny set."""
    rs = RulesetBuilder().build_down(disengaged=True)
    for net in HARD_DENY_RANGES + PRIVATE_RANGES:
        assert net not in rs, f"Range {net!r} should be absent when disengaged=True"
    assert _DENY_LOG_PREFIX not in rs
    assert "reject" not in rs
    assert DOWN_LOG_PREFIX in rs  # still logs every new connection


def test_down_ruleset_includes_deny_sets() -> None:
    """Shield-down ruleset includes deny sets so deny.list is enforced."""
    rs = RulesetBuilder().build_down()
    assert "t20_security_deny_v4" in rs
    assert "t20_security_deny_v6" in rs
    assert _DENY_LOG_PREFIX in rs


def test_down_ruleset_keeps_override_above_deny() -> None:
    """The down posture keeps the t10 override match above the deny — a break-glass
    host must stay reachable in every posture that enforces the deny."""
    rs = RulesetBuilder().build_down()
    assert rs.index("@t10_override_v4") < rs.index("@t20_security_deny_v4")


def _rule_for(ruleset: str, set_name: str) -> str:
    """The single rule line matching *set_name* in *ruleset*."""
    return next(ln for ln in ruleset.splitlines() if f"@{set_name} " in ln)


@pytest.mark.parametrize(
    "ruleset",
    [
        pytest.param(RulesetBuilder().build_up(), id="up"),
        pytest.param(RulesetBuilder().build_down(), id="down"),
        pytest.param(RulesetBuilder().build_down(disengaged=True), id="disengaged"),
    ],
)
def test_override_accept_is_audited_in_every_posture(ruleset: str) -> None:
    """A break-glass accept carries an NFLOG tag — it is terminal, so nothing else logs it.

    The t10 verdict ends evaluation before the tiers (and, in the down postures,
    before the catch-all ``ct state new`` log), so an untagged accept would make
    exactly the traffic an auditor cares about most the only traffic that
    leaves no trace.  It is tagged ``ALLOWED`` everywhere: a ``DOWN`` line is
    reserved for what UP would have refused, which an override is not.
    """
    rule = _rule_for(ruleset, "t10_override_v4")
    assert _ALLOWED_LOG_PREFIX in rule
    assert _DOWN_LOG_PREFIX not in rule


_ALLOW_TIER_SETS = (
    "t10_override_v4",
    "t10_override_v6",
    "t30_provider_allow_v4",
    "t30_provider_allow_v6",
    "t40_project_allow_v4",
    "t40_project_allow_v6",
)


@pytest.mark.parametrize("disengaged", [False, True], ids=["down", "disengaged"])
def test_down_postures_accept_the_allow_tiers_before_the_catch_all(disengaged: bool) -> None:
    """The allow tiers accept ``ALLOWED`` ahead of the ``DOWN`` log, in both down postures.

    That ordering is what gives a ``DOWN`` line its meaning — accepted only
    because the shield is down, so UP would have refused it — and what makes
    a task running down harvestable without every allowed connection
    drowning the candidates.
    """
    ruleset = RulesetBuilder().build_down(disengaged=disengaged)
    catch_all = ruleset.index("ct state new log")
    for set_name in _ALLOW_TIER_SETS:
        rule = _rule_for(ruleset, set_name)
        assert _ALLOWED_LOG_PREFIX in rule, set_name
        assert rule.endswith(" accept"), set_name
        assert ruleset.index(rule) < catch_all, set_name


def test_plain_down_keeps_the_up_tier_order_above_its_catch_all() -> None:
    """Plain DOWN refuses what UP refuses, in UP's order, before anything reaches the DOWN log.

    The floor sits above the override, the override above the deny, and the
    deny and private ranges above the allow tiers — so the deny still wins
    over an allow, and only what UP would have sent to its terminal reject
    falls through to the catch-all.
    """
    rs = RulesetBuilder().build_down()
    order = [
        rs.index(HARD_DENY_RANGES[0]),
        rs.index("@t10_override_v4"),
        rs.index("@t20_security_deny_v4"),
        rs.index(PRIVATE_RANGES[0]),
        rs.index("@t30_provider_allow_v4"),
        rs.index("@t40_project_allow_v4"),
        rs.index("ct state new log"),
    ]
    assert order == sorted(order)


def test_plain_down_refuses_dns_that_no_tier_allows() -> None:
    """The DNS ports get UP's verdict: the forwarder and the allow tiers pass, any other server is blocked."""
    lines = [line.strip() for line in RulesetBuilder(dns=LINK_LOCAL_DNS).build_down().splitlines()]
    catch_all = next(i for i, line in enumerate(lines) if line.startswith("ct state new log"))
    first = catch_all - len(_FOREIGN_DNS_RULES)
    for rule, match in zip(lines[first:catch_all], _FOREIGN_DNS_RULES, strict=True):
        assert rule.startswith(match)
        assert BLOCKED_LOG_PREFIX in rule and " reject " in rule
    assert "@t40_project_allow_v6" in lines[first - 1]


@pytest.mark.parametrize("exact", [True, False], ids=["exact", "read-back"])
def test_disengaged_accepts_dns_to_any_server(exact: bool) -> None:
    """The posture that enforces nothing refuses no port, and a table that does is another posture."""
    rs = _builder.build_down(disengaged=True)
    assert not any(rule in rs for rule in _FOREIGN_DNS_RULES)
    kept = rs.replace("ct state new log", "tcp dport 53 reject\n        ct state new log")
    assert kept != rs
    errors = _builder.verify_down(kept, disengaged=True, exact=exact)
    assert any("DNS reject" in error for error in errors)


def test_disengaged_references_neither_the_deny_set_nor_the_window() -> None:
    """DISENGAGED enforces nothing: the deny set and the window stay declared but unreferenced."""
    rs = RulesetBuilder().build_down(disengaged=True)
    assert "@t20_security_deny" not in rs
    assert "@bypass_window" not in rs
    assert "set t20_security_deny_v4" in rs


def test_bypass_prefix_marks_only_the_timed_window() -> None:
    """BYPASS tags the bypass-window accept; the down posture logs under its own DOWN prefix."""
    assert _BYPASS_LOG_PREFIX in _rule_for(RulesetBuilder().build_up(), "bypass_window_v4")
    assert _BYPASS_LOG_PREFIX not in RulesetBuilder().build_down()


def test_down_ruleset_emits_loopback_port_rules() -> None:
    """Host-loopback-proxy port exceptions survive in the down posture, before private-range reject."""
    ruleset = RulesetBuilder(loopback_ports=(9418,)).build_down()
    accept_rule = f"tcp dport 9418 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept"
    assert accept_rule in ruleset
    assert ruleset.index(accept_rule) < ruleset.index("169.254.0.0/16")


def test_down_ruleset_accepts_dns_to_the_configured_forwarder() -> None:
    """The down posture retains the explicit DNS exception for the configured forwarder."""
    ruleset = RulesetBuilder(dns=LINK_LOCAL_DNS).build_down()
    assert _dns_accept_rules(ruleset) == {
        f"udp dport 53 ip daddr {LINK_LOCAL_DNS} accept",
        f"tcp dport 53 ip daddr {LINK_LOCAL_DNS} accept",
    }


# ── verify_down() ---------------------------------------------------


@pytest.mark.parametrize(
    ("ruleset", "disengaged"),
    [
        pytest.param(_builder.build_down(), False, id="down"),
        pytest.param(_builder.build_down(disengaged=True), True, id="disengaged"),
    ],
)
def test_verify_down_accepts_generated_down_rulesets(ruleset: str, disengaged: bool) -> None:
    """verify_down() accepts down rulesets produced by RulesetBuilder."""
    assert _builder.verify_down(ruleset, disengaged=disengaged) == []


@pytest.mark.parametrize(
    ("nft_output", "expected_error"),
    [
        pytest.param(
            "policy drop TEROK_SHIELD_DOWN",
            "output policy is not accept",
            id="missing-accept-policy",
        ),
        pytest.param(
            "policy accept TEROK_SHIELD_DOWN",
            "input policy is not drop",
            id="missing-drop-policy",
        ),
        pytest.param(
            "policy accept policy drop", "down nflog prefix missing", id="missing-down-prefix"
        ),
        pytest.param(
            "chain input { policy drop;\nTEROK_SHIELD_DOWN t40_project_allow_v4 t40_project_allow_v6 }",
            "output chain missing",
            id="missing-output-chain",
        ),
        pytest.param(
            "chain output { policy accept;\nTEROK_SHIELD_DOWN t40_project_allow_v4 t40_project_allow_v6 }",
            "input chain missing",
            id="missing-input-chain",
        ),
        pytest.param(
            f"{_OUTPUT_CHAIN} policy accept {_INPUT_CHAIN} policy drop {DOWN_LOG_PREFIX} t40_project_allow_v6",
            "t40_project_allow_v4 set missing",
            id="missing-allow-v4-set",
        ),
        pytest.param(
            f"{_OUTPUT_CHAIN} policy accept {_INPUT_CHAIN} policy drop {DOWN_LOG_PREFIX} t40_project_allow_v4",
            "t40_project_allow_v6 set missing",
            id="missing-allow-v6-set",
        ),
    ],
)
def test_verify_down_reports_missing_top_level_invariants(
    nft_output: str,
    expected_error: str,
) -> None:
    """verify_down() names the missing high-level down-posture invariant."""
    assert expected_error in _builder.verify_down(nft_output)


def test_verify_down_reports_private_ranges_when_disengaged_is_false() -> None:
    """Private-range reject rules remain mandatory in the default down posture."""
    errors = _builder.verify_down(
        f"{_OUTPUT_CHAIN} policy accept {_INPUT_CHAIN} policy drop {DOWN_LOG_PREFIX} t40_project_allow_v4 t40_project_allow_v6"
    )
    range_errors = [error for error in errors if "Private-range" in error]
    assert len(range_errors) == len(PRIVATE_RANGES)


def test_verify_down_accepts_absent_private_ranges_in_disengaged_mode() -> None:
    """disengaged=True treats absent private-range rejects as correct."""
    errors = _builder.verify_down(
        f"{_OUTPUT_CHAIN} policy accept {_INPUT_CHAIN} policy drop {DOWN_LOG_PREFIX} t40_project_allow_v4 t40_project_allow_v6",
        disengaged=True,
    )
    range_errors = [error for error in errors if "Private-range" in error]
    assert range_errors == []


def test_verify_down_tells_down_and_disengaged_apart() -> None:
    """The reject invariants are mutually exclusive: each posture fails the other's verifier."""
    down, disengaged = _builder.build_down(), _builder.build_down(disengaged=True)
    assert _builder.verify_down(down, disengaged=True)
    assert _builder.verify_down(disengaged, disengaged=False)


@pytest.mark.parametrize(
    ("leaked_rule", "expected_error"),
    [
        pytest.param(
            f'ip daddr {PRIVATE_RANGES[0]} log group 100 prefix "X: " reject with icmpx admin-prohibited',
            f"Private-range reject rule for {PRIVATE_RANGES[0]} present",
            id="private-range",
        ),
        pytest.param(
            f'ip daddr {HARD_DENY_RANGES[0]} log group 100 prefix "X: " reject with icmpx admin-prohibited',
            f"Hard-deny reject rule for {HARD_DENY_RANGES[0]} present",
            id="hard-deny",
        ),
        pytest.param(
            'ip daddr @t20_security_deny_v4 log group 100 prefix "X: " counter reject with icmpx admin-prohibited',
            "deny-set reject rule present",
            id="deny-set",
        ),
    ],
)
def test_verify_down_disengaged_flags_a_retained_reject(
    leaked_rule: str, expected_error: str
) -> None:
    """A single reject left behind must fail DISENGAGED verification, not pass as disengaged."""
    marker = "        ct state new log"
    leaked = _builder.build_down(disengaged=True).replace(
        marker, f"        {leaked_rule}\n{marker}", 1
    )
    assert any(expected_error in error for error in _builder.verify_down(leaked, disengaged=True))


@pytest.mark.parametrize("disengaged", [False, True], ids=["down", "disengaged"])
def test_verify_down_does_not_require_the_allowed_pre_accepts(disengaged: bool) -> None:
    """A down table applied before the ``ALLOWED`` pre-accepts existed is still that posture.

    The pre-accepts decide what the audit trail records, not what is
    enforced, so ``shield_state`` must keep naming such a table DOWN (or
    DISENGAGED) rather than report an error.
    """
    # The earlier shapes: no allow-tier accept at all, except plain DOWN's
    # override, which was tagged DOWN.
    older_lines: list[str] = []
    for line in _builder.build_down(disengaged=disengaged).splitlines():
        if _ALLOWED_LOG_PREFIX not in line:
            older_lines.append(line)
        elif not disengaged and "@t10_override" in line:
            older_lines.append(line.replace(_ALLOWED_LOG_PREFIX, _DOWN_LOG_PREFIX))
    older = "\n".join(older_lines)
    assert "@t40_project_allow" not in older
    assert _builder.verify_down(older, disengaged=disengaged) == []


def test_verify_down_rejects_an_up_ruleset() -> None:
    """An up ruleset must not satisfy down-posture verification."""
    errors = _builder.verify_down(_builder.build_up())
    assert errors
    assert any("accept" in error for error in errors)


def test_verify_down_reports_errors_for_empty_input() -> None:
    """Empty nft output should fail down-posture verification."""
    assert _builder.verify_down("")


# ── The pinned allow: exact addresses, above the private ranges ──

_PINNED_RULES = (
    "ip daddr @pinned_allow_v4",
    "ip6 daddr @pinned_allow_v6",
    "ip daddr . tcp dport @pinned_port_allow_v4",
    "ip6 daddr . tcp dport @pinned_port_allow_v6",
    "ip daddr . udp dport @pinned_port_allow_v4",
    "ip6 daddr . udp dport @pinned_port_allow_v6",
)

_POSTURES = [
    pytest.param(_builder.build_up(), id="up"),
    pytest.param(_builder.build_down(), id="down"),
    pytest.param(_builder.build_down(disengaged=True), id="disengaged"),
]


def _pinned_rule(ruleset: str, selector: str) -> str:
    """The single rule line of *ruleset* that looks *selector* up in its pinned set."""
    (rule,) = (ln.strip() for ln in ruleset.splitlines() if ln.strip().startswith(f"{selector} "))
    return rule


@pytest.mark.parametrize("ruleset", _POSTURES[:2])
def test_the_pinned_allow_sits_between_the_deny_and_the_private_ranges(ruleset: str) -> None:
    """A deny still wins over a pinned allow, and the private ranges no longer refuse it.

    That place is the whole mechanism: below the deny set, so a vault host
    or the operator's own deny stays refused; above the private-range
    reject, so a LAN host the project allows is reached.  Plain DOWN keeps
    the private ranges, so it keeps the pinned allow above them too.
    """
    deny = ruleset.index("@t20_security_deny_v6")
    private = ruleset.index(PRIVATE_RANGES[0])
    for selector in _PINNED_RULES:
        assert deny < ruleset.index(_pinned_rule(ruleset, selector)) < private, selector


@pytest.mark.parametrize("ruleset", _POSTURES)
def test_the_pinned_allow_stays_below_the_floor_and_the_override(ruleset: str) -> None:
    """Nothing pinned outranks t00 or t10: the floor is absolute in every posture that has one."""
    first_pinned = min(ruleset.index(_pinned_rule(ruleset, selector)) for selector in _PINNED_RULES)
    assert ruleset.index("@t10_override_v6") < first_pinned
    if HARD_DENY_RANGES[0] in ruleset:
        assert ruleset.index(HARD_DENY_RANGES[0]) < first_pinned


@pytest.mark.parametrize("ruleset", _POSTURES)
def test_a_pinned_accept_is_audited_as_allowed_in_every_posture(ruleset: str) -> None:
    """A pinned accept is terminal, so it carries the ``ALLOWED`` tag itself.

    In the down postures it stands ahead of the catch-all: a LAN host the
    project allows is no ``DOWN`` line, so a harvest never offers it again.
    """
    for selector in _PINNED_RULES:
        rule = _pinned_rule(ruleset, selector)
        assert f'prefix "{_ALLOWED_LOG_PREFIX}: "' in rule, selector
        assert rule.endswith(" accept"), selector
        if "ct state new log" in ruleset:
            assert ruleset.index(rule) < ruleset.index("ct state new log"), selector


@pytest.mark.parametrize("ruleset", _POSTURES)
def test_the_pinned_sets_are_declared_in_every_posture(ruleset: str) -> None:
    """Address sets take subnets; a port set holds address·port pairs of single addresses."""
    assert "set pinned_allow_v4 { type ipv4_addr; flags interval; }" in ruleset
    assert "set pinned_allow_v6 { type ipv6_addr; flags interval; }" in ruleset
    assert "set pinned_port_allow_v4 { type ipv4_addr . inet_service; }" in ruleset
    assert "set pinned_port_allow_v6 { type ipv6_addr . inet_service; }" in ruleset


def test_the_dnsmasq_timeout_stays_off_the_pinned_sets() -> None:
    """A pinned element never expires: only the t40 set carries the learned-address timeout."""
    ruleset = RulesetBuilder(set_timeout="30m").build_up()
    assert "set pinned_allow_v4 { type ipv4_addr; flags interval; }" in ruleset
    assert "set pinned_port_allow_v4 { type ipv4_addr . inet_service; }" in ruleset


def test_add_pinned_elements_dual_routes_by_port_and_family() -> None:
    """An address without a port opens whole; one with a port joins the pair set of its family."""
    cmd = add_pinned_elements_dual(
        [(LAN_HOST, None), (IPV6_ULA, None), (LAN_HOST, PINNED_PORT), (IPV6_ULA, PINNED_PORT)]
    )
    assert cmd == (
        _add_element_command("pinned_allow_v4", LAN_HOST)
        + _add_element_command("pinned_allow_v6", IPV6_ULA)
        + _add_element_command("pinned_port_allow_v4", f"{LAN_HOST} . {PINNED_PORT}")
        + _add_element_command("pinned_port_allow_v6", f"{IPV6_ULA} . {PINNED_PORT}")
    )


def test_one_host_takes_several_pinned_ports() -> None:
    """Each port of a host is its own pair; a pair named twice is added once."""
    cmd = add_pinned_elements_dual(
        [(LAN_HOST, PINNED_PORT), (LAN_HOST, PINNED_PORT2), (LAN_HOST, PINNED_PORT)]
    )
    assert cmd == _add_element_command(
        "pinned_port_allow_v4", f"{LAN_HOST} . {PINNED_PORT}", f"{LAN_HOST} . {PINNED_PORT2}"
    )


def test_a_port_pin_leaves_the_rest_of_the_host_closed() -> None:
    """``host:port`` puts nothing into the address set: only the pair opens."""
    assert "pinned_allow_v" not in add_pinned_elements_dual([(LAN_HOST, PINNED_PORT)])


def test_pinned_addresses_are_collapsed_before_they_seed_an_interval_set() -> None:
    """nft refuses a transaction with overlapping interval elements: a subnet stands for its hosts."""
    cmd = add_pinned_elements_dual(
        [(LAN_HOST, None), (RFC1918_CIDR_192, None), (RFC1918_HOST, None)]
    )
    assert cmd == _add_element_command("pinned_allow_v4", RFC1918_HOST, RFC1918_CIDR_192)


def test_add_pinned_elements_dual_returns_empty_without_pins() -> None:
    """No pin, no command: the rebuild paths append the result as it is."""
    assert add_pinned_elements_dual([]) == ""


@pytest.mark.parametrize(
    "pin",
    [
        pytest.param((RFC1918_CIDR_192, PINNED_PORT), id="subnet-with-port"),
        pytest.param((LAN_HOST, 0), id="port-zero"),
        pytest.param((LAN_HOST, 65536), id="port-past-range"),
        pytest.param((LAN_HOST, True), id="bool-port"),
        pytest.param((TEST_DOMAIN, PINNED_PORT), id="name-with-port"),
        pytest.param((TEST_DOMAIN, None), id="name"),
        pytest.param((f"{LAN_HOST}; drop", None), id="injection"),
    ],
)
def test_add_pinned_elements_dual_refuses_what_it_cannot_hold(pin: tuple[str, int | None]) -> None:
    """A pin is validated before it is interpolated, and a refused one adds nothing."""
    with pytest.raises(ValueError):
        add_pinned_elements_dual([pin])


@pytest.mark.parametrize(
    ("ruleset", "verify"),
    [
        pytest.param(_builder.build_up(), _builder.verify_up, id="up"),
        pytest.param(_builder.build_down(), _builder.verify_down, id="down"),
        pytest.param(
            _builder.build_down(disengaged=True),
            lambda output: _builder.verify_down(output, disengaged=True),
            id="disengaged",
        ),
    ],
)
def test_a_table_applied_before_the_pinned_allow_existed_still_verifies(
    ruleset: str, verify: Callable[[str], list[str]]
) -> None:
    """A running container keeps the table it was given: no pinned set, no pinned rule.

    The pinned allow only ever opens, so a table without it enforces all
    the posture promises — ``shield_state`` must keep naming it, not report
    an error.
    """
    older = "\n".join(ln for ln in ruleset.splitlines() if "pinned_" not in ln)
    assert "pinned" not in older
    assert verify(older) == []


# ── build_quarantine() ─────────────────────────────────────────


@pytest.mark.parametrize(
    "fragment",
    [
        pytest.param("policy drop", id="output-policy-drop"),
        pytest.param(_INPUT_CHAIN, id="input-chain"),
        pytest.param(_OUTPUT_CHAIN, id="output-chain"),
        pytest.param(_LOOPBACK_ACCEPT, id="loopback-accept"),
        pytest.param("ct state established,related accept", id="established"),
        pytest.param(BLOCKED_LOG_PREFIX, id="blocked-log-prefix"),
    ],
)
def test_quarantine_ruleset_contains_required_fragments(fragment: str) -> None:
    """The quarantine ruleset preserves the expected security invariants."""
    assert fragment in RulesetBuilder.build_quarantine()


def test_quarantine_ruleset_has_no_allow_sets() -> None:
    """Block mode must have no allowlists -- total blackout."""
    rs = RulesetBuilder.build_quarantine()
    assert "t40_project_allow_v4" not in rs
    assert "t40_project_allow_v6" not in rs


def test_quarantine_ruleset_has_no_deny_sets() -> None:
    """Block mode needs no deny sets -- everything is dropped anyway."""
    rs = RulesetBuilder.build_quarantine()
    assert "t20_security_deny_v4" not in rs
    assert "t20_security_deny_v6" not in rs


def test_quarantine_ruleset_has_no_dns_rules() -> None:
    """Block mode drops DNS -- no external resolution allowed."""
    rs = RulesetBuilder.build_quarantine()
    assert "dport 53" not in rs


def test_quarantine_ruleset_has_no_port_accept_rules() -> None:
    """Block mode allows only loopback + established -- no port-specific accepts."""
    rs = RulesetBuilder.build_quarantine()
    assert "tcp dport" not in rs


def test_quarantine_ruleset_does_not_include_bypass_down_or_deny_prefixes() -> None:
    """Block mode uses only the BLOCKED prefix, not BYPASS, DOWN or DENIED."""
    rs = RulesetBuilder.build_quarantine()
    assert _DENY_LOG_PREFIX not in rs
    assert BYPASS_LOG_PREFIX not in rs
    assert DOWN_LOG_PREFIX not in rs


# ── verify_quarantine() ─────────────────────────────────────────


def test_verify_quarantine_accepts_generated_block_ruleset() -> None:
    """verify_quarantine() returns no errors for a valid quarantine ruleset."""
    assert RulesetBuilder.verify_quarantine(RulesetBuilder.build_quarantine()) == []


def test_verify_quarantine_rejects_hook_ruleset() -> None:
    """Hook (deny-all with allowlists) must not satisfy block verification."""
    errors = RulesetBuilder.verify_quarantine(_builder.build_up())
    assert errors
    assert any("t40_project_allow_v4" in e for e in errors)


def test_verify_quarantine_rejects_down_ruleset() -> None:
    """A down (accept-by-default) ruleset must not satisfy blackout verification."""
    errors = RulesetBuilder.verify_quarantine(_builder.build_down())
    assert errors


def test_verify_quarantine_reports_missing_chain() -> None:
    """Missing chains are reported."""
    minimal = f"table {NFT_TABLE} {{ chain output {{ policy drop; {BLOCKED_LOG_PREFIX} }} }}"
    errors = RulesetBuilder.verify_quarantine(minimal)
    assert "input chain missing" in errors


def test_verify_quarantine_reports_missing_prefix() -> None:
    """Missing blocked log prefix is reported."""
    minimal = (
        f"table {NFT_TABLE} {{ chain output {{ policy drop; }} chain input {{ policy drop; }} }}"
    )
    errors = RulesetBuilder.verify_quarantine(minimal)
    assert "blocked nflog prefix missing" in errors


def test_verify_quarantine_reports_errors_for_empty_input() -> None:
    """Empty nft output should fail quarantine-mode verification."""
    assert RulesetBuilder.verify_quarantine("")


# ── Gateway sets and port rules ──────────────────────────


class TestGatewayPortRules:
    """Tests for hardcoded gateway IP rules in rulesets."""

    _GW_V4 = SLIRP4NETNS_DNS.replace(".3", ".2")  # 10.0.2.2
    _GW_V6 = "fd00::2"

    def _gw_builder(self, *, ports: tuple[int, ...] = (9418,)) -> RulesetBuilder:
        """Create a RulesetBuilder with gateway config."""
        return RulesetBuilder(
            dns=SLIRP4NETNS_DNS,
            loopback_ports=ports,
            gateway_v4=self._GW_V4,
            gateway_v6=self._GW_V6,
        )

    def test_hook_ruleset_contains_literal_gateway_ips(self) -> None:
        """build_up() with gateway params contains literal IP accept rules."""
        rs = self._gw_builder().build_up()
        assert f"tcp dport 9418 ip daddr {self._GW_V4} accept" in rs
        assert f"tcp dport 9418 ip6 daddr {self._GW_V6} accept" in rs

    def test_down_ruleset_contains_literal_gateway_ips(self) -> None:
        """build_down() with gateway params contains literal IP accept rules."""
        rs = self._gw_builder().build_down()
        assert f"tcp dport 9418 ip daddr {self._GW_V4} accept" in rs
        assert f"tcp dport 9418 ip6 daddr {self._GW_V6} accept" in rs

    def test_gateway_rules_before_private_range(self) -> None:
        """Gateway accept rules appear before private-range reject rules."""
        rs = self._gw_builder().build_up()
        gw_pos = rs.index(f"ip daddr {self._GW_V4} accept")
        private_pos = rs.index(PRIVATE_RANGES[0])
        assert gw_pos < private_pos

    def test_gateway_multiple_ports(self) -> None:
        """Literal gateway IP rules are generated for each loopback port."""
        rs = self._gw_builder(ports=(9418, 8080)).build_up()
        assert f"tcp dport 9418 ip daddr {self._GW_V4} accept" in rs
        assert f"tcp dport 8080 ip daddr {self._GW_V4} accept" in rs
        assert f"tcp dport 9418 ip6 daddr {self._GW_V6} accept" in rs
        assert f"tcp dport 8080 ip6 daddr {self._GW_V6} accept" in rs

    def test_no_gateway_rules_without_ports(self) -> None:
        """build_up() with no loopback_ports produces no gateway rules."""
        rs = RulesetBuilder(dns=SLIRP4NETNS_DNS, loopback_ports=()).build_up()
        assert f"ip daddr {self._GW_V4} accept" not in rs

    def test_swapped_gateway_families_rejected(self) -> None:
        """RulesetBuilder rejects IPv6 in gateway_v4 and vice versa."""
        with pytest.raises(ValueError, match="Expected IPv4"):
            RulesetBuilder(gateway_v4="fd00::2")
        with pytest.raises(ValueError, match="Expected IPv6"):
            RulesetBuilder(gateway_v6="10.0.2.2")


# ── The host's own loopback: refused above the override ──────────


def _slirp4netns_builder() -> RulesetBuilder:
    """A builder for a slirp4netns container with one host-service port in its preamble."""
    return RulesetBuilder(
        dns=SLIRP4NETNS_DNS,
        loopback_ports=(LOCALHOST_GRANT_PORT,),
        gateway_v4=SLIRP4NETNS_GATEWAY,
        gateway_v6=SLIRP4NETNS_GATEWAY_V6,
    )


def _gateway_rejects(ruleset: str) -> list[str]:
    """The rule lines that refuse either slirp4netns gateway address outright."""
    return [
        line.strip()
        for line in ruleset.splitlines()
        if "reject" in line
        and any(f"daddr {gw} " in line for gw in (SLIRP4NETNS_GATEWAY, SLIRP4NETNS_GATEWAY_V6))
    ]


@pytest.mark.parametrize(
    "ruleset",
    [
        pytest.param(_slirp4netns_builder().build_up(), id="up"),
        pytest.param(_slirp4netns_builder().build_down(), id="down"),
    ],
)
def test_the_host_gateway_is_refused_above_the_override(ruleset: str) -> None:
    """slirp4netns forwards its gateway to the host's loopback: past the preamble's ports, t00 refuses it.

    The gateway sits in a private range, whose reject lies *below* t10 — so
    without a rule of its own, any t10 element taking it in (a break-glass
    name rebound onto it, a range around it) would open every port the host
    listens on locally.  The preamble's per-port accept still comes first.
    """
    v4, v6 = _gateway_rejects(ruleset)
    assert v4.startswith(f"ip daddr {SLIRP4NETNS_GATEWAY} ")
    assert v6.startswith(f"ip6 daddr {SLIRP4NETNS_GATEWAY_V6} ")
    override = ruleset.index("@t10_override_v4")
    port = ruleset.index(f"tcp dport {LOCALHOST_GRANT_PORT} ip daddr {SLIRP4NETNS_GATEWAY} accept")
    assert port < ruleset.index(v4) < override
    assert ruleset.index(v6) < override
    assert _PRIVATE_LOG_PREFIX in v4  # read back as private_range, classed by destination


def test_disengaged_leaves_the_host_gateway_open_like_everything_else() -> None:
    """DISENGAGED enforces nothing, so it carries no reject — the gateway's included."""
    assert _gateway_rejects(_slirp4netns_builder().build_down(disengaged=True)) == []


def test_pasta_needs_no_host_loopback_rule_of_its_own() -> None:
    """pasta's host-loopback map lies inside the link-local floor, which already sits above t10."""
    rs = RulesetBuilder(loopback_ports=(LOCALHOST_GRANT_PORT,)).build_up()
    floor = ipaddress.ip_network(HARD_DENY_RANGES[0])
    assert ipaddress.ip_address(PASTA_HOST_LOOPBACK_MAP) in floor
    assert rs.index(f"ip daddr {floor} ") < rs.index("@t10_override_v4")
    assert not [ln for ln in rs.splitlines() if f"daddr {PASTA_HOST_LOOPBACK_MAP} log" in ln]


@pytest.mark.parametrize(
    ("build", "verify"),
    [
        pytest.param(lambda b: b.build_up(), lambda b, out: b.verify_up(out), id="up"),
        pytest.param(lambda b: b.build_down(), lambda b, out: b.verify_down(out), id="down"),
    ],
)
def test_a_ruleset_missing_the_host_gateway_reject_fails_verification(
    build: Callable[[RulesetBuilder], str],
    verify: Callable[[RulesetBuilder, str], list[str]],
) -> None:
    """The reject is a security invariant: a builder that knows the gateway checks it was applied."""
    builder = _slirp4netns_builder()
    applied = build(builder)
    assert verify(builder, applied) == []
    stripped = "\n".join(
        line for line in applied.splitlines() if line.strip() not in _gateway_rejects(applied)
    )
    errors = verify(builder, stripped)
    assert f"Host-loopback reject rule for {SLIRP4NETNS_GATEWAY} missing" in errors
    assert f"Host-loopback reject rule for {SLIRP4NETNS_GATEWAY_V6} missing" in errors


# ── _safe_timeout validation ─────────────────────────────


class TestSafeTimeout:
    """Security boundary: timeout validation prevents nft injection."""

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param("30m", id="minutes"),
            pytest.param("1h", id="hours"),
            pytest.param("60s", id="seconds"),
            pytest.param("7d", id="days"),
        ],
    )
    def test_accepts_valid_timeout(self, value: str) -> None:
        """Valid nft timeout values are accepted."""
        assert _safe_timeout(value) == value

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param("", id="empty"),
            pytest.param("30", id="no-unit"),
            pytest.param("m30", id="unit-first"),
            pytest.param("30x", id="invalid-unit"),
            pytest.param("30m; drop", id="injection"),
            pytest.param("-1m", id="negative"),
        ],
    )
    def test_rejects_invalid_timeout(self, value: str) -> None:
        """Invalid timeout values are rejected."""
        with pytest.raises(ValueError, match="Invalid nft timeout"):
            _safe_timeout(value)


# ── set_timeout in rulesets ──────────────────────────────


class TestSetTimeout:
    """nft set declarations with optional timeout for dnsmasq mode."""

    def test_hook_ruleset_without_timeout(self) -> None:
        """Without set_timeout, the allow sets carry no element timeout.

        (The bypass_window set always declares the ``timeout`` flag — its
        elements expire to close the timed allow-all window — so a blanket
        "timeout absent" assertion no longer holds.)
        """
        rs = RulesetBuilder().build_up()
        assert "set t40_project_allow_v4 { type ipv4_addr; flags interval; }" in rs
        assert "timeout 30m" not in rs  # no dnsmasq-tier default element timeout
        assert "t40_project_seed" not in rs

    def test_hook_ruleset_with_timeout(self) -> None:
        """With set_timeout, sets get interval+timeout flags."""
        rs = RulesetBuilder(set_timeout="30m").build_up()
        assert "flags interval, timeout; timeout 30m;" in rs

    def test_down_ruleset_with_timeout(self) -> None:
        """Down rulesets also support set_timeout."""
        rs = RulesetBuilder(set_timeout="1h").build_down()
        assert "flags interval, timeout; timeout 1h;" in rs

    def test_builder_rejects_invalid_timeout(self) -> None:
        """Invalid set_timeout in RulesetBuilder is rejected."""
        with pytest.raises(ValueError):
            RulesetBuilder(set_timeout="bad")


@pytest.mark.parametrize("posture", ["up", "down", "disengaged"])
def test_live_tier_separates_policy_seeds_from_learned_addresses(posture: str) -> None:
    """Every posture logs both allows below the private ranges, before the catch-all."""
    builder = RulesetBuilder(set_timeout="30m")
    up, disengaged = posture == "up", posture == "disengaged"
    rs = builder.build_up() if up else builder.build_down(disengaged=disengaged)
    tail = rs.index("@bypass_window" if up else "ct state new log")
    for fam, family in (("v4", "ipv4_addr"), ("v6", "ipv6_addr")):
        seed, learned = f"t40_project_seed_{fam}", f"t40_project_allow_{fam}"
        assert f"set {seed} {{ type {family}; flags interval; }}" in rs
        assert f"set {learned} {{ type {family}; flags interval, timeout; timeout 30m; }}" in rs
        for name in (seed, learned):
            rule = _rule_for(rs, name)
            assert _ALLOWED_LOG_PREFIX in rule and rule.endswith(" accept")
            assert rs.index("@t30_provider_allow") < rs.index(rule) < tail
            if not disengaged:
                assert (
                    rs.index("@t20_security_deny") < rs.index(PRIVATE_RANGES[-1]) < rs.index(rule)
                )


@pytest.mark.parametrize("down", [False, True])
def test_live_verification_requires_both_seed_sets_but_a_posture_read_allows_an_upgrade(
    down: bool,
) -> None:
    """A running table from before the split still has a posture a reload can keep."""
    builder = RulesetBuilder(set_timeout="30m")
    generic = RulesetBuilder()
    rs = builder.build_down() if down else builder.build_up()
    verify = builder.verify_down if down else builder.verify_up
    classify = generic.verify_down if down else generic.verify_up
    assert verify(rs) == []
    old = "\n".join(line for line in rs.splitlines() if "t40_project_seed" not in line)
    assert classify(old) == []
    assert set(verify(old)) == {f"t40_project_seed_{fam} set missing" for fam in ("v4", "v6")}


def test_quarantine_rejects_a_table_with_policy_seeds() -> None:
    """A quarantine never carries a policy allow set."""
    rs = RulesetBuilder.build_quarantine() + "\nset t40_project_seed_v6 { type ipv6_addr; }"
    assert RulesetBuilder.verify_quarantine(rs) == [
        "t40_project_seed_v6 set present in quarantine mode"
    ]


def test_only_learned_host_addresses_survive_a_table_rebuild() -> None:
    """Ignore seeds, malformed atoms, subnets, wrong families and timeout tokens."""
    listing = (
        "table inet terok_shield {\n"
        "  set t40_project_seed_v4 {\n"
        f"    elements = {{ {TEST_IP2} }}\n"
        "  }\n"
        "  set t40_project_seed_v6 {\n  }\n"
        "  set t40_project_allow_v4 {\n"
        f"    elements = {{ {TEST_IP1} timeout 30m expires 22m10s,\n"
        f"        bad, {TEST_NET1}, {IPV6_CLOUDFLARE}, }}\n"
        "  }\n"
        "  set t40_project_allow_v6 {\n"
        f"    elements = {{ {IPV6_VERBOSE} expires 2m, {IPV6_CLOUDFLARE}%lo }}\n"
        "  }\n"
        "}\n"
    )
    ips = learned_addresses(listing)
    assert ips == [TEST_IP1, IPV6_VERBOSE_CANONICAL]
    assert add_learned_elements_dual(ips) == (
        _add_element_command("t40_project_allow_v4", TEST_IP1)
        + _add_element_command("t40_project_allow_v6", IPV6_VERBOSE_CANONICAL)
    )
    assert learned_addresses(listing.replace("set t40_project_seed_v6", "set other")) == []


def _table_listing(*, window: str = "", learned: str = "") -> str:
    """A table listing as nft prints it: a t40 set with a learned element ahead of the window set."""
    t40 = f"\t\telements = {{ {learned} }}\n" if learned else ""
    win = f"\t\telements = {{ {window} }}\n" if window else ""
    return (
        "table inet terok_shield {\n"
        "\tset t40_project_allow_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n"
        f"\t\ttimeout 30m\n{t40}\t}}\n\n"
        "\tset bypass_window_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n"
        f"{win}\t}}\n\n"
        "\tset bypass_window_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n\t}\n"
        "}\n"
    )


@pytest.mark.parametrize(
    ("window", "expected"),
    [
        pytest.param(f"{ANY_IPV4} timeout 300s expires 299s", 299, id="numeric-seconds"),
        pytest.param(f"{ANY_IPV4} timeout 7200s expires 7198s", 7198, id="numeric-hours"),
        pytest.param(f"{ANY_IPV4} timeout 2s expires 0s", 0, id="numeric-last-second"),
        pytest.param("", None, id="no-element"),
    ],
)
def test_parse_window_expiry_reads_whole_seconds(window: str, expected: int | None) -> None:
    """The window's countdown in whole seconds, the way ``nft -T`` prints it."""
    assert parse_window_expiry(_table_listing(window=window)) == expected


@pytest.mark.parametrize(
    "countdown",
    [
        pytest.param("1h59m58s", id="compound-hours"),
        pytest.param("4m59s693ms", id="milliseconds"),
        pytest.param("512ms", id="last-second"),
    ],
)
def test_parse_window_expiry_reads_the_numeric_time_form_alone(countdown: str) -> None:
    """A plain listing's compound countdown is no ``-T`` output, and is never misread as seconds.

    ``512ms`` is not 512 of anything: only whole seconds are read, the form ``-T`` prints.
    """
    listing = _table_listing(window=f"{ANY_IPV4} timeout 5m expires {countdown}")
    assert parse_window_expiry(listing) is None


_LINEAR_BUDGET_S = 1.0
"""Wall time a hostile listing may cost: a linear scan takes milliseconds, backtracking minutes."""

_HOSTILE_RUN = 100_000
"""How often a hostile listing repeats its run — far past any countdown nft prints."""


@contextmanager
def _within_budget(seconds: float) -> Iterator[None]:
    """Fail the block the moment it has run *seconds* of wall time — never wait it out.

    A ``SIGALRM`` timer cuts the block off: the regex engine checks for
    signals while it matches, so a backtracking scan fails here at the
    budget instead of hanging the suite for minutes or hours — which no CI
    job would end.  Read afterwards, a stopwatch would only report the
    hang once it was over.  The previous handler and timer come back
    whatever happens.
    """

    def _over_budget(_signum: int, _frame: object) -> None:
        pytest.fail(f"ran past its {seconds} s budget: the scan backtracks", pytrace=False)

    previous = signal.signal(signal.SIGALRM, _over_budget)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize(
    "countdown",
    [
        pytest.param("1" * _HOSTILE_RUN + "x", id="digits-then-junk"),
        pytest.param("1" * _HOSTILE_RUN + "s", id="digits-past-any-countdown"),
        pytest.param("1m" * _HOSTILE_RUN + "x", id="compound-run"),
        pytest.param("1 expires " * _HOSTILE_RUN, id="repeated-keyword"),
    ],
)
def test_parse_window_expiry_reads_a_hostile_listing_in_linear_time(countdown: str) -> None:
    """No input makes the countdown parse backtrack: a long garbage run is read once and refused."""
    listing = _table_listing(window=f"{ANY_IPV4} timeout 300s expires {countdown}")
    with _within_budget(_LINEAR_BUDGET_S):
        expiry = parse_window_expiry(listing)
    assert expiry is None


def test_the_budget_cuts_off_a_scan_that_backtracks() -> None:
    """The watchdog fails a catastrophic scan at the budget — the hang it exists to catch."""
    backtracking = re.compile(r"\bexpires ((?:\d+)+)s\b")  # nested repetition: exponential
    with pytest.raises(pytest.fail.Exception, match="budget"), _within_budget(_LINEAR_BUDGET_S):
        backtracking.search(f"expires {'1' * _HOSTILE_RUN}x")


def test_parse_window_expiry_reads_only_the_window_set() -> None:
    """A learned t40 address prints its countdown first; it is not the window's."""
    listing = _table_listing(learned=f"{TEST_IP1} expires 1799s")
    assert parse_window_expiry(listing) is None
    listing = _table_listing(
        learned=f"{TEST_IP1} expires 1799s", window=f"{ANY_IPV4} timeout 300s expires 42s"
    )
    assert parse_window_expiry(listing) == 42


def test_parse_window_expiry_reads_a_listing_cut_short() -> None:
    """A listing that ends inside the window block still yields the countdown it holds."""
    listing = (
        "table inet terok_shield {\n\tset bypass_window_v4 {\n"
        f"\t\telements = {{ {ANY_IPV4} timeout 300s expires 42s }}\n"
    )
    assert parse_window_expiry(listing) == 42


@pytest.mark.parametrize("output", ["", "table inet terok_shield {\n}\n"], ids=["empty", "no-set"])
def test_parse_window_expiry_without_a_window_set(output: str) -> None:
    """No table, or a table without the window set, reads as no window."""
    assert parse_window_expiry(output) is None
