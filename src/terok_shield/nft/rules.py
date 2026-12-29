# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""nftables ruleset generation and verification.

Generates per-container nftables rulesets as an ordered **tier policy** and
provides set operations for runtime allow/deny/override management, plus
verification of applied rulesets against security invariants.

The UP ruleset is a single output chain whose body is an ordered list of
tier rules.  nft evaluates them top to bottom: an ``accept``/``reject`` is a
terminal verdict (short-circuit), and a non-match falls through to the next
tier (a ``Pass``).  Tier order *is* the authority order::

    preamble          accept lo / established / DNS / infra ports
    t00 hard-deny     reject the host's loopback + @HARD_DENY_RANGES  (absolute)
    t10 override      accept @override           (break-glass, above the deny)
    t20 security-deny reject @deny               (vault hosts + operator deny)
    pinned allow      accept @pinned             (project LAN hosts, host:port pairs)
    t20 private       reject @PRIVATE_RANGES     (RFC1918 + RFC6598 + ULA)
    t30/40 allow      accept @allow              (provider + project)
    bypass window     accept @bypass_window      (kernel-timed allow-all)
    terminal          reject (log BLOCKED)

Because the deny tier sits *above* the allow tier, an explicit deny wins over
an allow; an override (t10) sits above the deny and is the only way to reach
a security-denied host.  The hard-deny floor (t00) sits above the override and
is absolute: link-local and IMDS, and the host's own loopback past the ports
the preamble opens — the slirp4netns gateway, which lies in a private range
and would otherwise be refused only below t10.  An override that carries an
expiry is an element with a kernel timeout, like the bypass window's: the
kernel ends the break-glass on time, with nothing in userspace keeping the
clock.

The pinned allow sits between the two halves of t20.  It holds what the
project's own allow list names by exact address: a private address, and an
address·port pair for an entry that carries a port.  A deny above it still
wins, and the private ranges below it no longer refuse a LAN host the project
allows.  Its sets hold no learned state — every element comes from the bundle.

The DOWN postures accept by policy instead of refusing.  They keep the UP
order down to the allow tiers (DISENGAGED drops every reject from it) and end
in a catch-all that logs ``DOWN`` — so a ``DOWN`` line is precisely a
connection the UP chain would have refused::

    preamble          accept lo / established / DNS / infra ports
    t00 hard-deny     reject host loopback + ranges  (plain DOWN only)
    t10 override      accept @override               (logged ALLOWED)
    t20 security-deny reject @deny                   (plain DOWN only)
    pinned allow      accept @pinned                 (logged ALLOWED)
    t20 private       reject @PRIVATE_RANGES         (plain DOWN only)
    t30/40 allow      accept @allow                  (logged ALLOWED)
    catch-all         log DOWN, then the accept policy

Security boundary: only stdlib + ``nft.constants`` imports.  All inputs are
validated before interpolation into nft commands.
"""
# WAYPOINT: Shield (__init__), HookMode (hooks.mode)

import ipaddress
import re
import textwrap
from collections.abc import Iterable, Mapping
from typing import NamedTuple

from .constants import (
    ALLOWED_LOG_PREFIX,
    BLOCKED_LOG_PREFIX,
    BYPASS_LOG_PREFIX,
    DENIED_LOG_PREFIX,
    DOWN_LOG_PREFIX,
    ELEMENT_TIMEOUT_MAX_SECONDS,
    HARD_DENY_RANGES,
    NFLOG_GROUP,
    NFT_SET_TIMEOUT_DNSMASQ,
    NFT_TABLE,
    PASTA_DNS,
    PASTA_HOST_LOOPBACK_MAP,
    PRIVATE_LOG_PREFIX,
    PRIVATE_RANGES,
    PRIVATE_RANGES_ADDED,
    SET_BYPASS_WINDOW,
    SET_PINNED_ALLOW,
    SET_PINNED_PORT_ALLOW,
    TIER_OVERRIDE,
    TIER_PROJECT_ALLOW,
    TIER_PROJECT_SEED,
    TIER_PROVIDER_ALLOW,
    TIER_SECURITY_DENY,
)

_SAFE_TIMEOUT_RE = re.compile(r"^\d+[smhd]$")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ELEMENTS_BLOCK_RE = re.compile(r"elements = \{(.*?)\}", re.DOTALL)
# An element's countdown as ``nft -T`` prints it, in whole seconds (``expires 299s``) —
# the only listing the shield reads a countdown from.  A literal, then one bounded run of
# digits (nft prints durations from unsigned 64-bit milliseconds, so a countdown never
# runs past 20 digits): one linear scan whatever the listing holds, with no nested
# repetition to backtrack into.
_EXPIRES_RE = re.compile(r"\bexpires (\d{1,20})s\b")

# Cross-family reject (auto-selects ICMP / ICMPv6 in an ``inet`` table).
_REJECT = "reject with icmpx admin-prohibited"

# Sets whose elements carry their own kernel timeout (the ``timeout`` flag, no default).
_TIMED_SETS = frozenset({TIER_OVERRIDE, SET_BYPASS_WINDOW})

# The transports a pinned ``host:port`` pair opens: a port is a port on both.
_PORT_TRANSPORTS = ("tcp", "udp")

_INPUT_CHAIN = """\
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        drop
    }"""


# ── RulesetBuilder ──────────────────────────────────────


class RulesetBuilder:
    """Builder for nftables ruleset generation and verification.

    Security boundary: only stdlib + nft.constants imports.
    All inputs validated before interpolation.

    Binds ``dns``, ``loopback_ports``, gateways, and the dnsmasq set timeout
    once at construction so callers do not repeat them on every call.
    """

    def __init__(
        self,
        *,
        dns: str = PASTA_DNS,
        loopback_ports: tuple[int, ...] = (),
        gateway_v4: str = "",
        gateway_v6: str = "",
        set_timeout: str = "",
    ) -> None:
        """Create a builder with validated DNS, gateway, and port config.

        Args:
            dns: DNS server address (pasta default forwarder).
            loopback_ports: TCP ports to allow on the host-loopback map address.
            gateway_v4: IPv4 gateway address (e.g. slirp4netns ``10.0.2.2``).
            gateway_v6: IPv6 gateway address (e.g. slirp4netns ``fd00::2``).
            set_timeout: timeout for answers learned by dnsmasq (e.g. ``30m``).
        """
        dns = safe_ip(dns)
        for p in loopback_ports:
            _safe_port(p)
        if set_timeout:
            _safe_timeout(set_timeout)
        self._dns = dns
        self._loopback_ports = loopback_ports
        self._gateway_v4 = _safe_ipv4(gateway_v4) if gateway_v4 else ""
        self._gateway_v6 = _safe_ipv6(gateway_v6) if gateway_v6 else ""
        self._set_timeout = set_timeout
        self._project_sets = project_allow_sets(live=self.live)
        self._tier_sets = (
            TIER_OVERRIDE,
            TIER_SECURITY_DENY,
            TIER_PROVIDER_ALLOW,
            *self._project_sets,
            SET_BYPASS_WINDOW,
        )

    @property
    def live(self) -> bool:
        """Whether dnsmasq feeds a separate timed pair of allow sets."""
        return bool(self._set_timeout)

    # ── Ruleset generation ─────────────────────────────

    def build_up(self) -> str:
        """Generate the UP (deny-all + ordered tiers) ruleset.

        Applied by the OCI hook into the container's own netns.  Dual-stack.
        Infra ports (DNS, host-loopback proxy, gateway) are accepted in the
        preamble *before* any tier, so the control plane survives the hard-deny
        of link-local space.  See the module docstring for the tier order.
        """
        body = self._join(
            self._preamble_lines(),
            self._host_loopback_reject(),  # t00 the host's own loopback, past its ports
            self._range_reject(HARD_DENY_RANGES, PRIVATE_LOG_PREFIX),  # t00 absolute
            self._match(TIER_OVERRIDE, "accept", ALLOWED_LOG_PREFIX),  # t10 break-glass
            self._match(TIER_SECURITY_DENY, _REJECT, DENIED_LOG_PREFIX),  # t20 deny set
            self._pinned_accept(),  # the project's exact addresses, above RFC1918
            self._range_reject(PRIVATE_RANGES, PRIVATE_LOG_PREFIX),  # t20 RFC1918
            self._match(TIER_PROVIDER_ALLOW, "accept", ALLOWED_LOG_PREFIX),  # t30 provider
            self._project_accept(),  # t40 project
            self._match(SET_BYPASS_WINDOW, "accept", BYPASS_LOG_PREFIX),  # timed window
            self._terminal(),  # terminal deny
        )
        return self._table(self._set_decls(), body, policy="drop")

    def build_down(self, *, disengaged: bool = False) -> str:
        """Generate the DOWN-posture (manual ``shield down``) ruleset.

        Output policy is ``accept``.  Plain DOWN still enforces the hard-deny
        floor — the host's own loopback past its ports included — and the
        security-deny tier (deny set + private ranges), with the t10 override
        kept *above* the deny — a break-glass host must stay reachable in
        every posture that enforces the deny.

        The allow tiers (t10 override, the pinned allow, t30 provider, t40
        project) accept logged ``ALLOWED`` before the catch-all, exactly as UP
        would, so the catch-all's ``DOWN`` line is left for what the UP
        posture would have refused: a new connection accepted *only because
        the shield is down*.  That is what makes a task running DOWN
        harvestable — the reader records each ``DOWN`` line as a promotion
        candidate.  The pinned allow keeps its place above the private
        ranges, so a LAN host the project allows stays reachable in plain
        DOWN.  The timed window has no place here: it only ever widens UP.

        Plain DOWN refuses DNS to any other server than the forwarder, unless
        an allow tier names it: the names a task looks up keep to one path.

        Args:
            disengaged: If True (DISENGAGED), enforce nothing: no hard-deny
                floor, no deny set, no private-range rejects — every
                destination is accepted.  The allow tiers still accept
                ``ALLOWED`` ahead of the ``DOWN`` catch-all, so a ``DOWN``
                line keeps its meaning — and since nothing below them is
                refused, it can name a vault host, IMDS or a LAN address,
                which a harvest tells apart by destination.  The other tier
                sets stay declared (unreferenced) so their contents survive
                the round trip back to ``shield up``.  Private addresses below
                the deny are reachable in the other postures through a t10
                override — a host, or a whole CIDR (logged as a warning);
                DISENGAGED opens everything without one.
        """
        sections = [self._preamble_lines()]
        if disengaged:
            sections.extend(
                (
                    self._match(TIER_OVERRIDE, "accept", ALLOWED_LOG_PREFIX),
                    self._pinned_accept(),
                )
            )
        else:
            sections.extend(
                (
                    self._host_loopback_reject(),
                    self._range_reject(HARD_DENY_RANGES, PRIVATE_LOG_PREFIX),
                    self._match(TIER_OVERRIDE, "accept", ALLOWED_LOG_PREFIX),
                    self._match(TIER_SECURITY_DENY, _REJECT, DENIED_LOG_PREFIX),
                    self._pinned_accept(),
                    self._range_reject(PRIVATE_RANGES, PRIVATE_LOG_PREFIX),
                )
            )
        sections.extend(
            (
                self._match(TIER_PROVIDER_ALLOW, "accept", ALLOWED_LOG_PREFIX),
                self._project_accept(),
                *(() if disengaged else (self._foreign_dns_reject(),)),
                self._down_catch_all(),
            )
        )
        return self._table(self._set_decls(), self._join(*sections), policy="accept")

    @staticmethod
    def build_quarantine() -> str:
        """Generate the quarantine-mode (total blackout) ruleset.

        Drops all traffic except loopback and established connections.
        No DNS, no allowlists, no gateway ports.  All dropped packets
        are tagged for the audit log.
        """
        blocked_log = f'        log group {NFLOG_GROUP} prefix "{BLOCKED_LOG_PREFIX}: " drop'
        return textwrap.dedent(f"""\
            table {NFT_TABLE} {{
                chain output {{
                    type filter hook output priority filter; policy drop;
                    oifname "lo" accept
                    ct state established,related accept
            {blocked_log}
                }}

                chain input {{
                    type filter hook input priority filter; policy drop;
                    iifname "lo" accept
                    ct state established,related accept
                    drop
                }}
            }}
        """)

    # ── Verification ───────────────────────────────────

    def _expected_builder(self, nft_output: str, *, exact: bool) -> "RulesetBuilder":
        """On read-back, infer the t40 layout from the table, not the status poll's config.

        Only the split matters to rule order, not how long dnsmasq keeps an answer.
        """
        if exact or self.live == has_project_seeds(nft_output):
            return self
        return RulesetBuilder(
            dns=self._dns,
            loopback_ports=self._loopback_ports,
            gateway_v4=self._gateway_v4,
            gateway_v6=self._gateway_v6,
            set_timeout="" if self.live else NFT_SET_TIMEOUT_DNSMASQ,
        )

    def verify_up(self, nft_output: str, *, exact: bool = True) -> list[str]:
        """Check applied UP ruleset invariants.  Returns errors (empty = OK).

        Expects output from ``nft list table inet terok_shield`` (scoped to the
        managed table), not ``nft list ruleset``.  Verifies the table header,
        the policy of each chain, the reject type, every tier set, the
        terminal deny-all rule, both range-reject floors and — for a builder
        that knows the slirp4netns gateway — the host-loopback reject above
        t10.  The rules themselves must be the ones this builder generates, in
        its order; ``exact=False`` allows what another builder's table may hold,
        for reading back a running container's (details at ``_verify_rules``).
        It also checks that the timed window, if open, is timed: a window
        element with no timeout is a permanent allow-all below the deny tiers,
        so a ruleset carrying one is not the UP posture, whatever else it holds.

        The pinned-allow sets and their accepts are left unchecked on purpose,
        here and in [`verify_down`][terok_shield.nft.rules.RulesetBuilder.verify_down]:
        they only ever open, and a table applied before they existed is still
        the posture it was applied as.
        """
        errors: list[str] = []
        if f"table {NFT_TABLE}" not in nft_output:
            errors.append(f"managed table '{NFT_TABLE}' not found in output")
        if _read_chain(nft_output, "output").policy != "drop":
            errors.append("policy is not drop")
        if _read_chain(nft_output, "input").policy != "drop":
            errors.append("input policy is not drop")
        expected = self._expected_builder(nft_output, exact=exact)
        errors.extend(expected._verify_common(nft_output))
        errors.extend(self._verify_rules(nft_output, expected.build_up(), exact=exact))
        # Terminal deny-all: a standalone log+reject with the BLOCKED prefix
        # (no daddr selector, unlike the tier rules).  Require the ``reject``
        # verdict on the same rule so a regression to a silent ``drop`` fails
        # verification instead of passing on the log line alone.
        if not re.search(
            rf'^\s*log\s+.*prefix\s+"{re.escape(BLOCKED_LOG_PREFIX)}.*\breject\b',
            nft_output,
            re.MULTILINE,
        ):
            errors.append("terminal reject-all rule missing")
        errors.extend(self._verify_ranges(nft_output, self._gateways(), "Host-loopback"))
        errors.extend(self._verify_ranges(nft_output, HARD_DENY_RANGES, "Hard-deny"))
        errors.extend(self._verify_ranges(nft_output, _private_floor(exact), "Private-range"))
        if _window_never_expires(nft_output):
            errors.append("bypass window holds an element with no timeout (a permanent allow-all)")
        return errors

    def verify_down(
        self, nft_output: str, *, disengaged: bool = False, exact: bool = True
    ) -> list[str]:
        """Check applied DOWN-posture ruleset invariants.  Returns errors (empty = OK).

        Verifies the table header, ``policy accept`` on output / ``drop`` on
        input, both chains, every tier set, the DOWN nflog prefix, and the
        rules as [`verify_up`][terok_shield.nft.rules.RulesetBuilder.verify_up]
        does, *exact* included.
        Plain DOWN must carry both range-reject floors, and the host-loopback
        reject when the builder knows the slirp4netns gateway; DISENGAGED
        must carry neither floor, nor the deny-set and DNS rejects — a partially applied
        ruleset that keeps any reject must not pass as DISENGAGED.

        The ``ALLOWED`` accepts ahead of the catch-all are left unchecked on
        purpose: they decide what the audit trail records, not what the
        posture enforces, and a DOWN table applied before they existed is
        still the DOWN posture — [`shield_state`][terok_shield.hooks.mode.HookMode.shield_state]
        must keep naming it so rather than report an error.
        """
        errors: list[str] = []
        if f"table {NFT_TABLE}" not in nft_output:
            errors.append(f"managed table '{NFT_TABLE}' not found in output")
        if _read_chain(nft_output, "output").policy != "accept":
            errors.append("output policy is not accept")
        if _read_chain(nft_output, "input").policy != "drop":
            errors.append("input policy is not drop")
        expected = self._expected_builder(nft_output, exact=exact)
        errors.extend(expected._verify_common(nft_output, expect_reject=not disengaged))
        generated = expected.build_down(disengaged=disengaged)
        errors.extend(self._verify_rules(nft_output, generated, exact=exact))
        if DOWN_LOG_PREFIX not in nft_output:
            errors.append("down nflog prefix missing")
        if disengaged:
            for nets, label in (
                (HARD_DENY_RANGES, "Hard-deny"),
                (PRIVATE_RANGES, "Private-range"),
            ):
                errors.extend(self._verify_ranges_absent(nft_output, nets, label))
            if re.search(rf"@{TIER_SECURITY_DENY}_v[46]\b.*\breject\b", nft_output):
                errors.append("deny-set reject rule present in DISENGAGED ruleset")
            errors.extend(
                f"DNS reject rule present in DISENGAGED ruleset: {rule}"
                for rule in _read_chain(nft_output, "output").rules
                if rule.refuses and rule.match in _FOREIGN_DNS
            )
        else:
            errors.extend(self._verify_ranges(nft_output, self._gateways(), "Host-loopback"))
            errors.extend(self._verify_ranges(nft_output, HARD_DENY_RANGES, "Hard-deny"))
            errors.extend(self._verify_ranges(nft_output, _private_floor(exact), "Private-range"))
        return errors

    @staticmethod
    def verify_quarantine(nft_output: str) -> list[str]:
        """Check applied quarantine ruleset invariants.  Returns errors (empty = OK).

        Verifies the table header, both chains with ``policy drop``, the blocked
        log prefix, and that no allow sets exist (total blackout).
        """
        errors: list[str] = []
        if f"table {NFT_TABLE}" not in nft_output:
            errors.append(f"managed table '{NFT_TABLE}' not found in output")
        if "policy drop" not in nft_output:
            errors.append("policy is not drop")
        for chain in ("output", "input"):
            if f"chain {chain}" not in nft_output:
                errors.append(f"{chain} chain missing")
        if BLOCKED_LOG_PREFIX not in nft_output:
            errors.append("blocked nflog prefix missing")
        for base in (TIER_PROVIDER_ALLOW, TIER_PROJECT_ALLOW, TIER_PROJECT_SEED):
            for fam in ("v4", "v6"):
                sname = f"{base}_{fam}"
                if sname in nft_output:
                    errors.append(f"{sname} set present in quarantine mode")
        return errors

    # ── Set operations (instance) ──────────────────────

    def add_elements_dual(self, ips: list[str]) -> str:
        """Seed tier 40 from policy, never from dnsmasq's expiring answers."""
        seed, *_ = self._project_sets
        return add_elements_dual(seed, ips)

    # ── Private helpers ────────────────────────────────

    @staticmethod
    def _join(*sections: str) -> str:
        """Join non-empty rule sections with newlines."""
        return "\n".join(s for s in sections if s)

    @staticmethod
    def _table(set_decls: str, output_body: str, *, policy: str) -> str:
        """Wrap set declarations and an output-chain body into the managed table."""
        return (
            f"table {NFT_TABLE} {{\n"
            f"{set_decls}\n\n"
            f"    chain output {{\n"
            f"        type filter hook output priority filter; policy {policy};\n"
            f"{output_body}\n"
            f"    }}\n\n"
            f"{_INPUT_CHAIN}\n"
            f"}}\n"
        )

    def _set_decls(self) -> str:
        """Declare every tier set and the pinned-allow sets (dual-stack), with the right flags each.

        A pinned port set holds address·port pairs: single addresses, so no
        ``interval`` flag.
        """
        lines: list[str] = []
        for base in (*self._tier_sets, SET_PINNED_ALLOW):
            timeout = self._set_timeout if base == TIER_PROJECT_ALLOW else ""
            timed = base in _TIMED_SETS
            lines.append(f"    {self._decl(f'{base}_v4', 'ipv4_addr', timeout, timed=timed)}")
            lines.append(f"    {self._decl(f'{base}_v6', 'ipv6_addr', timeout, timed=timed)}")
        lines += (
            f"    set {SET_PINNED_PORT_ALLOW}_{fam} {{ type {family} . inet_service; }}"
            for fam, family in (("v4", "ipv4_addr"), ("v6", "ipv6_addr"))
        )
        return "\n".join(lines)

    @staticmethod
    def _decl(name: str, family: str, set_timeout: str = "", *, timed: bool = False) -> str:
        """Generate one nft set declaration.

        Args:
            set_timeout: a default element timeout (live tier) — adds the
                ``timeout`` flag *and* a default.
            timed: declare the ``timeout`` flag with no default, so elements
                carry their own timeout (the bypass window, the t10 override).
        """
        if set_timeout:
            return (
                f"set {name} {{ type {family}; flags interval, timeout; timeout {set_timeout}; }}"
            )
        if timed:
            return f"set {name} {{ type {family}; flags interval, timeout; }}"
        return f"set {name} {{ type {family}; flags interval; }}"

    def _preamble_lines(self) -> str:
        """Validate inputs and build the always-accept preamble (DNS + infra ports)."""
        dns = safe_ip(self._dns)
        if self._set_timeout:
            _safe_timeout(self._set_timeout)
        for p in self._loopback_ports:
            _safe_port(p)
        dns_af = "ip" if _is_v4(dns) else "ip6"
        lines = [
            '        oifname "lo" accept',
            "        ct state established,related accept",
            f"        udp dport 53 {dns_af} daddr {dns} accept",
            f"        tcp dport 53 {dns_af} daddr {dns} accept",
        ]
        gw = self._gateway_port_rules(self._loopback_ports, self._gateway_v4, self._gateway_v6)
        if gw:
            lines.append(gw)
        lp = self._loopback_port_rules(self._loopback_ports)
        if lp:
            lines.append(lp)
        return "\n".join(lines)

    @staticmethod
    def _match(base: str, verdict: str, prefix: str = "", *, selector: str = "daddr") -> str:
        """Emit the dual-stack set-match rules for tier *base* (``@base_v4``/``_v6``).

        *verdict* is ``accept`` or the reject expression.  A *prefix* adds an
        NFLOG audit tag (only new connections reach these rules, since
        ``established,related`` is accepted in the preamble).  *selector* is
        what the rule looks up in the set: the destination address, or a
        concatenation that starts with it.
        """
        log = f'log group {NFLOG_GROUP} prefix "{prefix}: " counter ' if prefix else ""
        return (
            f"        ip {selector} @{base}_v4 {log}{verdict}\n"
            f"        ip6 {selector} @{base}_v6 {log}{verdict}"
        )

    @classmethod
    def _pinned_accept(cls) -> str:
        """Emit the pinned-allow accepts: exact addresses, then address·port pairs.

        A pair rule names its transport, because only a transport header
        carries a port: one rule each for TCP and UDP.
        """
        return "\n".join(
            (
                cls._match(SET_PINNED_ALLOW, "accept", ALLOWED_LOG_PREFIX),
                *(
                    cls._match(
                        SET_PINNED_PORT_ALLOW,
                        "accept",
                        ALLOWED_LOG_PREFIX,
                        selector=f"daddr . {transport} dport",
                    )
                    for transport in _PORT_TRANSPORTS
                ),
            )
        )

    def _project_accept(self) -> str:
        """Both kinds of project allow sit below the deny set and the private ranges."""
        return self._join(
            *(self._match(base, "accept", ALLOWED_LOG_PREFIX) for base in self._project_sets)
        )

    def _gateways(self) -> tuple[str, ...]:
        """The slirp4netns gateway addresses this builder bakes in, validated; none under pasta."""
        return tuple(safe_ip(gw) for gw in (self._gateway_v4, self._gateway_v6) if gw)

    def _host_loopback_reject(self) -> str:
        """Refuse the slirp4netns gateway — the host's own loopback — past the ports the preamble opens.

        slirp4netns, launched with ``allow_host_loopback``, forwards its
        gateway to the host's ``127.0.0.1``, so the gateway is every port the
        host listens on locally.  The preamble accepts the supervisor's ports
        and each ``+localhost:PORT`` grant there, one port at a time; this
        rule refuses the rest, in t00, above the t10 override.  The gateway
        lies in a private range, whose reject sits below t10, so without it a
        t10 element taking the gateway in — a break-glass name rebound onto
        it, a range around it — would open the host whole, whichever path
        seeded the element.  pasta's host-loopback map needs no rule of its
        own: it lies inside the link-local floor, already above t10.
        """
        return self._range_reject(self._gateways(), PRIVATE_LOG_PREFIX)

    @staticmethod
    def _range_reject(nets: tuple[str, ...], prefix: str) -> str:
        """Emit reject rules for a tuple of static CIDR ranges (auto v4/v6)."""
        return "\n".join(
            f"        {'ip' if _is_v4(net) else 'ip6'} daddr {net} "
            f'log group {NFLOG_GROUP} prefix "{prefix}: " {_REJECT}'
            for net in nets
        )

    @staticmethod
    def _terminal() -> str:
        """Emit the terminal default-deny rule with NFLOG audit (BLOCKED prefix)."""
        return f'        log group {NFLOG_GROUP} prefix "{BLOCKED_LOG_PREFIX}: " counter {_REJECT}'

    @classmethod
    def _foreign_dns_reject(cls) -> str:
        """Emit UP's terminal reject for the DNS ports alone, plain and encrypted."""
        return "\n".join(f"        {match} {cls._terminal().lstrip()}" for match in _FOREIGN_DNS)

    @staticmethod
    def _down_catch_all() -> str:
        """Emit the DOWN postures' catch-all: log what no allow tier took (DOWN prefix).

        No verdict of its own — the output policy accepts what reaches it.
        """
        return f'        ct state new log group {NFLOG_GROUP} prefix "{DOWN_LOG_PREFIX}: " counter'

    def _verify_common(self, nft_output: str, *, expect_reject: bool = True) -> list[str]:
        """Check the chains, every tier set, and (when *expect_reject*) the reject type."""
        errors: list[str] = []
        for chain in ("output", "input"):
            if f"chain {chain}" not in nft_output:
                errors.append(f"{chain} chain missing")
        if expect_reject and "admin-prohibited" not in nft_output:
            errors.append("reject type missing")
        for base in self._tier_sets:
            for fam in ("v4", "v6"):
                if f"set {base}_{fam} {{" not in nft_output:
                    errors.append(f"{base}_{fam} set missing")
        return errors

    @staticmethod
    def _verify_rules(nft_output: str, generated: str, *, exact: bool) -> list[str]:
        """Check that each live chain holds *generated*'s rules, in *generated*'s order.

        Order is authority here, so a rule counts only in its place: an accept
        moved above a deny tier is an error, like one nobody generated.  A
        reject that is gone, or no longer where it was, is one too.  A missing
        accept is not: without it the table only refuses more.

        *exact* is for a table this very builder just applied.  Without it the
        table may be another builder's — a running container's, read back by a
        status poll that knows neither its ports nor its gateway, and applied
        by an earlier release perhaps.  Then a reject the builder does not know
        passes, since it only tightens, and so does an accept of the control
        plane ahead of every reject; a reject that joined the generated ones
        in a later release may be absent.
        """
        errors: list[str] = []
        for name in ("output", "input"):
            pending = list(_read_chain(generated, name).rules)
            live = _read_chain(nft_output, name).rules
            missing: list[_Rule] = []
            guarded = False
            for rule in live:
                if rule in pending:
                    place = pending.index(rule)
                    missing += pending[:place]
                    del pending[: place + 1]
                elif exact or not (rule.refuses or (not guarded and rule.opens_control_plane)):
                    errors.append(f"{name} chain: unexpected or misplaced rule: {rule}")
                guarded = guarded or rule.refuses
            errors.extend(
                f"{name} chain: reject missing or misplaced: {rule}"
                for rule in (*missing, *pending)
                if rule.refuses and (exact or not rule.joined_later or rule in live)
            )
        return errors

    @staticmethod
    def _verify_ranges(nft_output: str, nets: tuple[str, ...], label: str) -> list[str]:
        """Check each range has a reject rule (matches rule context, not bare CIDR)."""
        errors: list[str] = []
        for net in nets:
            selector = "ip" if _is_v4(net) else "ip6"
            if not re.search(rf"{selector} daddr {re.escape(net)}.*reject", nft_output):
                errors.append(f"{label} reject rule for {net} missing")
        return errors

    @staticmethod
    def _verify_ranges_absent(nft_output: str, nets: tuple[str, ...], label: str) -> list[str]:
        """Check no range carries a reject rule — the DISENGAGED invariant."""
        errors: list[str] = []
        for net in nets:
            selector = "ip" if _is_v4(net) else "ip6"
            if re.search(rf"{selector} daddr {re.escape(net)}.*reject", nft_output):
                errors.append(f"{label} reject rule for {net} present in DISENGAGED ruleset")
        return errors

    @staticmethod
    def _loopback_port_rules(ports: tuple[int, ...]) -> str:
        """Accept rules for host-loopback-proxy ports (via the pasta map address).

        Traffic to ``PASTA_HOST_LOOPBACK_MAP`` (169.254.1.2) is translated by
        pasta to ``127.0.0.1`` on the host.  Emitted in the preamble, before the
        hard-deny of link-local space, so the broker/signer/gate stay reachable.
        """
        return "\n".join(
            f"        tcp dport {p} ip daddr {PASTA_HOST_LOOPBACK_MAP} accept" for p in ports
        )

    @staticmethod
    def _gateway_port_rules(
        ports: tuple[int, ...], gateway_v4: str = "", gateway_v6: str = ""
    ) -> str:
        """Accept rules for gateway (slirp4netns) host-service ports.

        Literal gateway IPs baked in at generation time; emitted in the preamble,
        ahead of the host-loopback and private-range rejects, so these ports —
        and only these — reach the gateway.
        """
        if not ports or not (gateway_v4 or gateway_v6):
            return ""
        lines: list[str] = []
        for p in ports:
            if gateway_v4:
                lines.append(f"        tcp dport {p} ip daddr {safe_ip(gateway_v4)} accept")
            if gateway_v6:
                lines.append(f"        tcp dport {p} ip6 daddr {safe_ip(gateway_v6)} accept")
        return "\n".join(lines)


# ── Set operations ──────────────────────────────────────


def project_allow_sets(*, live: bool) -> tuple[str, ...]:
    """The policy set first, then the learned set if dnsmasq feeds one.

    dnsmasq always writes to ``t40_project_allow``.  On the live tier a DNS
    answer could thus reset a policy address to the set's default timeout.
    Give the policy its own untimed set there, keeping even a dnsmasq
    launched before the split writing only to the timed set.
    """
    return (TIER_PROJECT_SEED, TIER_PROJECT_ALLOW) if live else (TIER_PROJECT_ALLOW,)


def add_learned_elements_dual(ips: list[str]) -> str:
    """Restore dnsmasq's answers with the default timeout of the learned sets."""
    return add_elements_dual(TIER_PROJECT_ALLOW, ips)


def add_deny_elements_dual(ips: list[str]) -> str:
    """Add IPs to the tier-20 security-deny sets, split by address family."""
    return add_elements_dual(TIER_SECURITY_DENY, ips)


def add_override_elements_dual(ips: list[str], *, timeouts: Mapping[str, int] | None = None) -> str:
    """Add IPs to the tier-10 override (break-glass) sets, split by address family.

    *timeouts* gives an element the whole seconds its override has left, so
    the kernel drops it on its expiry with nothing in userspace keeping time
    — the way the bypass window closes.  An address absent from *timeouts*
    is added without one: an override that never expires.
    """
    return add_elements_dual(TIER_OVERRIDE, ips, timeouts=timeouts)


def add_pinned_elements_dual(pins: Iterable[tuple[str, int | None]]) -> str:
    """Seed the pinned-allow sets from *pins*: ``(address, port)``, the port ``None`` for every port.

    An address without a port — an IP or a CIDR — goes into the address sets.
    Those are interval sets, and nft refuses a transaction in which two
    elements overlap, so the addresses are collapsed first: a subnet stands
    for every address and subnet inside it.  An address with a port goes into
    the port sets as one address·port pair.

    Raises:
        ValueError: For text that is no IP or CIDR, a port outside 1..65535,
            and a CIDR with a port — a pair holds one address.
    """
    pins = list(pins)
    whole = _collapsed(address for address, port in pins if port is None)
    pairs = list(
        dict.fromkeys(
            (_safe_address(address), _safe_port(port)) for address, port in pins if port is not None
        )
    )
    commands = [add_elements_dual(SET_PINNED_ALLOW, whole)]
    for fam, wanted in (("v4", True), ("v6", False)):
        elements = [f"{ip} . {port}" for ip, port in pairs if _is_v4(ip) is wanted]
        if elements:
            commands.append(
                f"add element {NFT_TABLE} {SET_PINNED_PORT_ALLOW}_{fam} {{ {', '.join(elements)} }}\n"
            )
    return "".join(commands)


def flush_sets(base: str) -> str:
    """Empty both sets of *base* — the head of a reseed that swaps the whole tier at once.

    Sent in one transaction with the new elements, a flush never leaves the
    sets empty in between: an address that stays keeps its verdict all the
    way through.  A re-added override takes its new timeout even on a kernel
    that keeps an existing element's timeout on a plain add.
    """
    base = _safe_ident(base)
    return f"flush set {NFT_TABLE} {base}_v4\nflush set {NFT_TABLE} {base}_v6\n"


def flush_pinned_sets() -> str:
    """Empty the four pinned-allow sets — the head of a reseed that swaps the pinned allow at once.

    Sent in one transaction with the new elements, a flush never leaves the
    sets empty in between: an address that stays pinned is accepted all the
    way through.
    """
    return "".join(
        f"flush set {NFT_TABLE} {base}_{fam}\n"
        for base in (SET_PINNED_ALLOW, SET_PINNED_PORT_ALLOW)
        for fam in ("v4", "v6")
    )


def arm_bypass_window(timeout: str) -> str:
    """Open the timed allow-all window.

    Adds ``0.0.0.0/0`` / ``::/0`` to the ``bypass_window`` sets with a kernel
    ``timeout`` so the window closes itself when the element expires — no
    userspace timer, fail-closed (any disruption only closes it sooner).

    The sets are flushed first, in the same transaction: a re-arm then always
    replaces the countdown, even on a kernel that keeps an existing element's
    timeout on a plain add — so ``bypass --for 1m`` while a two-hour window is
    open shortens it, as it says.

    Raises:
        ValueError: When *timeout* is not an nft timeout, or is zero — nft
            sends ``timeout 0s`` as no timeout at all, and an element
            without one never leaves this set: a permanent allow-all
            window no countdown reports.
    """
    _safe_window_timeout(timeout)
    return disarm_bypass_window() + (
        f"add element {NFT_TABLE} {SET_BYPASS_WINDOW}_v4 {{ 0.0.0.0/0 timeout {timeout} }}\n"
        f"add element {NFT_TABLE} {SET_BYPASS_WINDOW}_v6 {{ ::/0 timeout {timeout} }}\n"
    )


def disarm_bypass_window() -> str:
    """Close the timed allow-all window immediately by flushing both sets."""
    return (
        f"flush set {NFT_TABLE} {SET_BYPASS_WINDOW}_v4\n"
        f"flush set {NFT_TABLE} {SET_BYPASS_WINDOW}_v6\n"
    )


def parse_window_expiry(nft_output: str) -> int | None:
    """Whole seconds left on the timed allow-all window, read from an ``nft -T`` table listing.

    Reads only the ``set bypass_window_v4 { … }`` block: the listing carries
    every tier set ahead of the window, and on the live tier the t40 set's
    learned addresses print countdowns of their own, so the first
    ``expires`` in the listing is rarely the window's.  ``-T`` prints the
    countdown in whole seconds (``expires 299s``) — seconds are the smallest
    unit the shield reports — and that is the only form read.  A plain
    listing's compound countdown (``4m59s693ms``) is not mistaken for
    seconds, ``512ms`` least of all: it reads as no countdown, which is why
    the posture listing always carries ``-T``.

    Returns ``None`` when the set holds no element, or the listing has no
    window set at all: the kernel clock is the window's only record, so an
    empty set means closed rather than unknown.  An element with no timeout
    at all — a permanent allow-all, which the shield never adds — has no
    countdown either; [`verify_up`][terok_shield.nft.rules.RulesetBuilder.verify_up]
    refuses a listing that holds one, so it never reads as UP with the
    window closed.
    """
    match = _EXPIRES_RE.search(_set_block(nft_output, f"{SET_BYPASS_WINDOW}_v4"))
    return None if match is None else int(match.group(1))


def _private_floor(exact: bool) -> tuple[str, ...]:
    """The private ranges a table must refuse: all of them, or those every release refused."""
    return tuple(net for net in PRIVATE_RANGES if exact or net not in PRIVATE_RANGES_ADDED)


# What nft prints around a rule's match and verdict, none of it deciding a
# packet: the counter, and the log statement, whose attributes nft versions
# print in different orders.
_COUNTER_RE = re.compile(r"\bcounter(?: packets \d+ bytes \d+)?")
_LOG_RE = re.compile(r'\blog(?: (?:group \d+|prefix "[^"]*"))+')
_VERDICT_RE = re.compile(
    r"(?:^|\s)(accept|drop|reject)(?: with icmpx (?:type )?admin-prohibited)?$"
)
_CT_STATE_RE = re.compile(r"\bct state (\S+)")
_CHAIN_HEAD_RE = re.compile(r"type filter hook (\w+) priority [^;]+; policy (\w+);")
_CONTROL_PLANE_RE = re.compile(r"(?:tcp|udp) dport (\d+) ip6? daddr (\S+)")
_DNS_PORT = "53"
_DNS_OVER_TLS_PORT = "853"  # DNS over QUIC too
_FOREIGN_DNS = tuple(
    f"{proto} dport {port}" for port in (_DNS_PORT, _DNS_OVER_TLS_PORT) for proto in ("udp", "tcp")
)
"""The matches of the DOWN posture's DNS reject; the preamble has accepted the forwarder by then."""


class _Rule(NamedTuple):
    """What a chain rule does — its match and its verdict — however nft prints it."""

    match: str
    verdict: str

    def __str__(self) -> str:
        """The rule as an operator would look for it in a listing."""
        return " ".join(filter(None, self)) or "(empty)"

    @classmethod
    def parse(cls, line: str) -> "_Rule":
        """Read one listed rule, dropping what does not decide a packet."""
        text = " ".join(_LOG_RE.sub("", _COUNTER_RE.sub("", line)).split())
        text = _CT_STATE_RE.sub(lambda m: f"ct state {','.join(sorted(m[1].split(',')))}", text)
        verdict = _VERDICT_RE.search(text)
        if verdict is None:
            return cls(text, "")
        return cls(text[: verdict.start()].strip(), verdict[1])

    @property
    def refuses(self) -> bool:
        """Whether a packet the rule matches goes no further."""
        return self.verdict in ("reject", "drop")

    @property
    def opens_control_plane(self) -> bool:
        """Whether the rule accepts what a preamble does: DNS, or one port of a host-side address."""
        found = _CONTROL_PLANE_RE.fullmatch(self.match)
        if found is None or self.verdict != "accept":
            return False
        port, address = found.groups()
        try:
            target = ipaddress.ip_network(address)
        except ValueError:
            return False
        return target.num_addresses == 1 and (port == _DNS_PORT or not target.is_global)

    @property
    def joined_later(self) -> bool:
        """Whether a table that an earlier release applied may lack the rule."""
        return self.match in _FOREIGN_DNS or any(
            self.match == f"{'ip' if _is_v4(net) else 'ip6'} daddr {net}"
            for net in PRIVATE_RANGES_ADDED
        )


class _Chain(NamedTuple):
    """A base chain as a listing shows it: its policy and its rules, in order."""

    policy: str = ""
    rules: tuple[_Rule, ...] = ()


def _read_chain(nft_output: str, name: str) -> _Chain:
    """Read base chain *name* from a table listing.

    A chain that is absent, or not attached to the hook it is named for, reads
    as one with no policy: it decides nothing.
    """
    lines = iter([line.strip() for line in nft_output.splitlines()])
    if f"chain {name} {{" not in lines:  # leaves the iterator just past the header
        return _Chain()
    head = _CHAIN_HEAD_RE.fullmatch(next(lines, ""))
    policy = head[2] if head is not None and head[1] == name else ""
    rules: list[_Rule] = []
    for line in lines:
        if line == "}":
            break
        if line:
            rules.append(_Rule.parse(line))
    return _Chain(policy, tuple(rules))


def _window_never_expires(nft_output: str) -> bool:
    """Whether either window set in a table listing holds an element with no timeout.

    Such an element is a *permanent* allow-all: nft keeps it until something
    deletes it, and it prints with no ``expires`` for
    [`parse_window_expiry`][terok_shield.nft.rules.parse_window_expiry] to
    read, so the countdown would report the window closed.  The shield never
    adds one — a window always carries a non-zero timeout — so finding one
    means the ruleset was changed from outside, or broken.
    """
    for family in ("v4", "v6"):
        block = _ELEMENTS_BLOCK_RE.search(_set_block(nft_output, f"{SET_BYPASS_WINDOW}_{family}"))
        if block is None:
            continue
        atoms = (atom.split() for atom in block.group(1).split(","))
        if any(tokens and "timeout" not in tokens for tokens in atoms):
            return True
    return False


def _set_block(nft_output: str, set_name: str) -> str:
    """The body of ``set <set_name> { … }`` in a table listing, or ``""`` when it is absent.

    The block ends at the first line holding nothing but the closing brace;
    an ``elements = { … }`` list never does — its brace closes the line of
    its last element.
    """
    lines = iter(nft_output.splitlines())
    header = f"set {set_name} {{"
    if not any(line.strip() == header for line in lines):
        return ""
    body: list[str] = []
    for line in lines:
        if line.strip() == "}":
            break
        body.append(line)
    return "\n".join(body)


def has_project_seeds(nft_output: str) -> bool:
    """Whether the table keeps both families' policy seeds apart from learned addresses."""
    return all(f"set {TIER_PROJECT_SEED}_{fam} {{" in nft_output for fam in ("v4", "v6"))


def learned_addresses(nft_output: str) -> list[str]:
    """The addresses dnsmasq learned, from an nft table listing.

    A table without separate seeds holds policy addresses in the same
    sets.  Never carry them across a rebuild as learned addresses.  Skip
    malformed atoms and subnets: dnsmasq learns single addresses only.
    A restore grants the set's default timeout afresh.
    """
    if not has_project_seeds(nft_output):
        return []
    addresses = []
    for fam, validate in (("v4", _safe_ipv4), ("v6", _safe_ipv6)):
        block = _ELEMENTS_BLOCK_RE.search(_set_block(nft_output, f"{TIER_PROJECT_ALLOW}_{fam}"))
        if block is None:
            continue
        for atom in block.group(1).split(","):
            tokens = atom.split()
            if not tokens or "%" in tokens[0]:  # DNS answers carry no IPv6 zone identifier.
                continue
            try:
                addresses.append(validate(tokens[0]))
            except ValueError:
                continue
    return addresses


def add_elements(
    set_name: str,
    ips: list[str],
    table: str = NFT_TABLE,
    *,
    timeouts: Mapping[str, int] | None = None,
) -> str:
    """Generate an nft command to add validated IPs to a set.

    An address inside a range that is added too is left out: these are
    interval sets, and nft refuses a transaction in which two elements
    overlap.

    Both ``set_name`` and ``table`` are validated against injection.
    Returns empty string if no valid IPs.

    Args:
        timeouts: per-address kernel timeouts in whole seconds (keys in any
            notation ``safe_ip`` accepts); each is validated before it is
            written, and ``0`` is refused — nft sends ``timeout 0s`` as no
            timeout at all, the opposite of an element about to run out.
    """
    set_name = _safe_ident(set_name)
    table = " ".join(_safe_ident(part) for part in table.split())
    valid = _outermost(safe_ip(ip) for ip in ips if _try_validate(ip))
    if not valid:
        return ""
    timed = {safe_ip(ip): _safe_seconds(seconds) for ip, seconds in (timeouts or {}).items()}
    elements = ", ".join(f"{ip} timeout {timed[ip]}s" if ip in timed else ip for ip in valid)
    return f"add element {table} {set_name} {{ {elements} }}\n"


def add_elements_dual(
    base: str, ips: list[str], *, timeouts: Mapping[str, int] | None = None
) -> str:
    """Add *ips* to the ``base_v4`` / ``base_v6`` sets, split by address family."""
    return "".join(
        add_elements(f"{base}_{fam}", group, timeouts=timeouts)
        for fam, group in zip(("v4", "v6"), _split_family(ips), strict=True)
    )


def _split_family(ips: list[str]) -> tuple[list[str], list[str]]:
    """Partition validated IPs into ``(ipv4, ipv6)``; invalid entries are dropped."""
    v4: list[str] = []
    v6: list[str] = []
    for ip in ips:
        try:
            sanitized = safe_ip(ip)
        except ValueError:
            continue
        (v4 if _is_v4(sanitized) else v6).append(sanitized)
    return v4, v6


# ── Validation ──────────────────────────────────────────


def safe_ip(value: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address or CIDR notation.

    Prevents nft command injection by ensuring the value is a valid IP address
    or network.  Returns the canonical string form so comparisons across state
    files are reliable regardless of input notation: a network of one address
    reads as that address, the way nft lists it.

    Raises ValueError on invalid input, and on an IPv6 zone (``%eth0``), which
    no nft set takes.
    """
    v = value.strip()
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError as e:
        raise ValueError(f"Invalid IP/CIDR: {v!r}") from e
    if "%" in v:
        raise ValueError(f"Invalid IP/CIDR: {v!r}")
    return str(net.network_address if net.num_addresses == 1 else net)


def _safe_address(value: str) -> str:
    """Validate *value* as one IPv4 or IPv6 address and return its canonical text.

    Raises:
        ValueError: For a CIDR, like any other text that is no single address.
    """
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as e:
        raise ValueError(f"Invalid IP address: {value!r}") from e


def _collapsed(ips: Iterable[str]) -> list[str]:
    """*ips* as the fewest networks that cover them, IPv4 first: no two of them overlap.

    A network of one address is written as the bare address.

    Raises:
        ValueError: For text that is no IP or CIDR.
    """
    nets = [ipaddress.ip_network(safe_ip(ip), strict=False) for ip in ips]
    collapsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        *ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv4Network)),
        *ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv6Network)),
    ]
    return [str(net.network_address if net.num_addresses == 1 else net) for net in collapsed]


def _outermost(ips: Iterable[str]) -> list[str]:
    """*ips* without those that lie inside another one, in their own order.

    Neighbours stay apart, where ``_collapsed`` joins them, so a running set
    lists each address the way the policy does.  Two networks nest or do not
    touch.  So in address order, wider ones first, a network lies inside an
    earlier one exactly when it does not reach past them all.
    """
    nets = {ip: ipaddress.ip_network(ip) for ip in ips}
    kept: set[str] = set()
    reached = (0, 0)
    for ip in sorted(
        nets, key=lambda ip: (nets[ip].version, int(nets[ip].network_address), nets[ip].prefixlen)
    ):
        end = (nets[ip].version, int(nets[ip].broadcast_address))
        if end > reached:
            reached = end
            kept.add(ip)
    return [ip for ip in nets if ip in kept]


def _safe_ipv4(value: str) -> str:
    """Validate *value* as an IPv4 address.  Raises ValueError if IPv6 or invalid."""
    addr = ipaddress.ip_address(value.strip())
    if addr.version != 4:
        raise ValueError(f"Expected IPv4, got IPv6: {value!r}")
    return str(addr)


def _safe_ipv6(value: str) -> str:
    """Validate *value* as an IPv6 address.  Raises ValueError if IPv4 or invalid."""
    addr = ipaddress.ip_address(value.strip())
    if addr.version != 6:
        raise ValueError(f"Expected IPv6, got IPv4: {value!r}")
    return str(addr)


def _safe_port(port: int) -> int:
    """Validate a port number.  Raises ValueError for out-of-range or non-int."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Port must be an integer, got {type(port).__name__}")
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range: {port}")
    return port


def _is_v4(value: str) -> bool:
    """Return True if a validated IP string is IPv4."""
    try:
        if "/" in value:
            return isinstance(ipaddress.ip_network(value, strict=False), ipaddress.IPv4Network)
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _try_validate(ip: str) -> bool:
    """Return True if ip is a valid IP address/CIDR, False otherwise."""
    try:
        safe_ip(ip)
        return True
    except ValueError:
        return False


def _safe_timeout(value: str) -> str:
    """Validate an nft timeout value (e.g. ``30m``, ``1h``, ``60s``).

    Raises ValueError on invalid input.  Prevents injection via timeout strings
    in nft set declarations and element commands.
    """
    if not _SAFE_TIMEOUT_RE.fullmatch(value):
        raise ValueError(f"Invalid nft timeout: {value!r} (expected e.g. '30m', '1h', '60s')")
    return value


def _safe_window_timeout(value: str) -> str:
    """Validate a bypass-window duration: an nft timeout of at least one unit.

    Raises:
        ValueError: For anything ``_safe_timeout`` refuses, and for a zero
            count — nft sends ``timeout 0s`` as no timeout at all, so a
            zero-length window would be a permanent one.
    """
    _safe_timeout(value)
    if int(value[:-1]) == 0:
        raise ValueError(
            f"Invalid window duration: {value!r} — a zero timeout never expires "
            "(expected e.g. '30m', '1h', '60s')"
        )
    return value


def _safe_seconds(value: int) -> int:
    """Validate an element timeout in whole seconds: an int in ``1..ELEMENT_TIMEOUT_MAX_SECONDS``.

    Raises:
        ValueError: For a non-int, zero (no timeout at all), a negative, or a
            value past what nft accepts as a seconds literal.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Element timeout must be whole seconds, got {type(value).__name__}")
    if not 1 <= value <= ELEMENT_TIMEOUT_MAX_SECONDS:
        raise ValueError(f"Element timeout out of range: {value}s")
    return value


def _safe_ident(value: str) -> str:
    """Validate an nft identifier (table/set name) against injection.

    Raises:
        ValueError: If the identifier contains unsafe characters.
    """
    if not _SAFE_IDENT_RE.fullmatch(value):
        raise ValueError(f"Unsafe nft identifier: {value!r}")
    return value
