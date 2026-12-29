# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Per-container state bundle layout contract.

Every shielded container gets an isolated state directory.  This module
is the single source of truth for where files live within it — all
paths are derived from a single ``state_dir`` root through
[`StateBundle`][terok_shield.state.StateBundle].

Bundle layout::

    {state_dir}/
    ├── policy/                        # v15 tiered +/- policy (one file per tier set)
    │   ├── 10-override                #   → t10_override
    │   ├── 20-security-deny           #   → t20_security_deny
    │   ├── 30-provider-allow          #   → t30_provider_allow
    │   ├── 40-project-allow           #   → t40_project_allow
    │   └── live                       #   runtime overlay (folded into its tiers)
    ├── resolved.ips                   # derived: resolved allow IPs (t40 set seed)
    ├── override_resolved.ips          # derived: t10 override names → their resolved IPs
    ├── project_resolved.ips           # derived: t40 project names → their resolved IPs (pinned-allow seed)
    ├── deny_resolved.ips              # derived: t20 security-tier names → their resolved IPs (deny seed)
    ├── live_deny_resolved.ips         # derived: policy/live denied names → their resolved IPs (deny seed)
    ├── ruleset.nft                    # pre-generated nft ruleset (gateways baked in)
    ├── override.expiry                # derived: expiring t10 addresses + deadlines (the hook times them)
    ├── change.lock                    # one change to posture or policy at a time (flock; empty)
    ├── authoring.lock                 # one launch, restart refresh or reload at a time (flock; empty)
    ├── upstream.dns                   # upstream DNS address
    ├── dns.tier                       # active DNS tier
    ├── dnsmasq.command                # symbolic/operator launch choice
    ├── dnsmasq.bin                    # live executable identity for cleanup
    ├── network.mode                   # rootless network mode (pasta/slirp4netns)
    ├── network.gateways               # slirp4netns: the IPv4 and IPv6 gateways the container launched with
    ├── loopback.ports                 # per-container host-loopback TCP ports (newline-separated)
    ├── audit.enabled                  # creation-time audit flag; the NFLOG reader honours it
    ├── dnsmasq.conf                   # generated dnsmasq configuration
    ├── dnsmasq.pid                    # dnsmasq PID (in container netns)
    ├── dnsmasq.log                    # dnsmasq query log (for shield watch)
    ├── resolv.conf                    # bind-mounted over /etc/resolv.conf on every tier
    ├── container.id                   # podman container ID (short, 12-char hex)
    ├── reader.pid                     # PID of the container's NFLOG reader (the head of its process group)
    ├── reader.log                     # stderr of the NFLOG reader
    └── audit.jsonl                    # per-container audit log
"""
# WAYPOINT: HookMode (hooks.mode)

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from .config import DnsTier, ShieldState
from .nft.constants import (
    CONTAINER_HOST_ALIAS,
    CONTAINER_HOST_ALIASES,
    HARD_DENY_RANGES,
    PRIVATE_RANGES,
)
from .podman_info.network import host_loopback_addresses
from .policy import (
    EXPIRES_MARKER,
    LOCALHOST,
    REASON_MARKER,
    Action,
    PolicyEntry,
    domain_targets,
    entry_deadline,
    ip_targets,
    is_ip,
    localhost_ports,
    marker_value,
    parse_policy,
    render_policy,
    render_target,
)
from .resources._oci_state import (
    DNSMASQ_BIN_FILE_NAME,
    DNSMASQ_COMMAND_FILE_NAME,
    DNSMASQ_CONF_FILE_NAME,
    DNSMASQ_PID_FILE_NAME,
    OVERRIDE_EXPIRY_FILE_NAME,
)
from .validation import SAFE_CONTAINER_ID

SHORT_ID_LEN = 12
"""Length of the short container id — the prefix of podman's full id every surface keys on."""


def _dedup(items: list[str]) -> list[str]:
    """Deduplicate preserving first-seen order."""
    return list(dict.fromkeys(items))


def _read_cached_ips(cache: Path) -> list[str]:
    """Non-blank lines of a derived resolution cache; an absent cache is empty."""
    if not cache.is_file():
        return []
    return [line.strip() for line in cache.read_text().splitlines() if line.strip()]


def _read_resolved_addresses(cache: Path, *, denied_names: set[str] | None = None) -> list[str]:
    """The addresses a deny cache holds for names still denied.

    The deny caches are name-keyed — a name, then its addresses, one line
    each ([`read_name_resolution`][terok_shield.state.read_name_resolution]) —
    and the t20 seed wants their addresses alone.  A lookup can finish
    after the operator lifts a runtime deny, so check the name against
    the overlay when reading its answers.  A cache in the flat
    one-address-per-line form, as a running container may still hold, keeps
    denying until its next refresh rewrites it.
    """
    if not cache.is_file():
        return []
    addresses: list[str] = []
    for line in cache.read_text().splitlines():
        tokens = line.split()
        if denied_names is not None and len(tokens) > 1 and tokens[0].lower() not in denied_names:
            continue
        addresses.extend(token for token in tokens if _canonical_ip(token) is not None)
    return addresses


def _bare_name(name: str) -> str:
    """*name* the way the name matchers compare it: lowercase, no trailing dot, no ``*.``."""
    return name.strip().lower().rstrip(".").removeprefix("*.")


def _nft_spelling(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    """*net* the way nft lists it: one host bare, a range with its prefix."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _canonical_ip(value: str) -> str | None:
    """The canonical text of an IP or CIDR (as nft lists it), or ``None`` for anything else.

    Every spelling of one network reads the same — ``192.0.2.1/32`` is
    ``192.0.2.1`` — so whatever keys on this text never tells two of them apart.
    """
    try:
        return _nft_spelling(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        return None


def _canonical_ips(values: Iterable[str]) -> set[str]:
    """The canonical texts of the IPs and CIDRs among *values*."""
    return set(filter(None, map(_canonical_ip, values)))


def _same_target(recorded: str, wanted: str) -> bool:
    """Whether the policy target *recorded* is *wanted*: the same network, or the same name.

    An IP or CIDR is compared by the network it names, so ``192.0.2.1`` is
    ``192.0.2.1/32`` and an IPv6 address matches however it is spelled.  A
    name matches case-insensitively — the policy grammar takes no trailing
    dot on either side, so there is none to forgive.  A ``*.`` wildcard
    stays apart from its apex, because the two name different hosts.
    """
    try:
        recorded_net = ipaddress.ip_network(recorded.strip(), strict=False)
        wanted_net = ipaddress.ip_network(wanted.strip(), strict=False)
    except ValueError:
        return recorded.strip().lower() == wanted.strip().lower()
    return recorded_net == wanted_net


def _denies_of(entries: Iterable[PolicyEntry], wanted: Sequence[str]) -> list[PolicyEntry]:
    """The ``-`` entries among *entries* for one of the *wanted* targets, compared as targets are."""
    return [
        entry
        for entry in entries
        if entry.action == "-" and any(_same_target(entry.target, one) for one in wanted)
    ]


def _deadline(entry: PolicyEntry) -> float | None:
    """Epoch seconds at which *entry*'s ``%expires`` runs out; ``None`` when it never does.

    Raises:
        ValueError: When the marker holds neither a date nor a timestamp.
    """
    deadline = entry_deadline(entry)
    return None if deadline is None else deadline.timestamp()


def _later(first: float | None, second: float | None) -> float | None:
    """The later of two override deadlines — ``None``, an override that never ends, outlasts any."""
    return None if first is None or second is None else max(first, second)


_HARD_DENY_NETS = tuple(ipaddress.ip_network(net) for net in HARD_DENY_RANGES)


def _never_overridden(address: str, host: Iterable[str]) -> str | None:
    """Why no override opens *address* — the host's own loopback or the hard-deny floor — or ``None``.

    Both sit above t10 in the ruleset, so an element for either would open
    nothing; the seed leaves such an address out, and says why.  Only what
    is wholly unreachable counts: a host-loopback address itself, or an
    address or range inside a hard-deny range.  A wider range that merely
    takes one in stays — the rest of it is what its override opens, and the
    ruleset refuses the part above t10 anyway.
    """
    net = ipaddress.ip_network(address, strict=False)
    if any(net == ipaddress.ip_network(loopback) for loopback in host):
        return f"the host's own loopback ({CONTAINER_HOST_ALIAS})"
    for floor in _HARD_DENY_NETS:
        if net.version == floor.version and net.subnet_of(floor):  # type: ignore[arg-type]
            return f"inside the hard-deny floor {floor}"
    return None


_PRIVATE_NETS = tuple(ipaddress.ip_network(net) for net in PRIVATE_RANGES)


def _private(address: str) -> bool:
    """Whether *address* — an IP or a CIDR — lies wholly inside a private range.

    A wider range that merely takes private space in is not private: its
    public part is an ordinary allow, and the private-range reject keeps
    refusing the rest.
    """
    net = ipaddress.ip_network(address, strict=False)
    return any(
        net.version == private.version and net.subnet_of(private)  # type: ignore[arg-type]
        for private in _PRIVATE_NETS
    )


def _valid_at(entry: PolicyEntry, now: float) -> bool:
    """Whether *entry* still holds at *now*.  An unreadable expiry never does.

    Authoring refuses such a marker outright; a read of the bundle — a
    rebuild, a status poll — must not fail on one, and must not let an
    expiry nobody can read keep a break-glass open, so it reads as expired.
    """
    try:
        deadline = _deadline(entry)
    except ValueError:
        return False
    return deadline is None or deadline > now


def read_name_resolution(cache: Path) -> dict[str, list[str]] | None:
    """The addresses each name resolved to, from a name-keyed resolution cache.

    One line per name: the name, then its addresses.  ``None`` when the cache
    is absent or written in the flat one-address-per-line form, which keeps
    no names — a caller treats that as nothing resolved, never as addresses
    it could pin to any name.

    A name reads in lowercase, the form the policy parser files a target in,
    so a tier's entry finds its line.  A bundle that an earlier release wrote
    keeps the names as they were authored.
    """
    if not cache.is_file():
        return None
    mapping: dict[str, list[str]] = {}
    for line in cache.read_text().splitlines():
        if not line.strip():
            continue
        name, *addresses = line.split()
        if not addresses:
            return None
        mapping.setdefault(name.lower(), []).extend(addresses)
    return mapping


def render_name_resolution(mapping: dict[str, list[str]]) -> str:
    """The cache text for *mapping* — the inverse of [`read_name_resolution`][terok_shield.state.read_name_resolution].

    A name that resolved to nothing is left out: it has no line to give.
    """
    return "".join(f"{name} {' '.join(ips)}\n" for name, ips in mapping.items() if ips)


def write_name_resolution(cache: Path, mapping: Mapping[str, Sequence[str]]) -> None:
    """Write *mapping* to the name-keyed resolution *cache*, whole or not at all.

    For answers resolved before they may be kept: a live override grant
    resolves its names, swaps the running t10 set, and only once the kernel
    holds the grant and the tier records it does the cache take the
    addresses it was seeded from.  Written after the tier, the cache
    post-dates it, so the next rebuild trusts it for an hour like any fresh
    cache.  A name with no address gets no line.
    """
    _replace_text(cache, render_name_resolution({name: list(ips) for name, ips in mapping.items()}))


def _replace_text(path: Path, text: str) -> None:
    """Write *path* atomically: a temp file beside it, renamed over it.

    A write that fails part-way — a full disk — leaves the file as it was,
    never torn: a reader sees the old text or the new, and the next rebuild
    never seeds a tier from half a line.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class _Held(threading.local):
    """The bundle locks one thread holds, each known by the identity of its lock file."""

    def __init__(self) -> None:
        """Start a thread with no lock held."""
        self.locks: set[tuple[int, int]] = set()


_HELD = _Held()


@contextlib.contextmanager
def _exclusive(lock: Path) -> Iterator[None]:
    """Hold the exclusive ``flock`` on *lock* for the block, against every other thread and process.

    The lock is reentrant on one thread: a block inside one that holds the
    same lock runs as it is, so a verb may call another verb that locks for
    itself.  A lock is known by the identity of its file, not by its path,
    so two spellings of one state directory are one lock.  It is released
    when the outermost block ends, however it ends.

    A disk that turned read-only still gives the lock when its file exists:
    a deny needs it to reach the running ruleset, which needs no file.

    Raises:
        RuntimeError: When there is no state directory to hold the lock:
            no bundle, so nothing to change.
    """
    try:
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"{lock.parent} holds no state bundle, so there is nothing to change"
        ) from exc
    except OSError:
        if not lock.is_file():
            raise
        fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
    try:
        identity = ((status := os.fstat(fd)).st_dev, status.st_ino)
        if identity in _HELD.locks:
            yield
            return
        fcntl.flock(fd, fcntl.LOCK_EX)
        _HELD.locks.add(identity)
        try:
            yield
        finally:
            _HELD.locks.discard(identity)
    finally:
        os.close(fd)  # closing the descriptor drops the lock it took, and no other


def override_entry(target: str, expires: str, *, reason: str) -> PolicyEntry:
    """The t10 entry a live break-glass grant records: ``+target %expires=… %reason=…``.

    Built through the policy grammar, as every tier line is read, so a grant
    fails on a malformed target or expiry before anything changes.  The
    reason rides along as one marker token
    ([`marker_value`][terok_shield.policy.marker_value] keeps free text
    whole), so the tier says why each hole in the deny exists, not only until
    when.

    Raises:
        ValueError: When the line is no policy line the grammar accepts.
    """
    (entry,) = parse_policy(
        f"+{target} %{EXPIRES_MARKER}={expires} %{REASON_MARKER}={marker_value(reason)}"
    )
    return entry


def _upserted(entries: Iterable[PolicyEntry], entry: PolicyEntry) -> list[PolicyEntry]:
    """*entries* with *entry* last, in place of every earlier entry for its target.

    An entry is for the target however it spells it, the way a revoke finds
    one: ``192.0.2.1/32`` gives way to ``192.0.2.1``, and the other way round.
    """
    return [*(kept for kept in entries if not _same_target(kept.target, entry.target)), entry]


def _disjoint(deadlines: dict[str, float | None]) -> list[OverrideSeed]:
    """Seeds no two of which overlap — what an nft interval set accepts in one transaction.

    nft refuses a batch in which one element lies inside another (a CIDR
    override and a name resolving into it), so the wider element is kept and
    the ones it covers are dropped.  A covered element that would have
    outlived its cover lapses with it, until the next rebuild re-derives the
    tier without the expired cover — never the other way round: stretching
    the cover to the inner element's deadline would open the whole range
    past its own expiry.
    """
    networks = sorted(
        (
            (ipaddress.ip_network(address, strict=False), deadline)
            for address, deadline in deadlines.items()
        ),
        key=lambda item: (item[0].version, item[0].prefixlen),
    )
    kept: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, float | None]] = []
    for net, deadline in networks:
        if any(
            net.version == cover.version and net.subnet_of(cover)  # type: ignore[arg-type]
            for cover, _ in kept
        ):
            continue
        kept.append((net, deadline))
    return [OverrideSeed(address=_nft_spelling(net), deadline=deadline) for net, deadline in kept]


BUNDLE_VERSION = 20
"""Integer version of the state bundle layout.

Bumped whenever the file layout changes in a backwards-incompatible way.
The OCI hook hard-fails if the annotation version does not match —
deliberately no compatibility window and no migration: containers
prepared by a different generation fail fast at restart with a message
naming the remedy (re-create the task; a running container keeps
running untouched, and the task workspace rides its mounts).  The
hook and package must agree on this protocol.

Current shape (v20): ``network.gateways`` records the slirp4netns gateways
the container launched with — the host's own loopback, as the container
reaches it.  Every rebuild, replayed ruleset and override check reads them
from there, never from ``containers.conf``, whose ``cidr=`` may have changed
since.  pasta needs no record: its host-loopback address is a constant.

v19: ``audit.enabled`` records the creation-time audit flag,
which the NFLOG reader honours — no audit lines when it is off.  The reader
records the DOWN posture as a harvest source: the DOWN rulesets accept the
allow tiers (t10/t30/t40) logged ``ALLOWED`` ahead of the ``DOWN`` catch-all,
so a ``DOWN`` line means accepted only because the shield is down.  The
runtime overlay's denied names resolve into ``live_deny_resolved.ips``, apart
from the security tier's ``deny_resolved.ips``; both deny caches keep one line
per name, as ``override_resolved.ips`` does, so a name that answers nothing at
a refresh keeps the addresses it had.  The t10 override sets carry
the ``timeout`` flag, and an override's ``%expires`` becomes its elements'
kernel timeout: ``ruleset.nft`` seeds only the overrides that never expire,
``override.expiry`` lists the rest with their deadlines for the hook to time
at apply, and ``override_resolved.ips`` keeps one line per override name so
each address takes the expiry of the name it came from.  A live override's
tier line carries its ``%reason`` beside its ``%expires``.  Under slirp4netns
``ruleset.nft`` refuses the gateway — the host's own loopback — in t00, above
t10, past the ports its preamble opens, and no t10 seed holds a host-loopback
or hard-deny address.

v18: symbolic dnsmasq launch choice is separate from live process identity.
Global hooks are setup-owned, not per-container files.

v17: ``dnsmasq.bin`` records the dnsmasq binary the OCI hook launches.

v16: v15 plus two derived seed caches —
``override_resolved.ips`` (t10 break-glass) and ``deny_resolved.ips``
(t20 security-deny), so both tiers are repopulated *by address* on every
``shield down``/``up`` rebuild; v15 replaced the six v14 split allow/deny
files with the tiered ``policy/`` bundle of unified ``+``/``-`` files plus
the derived ``resolved.ips`` cache.)  Earlier shapes are recoverable via
``git log -L /^BUNDLE_VERSION/:src/terok_shield/state.py``.
"""


# ── v15 tiered policy bundle ────────────────────────────
# The ``policy/<NN>-<name>`` files replace the v14 split allow/deny files
# (``profile.allowed``/``.domains``, ``live.allowed``/``.domains``,
# ``deny.list``, ``denied.domains``).  Each is a unified ``+``/``-`` list
# whose basename mirrors its nft tier set (``t<NN>_<name>``) 1:1.
POLICY_DIR = "policy"
TIER_FILES: dict[str, str] = {
    "override": "10-override",  # t10 — authored break-glass
    "security_deny": "20-security-deny",  # t20 — vault hosts + operator deny
    "provider_allow": "30-provider-allow",  # t30 — provider egress + curated lists
    "project_allow": "40-project-allow",  # t40 — the operator's own: git remote + custom
}
LIVE_FILE = "live"  # runtime allow/deny, folded into its owning tiers


@dataclass(frozen=True)
class EffectivePolicy:
    """Per-tier policy entries read from the bundle, in authority order.

    ``live`` is the runtime overlay (``shield allow``/``deny``); the engine
    folds its ``+`` entries into the project-allow set and its ``-`` entries
    into the security-deny set.
    """

    override: list[PolicyEntry]
    security_deny: list[PolicyEntry]
    provider_allow: list[PolicyEntry]
    project_allow: list[PolicyEntry]
    live: list[PolicyEntry]

    def all_entries(self) -> list[PolicyEntry]:
        """Every entry across tiers, top-to-bottom in authority order."""
        return [
            *self.override,
            *self.security_deny,
            *self.provider_allow,
            *self.project_allow,
            *self.live,
        ]

    def localhost_ports(self) -> tuple[int, ...]:
        """Host-service ports granted by ``+localhost:PORT`` across every tier."""
        return localhost_ports(self.all_entries())

    def _allows(self) -> list[PolicyEntry]:
        """Admitting (``+``) entries (provider + project + live) a deny tier does not refuse.

        Subtracting the denied targets keeps a ``-domain`` from being resolved
        into ``resolved.ips`` and re-admitted through the t40 set.  (Tier-10
        break-glass overrides are a *separate* nft set, above the deny tier —
        they are not composed here.)

        These are the whole-host allows.  An entry that carries a port is
        none: the allow sets and dnsmasq hold addresses, so it would open
        every port of its host.  The pinned allow holds it to its port instead
        ([`pinned_allows`][terok_shield.state.pinned_allows]).
        """
        denied = {e.target for e in self._denies()}
        pool = [*self.provider_allow, *self.project_allow, *self.live]
        return [e for e in pool if e.action == "+" and e.port is None and e.target not in denied]

    def _denies(self) -> list[PolicyEntry]:
        """Every refusing (``-``) entry: security-deny + live's ``-``."""
        return [e for e in (*self.security_deny, *self.live) if e.action == "-"]

    def allow_domains(self) -> list[str]:
        """Domains to admit — fed to dnsmasq's nftset auto-population."""
        return _dedup(domain_targets(self._allows()))

    def deny_domains(self) -> list[str]:
        """Domains to refuse — withheld from dnsmasq's allow set."""
        return _dedup(domain_targets(self._denies()))

    def dnsmasq_domains(self) -> list[str]:
        """Effective dnsmasq nftset list: admitted domains minus denied."""
        denied = set(self.deny_domains())
        return [d for d in self.allow_domains() if d not in denied]

    def deny_ips(self) -> list[str]:
        """Literal denied IPs — the non-resolved part of the tier-20 set seed."""
        return _dedup(ip_targets(self._denies()))

    def security_deny_targets(self) -> list[str]:
        """The security tier's own domains + literal IPs (``localhost`` excluded).

        The t20 set must hold *addresses* to survive a ``shield down``
        rebuild and to catch direct-IP access that never touches the DNS
        plane, so the tier's domains are statically resolved, name by name,
        into [`deny_resolved`][terok_shield.state.StateBundle.deny_resolved]
        (mirroring the t10 override treatment); its literal IPs reach the set
        as they stand.  The runtime overlay's denies
        resolve into a cache of their own
        ([`live_deny_targets`][terok_shield.state.EffectivePolicy.live_deny_targets]):
        tier authority has to tell a vault host's address from one the
        operator denied, and one shared cache could not.
        """
        return _dedup(
            [e.target for e in self.security_deny if e.action == "-" and e.target != LOCALHOST]
        )

    def live_deny_targets(self) -> list[str]:
        """The domains the runtime overlay denies — resolved into the overlay's own deny cache.

        Only names: a literal ``-`` IP in ``policy/live`` reaches the t20 set
        as it stands.  Their addresses land in
        [`live_deny_resolved`][terok_shield.state.StateBundle.live_deny_resolved],
        apart from the security tier's, so a later live allow can lift the
        operator's own deny without ever lifting the security tier.
        """
        return _dedup(domain_targets([e for e in self.live if e.action == "-"]))

    def effective_ips(self) -> list[str]:
        """Admitted literal IPs minus denied (the non-resolved part of the set seed)."""
        denied = set(self.deny_ips())
        return [ip for ip in _dedup(ip_targets(self._allows())) if ip not in denied]

    def allow_targets(self) -> list[str]:
        """Admitted domains + literal IPs to resolve (``localhost`` excluded) — the resolver input."""
        return _dedup([e.target for e in self._allows() if e.target != LOCALHOST])

    def pinned_names(self) -> list[str]:
        """The project tier's names the shield resolves on the host when it writes the policy.

        A project allow is pinned when it carries a port or names a private
        address, and only its resolution says whether a name does the second
        — so every name of the tier is resolved, on every DNS tier, into
        [`project_resolved`][terok_shield.state.StateBundle.project_resolved].
        A ``*.`` entry names no address to resolve.  The other allow tiers
        are never pinned: a name the operator did not write for this project
        must not open a private address, whatever its DNS answers.
        """
        names = domain_targets([e for e in self.project_allow if e.action == "+"])
        return _dedup([name for name in names if not name.startswith("*.")])

    def pinned_entries(self) -> list[PolicyEntry]:
        """The project tier's allows that no deny names: the entries the pinned allow may hold.

        A deny wins by name here, as it does in the allow tiers: an entry
        whose target the security tier or the runtime overlay denies pins
        nothing.  The deny set alone would not do it.  It refuses the
        addresses the deny resolved to, and the pin holds the addresses the
        project entry resolved to, which a second lookup need not repeat.
        The name still resolves
        ([`pinned_names`][terok_shield.state.EffectivePolicy.pinned_names]),
        so a lift of the deny finds its addresses.
        """
        denied = {e.target for e in self._denies()}
        return [e for e in self.project_allow if e.action == "+" and e.target not in denied]

    def active_override(self, now: float | None = None) -> list[PolicyEntry]:
        """The t10 ``+`` entries still valid at *now* (epoch seconds; default: the current time).

        An entry's ``%expires`` marker ends it — a date at the end of that day,
        host local time; an entry without one never expires.  Every consumer
        of the override tier reads it through here, so an override that ran
        out is no longer resolved or seeded, and is left out of every dnsmasq
        config written after it ran out — even before the next authoring
        rewrites the tier.  A dnsmasq already running keeps the config it
        loaded, though: the kernel drops the t10 element on time, while the
        name stays punched through the sinkhole until the next ``shield
        up``/``down`` reconciles the config, or a restart rewrites it.
        """
        moment = time.time() if now is None else now
        return [e for e in self.override if e.action == "+" and _valid_at(e, moment)]

    def with_override(self, entry: PolicyEntry) -> EffectivePolicy:
        """This policy with *entry* in its t10 tier, in place of any earlier entry for its target.

        An earlier entry is for its target however it spells it — the same
        network, or the same name in any case — so a grant never leaves its
        host twice in the tier under two deadlines.  The tier as a live grant
        leaves it, held in memory: the grant resolves and seeds the t10 set
        from it, and only once the kernel has taken that does the tier record
        the entry
        ([`upsert_override`][terok_shield.state.StateBundle.upsert_override],
        which replaces an entry the same way).  Every other tier is this
        policy's own.
        """
        return replace(self, override=_upserted(self.override, entry))

    def override_targets(self, now: float | None = None) -> list[str]:
        """Break-glass override domains + literal IPs to resolve (``localhost`` excluded).

        The t10 override is a *separate* above-deny nft set — not part of the
        ordinary allow tiers
        ([`allow_targets`][terok_shield.state.EffectivePolicy.allow_targets]),
        so it is resolved and seeded independently.  Only the overrides still
        valid at *now* count ([`active_override`][terok_shield.state.EffectivePolicy.active_override]).
        """
        return _dedup([e.target for e in self.active_override(now) if e.target != LOCALHOST])

    def wildcard_domains(self) -> list[str]:
        """Admitted ``*.`` entries; only a tier that resolves live can enforce them."""
        return [d for d in self.allow_domains() if d.startswith("*.")]

    def override_domains(self, now: float | None = None) -> list[str]:
        """Break-glass override domains — punched through the DNS sinkholes.

        A t10 override host is usually *also* denied by t20 (that is the
        point of an override), so the dnsmasq sinkhole generator must treat
        these names as allowed — otherwise the override host would NXDOMAIN
        and the statically seeded t10 set would never see a connection.
        Only the overrides still valid at *now* punch through
        ([`resolve_only_domains`][terok_shield.state.EffectivePolicy.resolve_only_domains]).
        """
        return _dedup(domain_targets(self.active_override(now)))

    def port_allow_domains(self) -> list[str]:
        """Project-allow names held to a port, less the names a deny refuses.

        The pinned allow holds their addresses
        ([`pinned_allows`][terok_shield.state.pinned_allows]), so dnsmasq
        must not learn from them: an address set opens every port.  It still
        has to resolve them for the workload.
        """
        denied = {e.target for e in self._denies()}
        held = (e for e in self.project_allow if e.action == "+" and e.port is not None)
        return _dedup(domain_targets([e for e in held if e.target not in denied]))

    def resolve_only_domains(self, now: float | None = None) -> list[str]:
        """Names dnsmasq resolves and never learns from: overrides and port allows.

        The shield seeds their addresses itself, an override's into the t10
        set and a port allow's into the pinned sets.  The sinkhole generator
        treats them as allowed, so a name under a denied parent domain keeps
        resolving
        ([`deny_config_lines`][terok_shield.dns.dnsmasq.deny_config_lines]).
        """
        return _dedup([*self.override_domains(now), *self.port_allow_domains()])

    def rotation_risk(self, tier: DnsTier, now: float | None = None) -> RotationRisk | None:
        """The names *tier* pins to resolved addresses, by kind; ``None`` when there are none.

        Allowlisted names count on every tier but ``dnsmasq-live``; denied
        names on the tiers without dnsmasq, where nothing sinkholes them —
        less any name a still-valid override opens, which the override line
        speaks for; override names on every tier.
        """
        override = tuple(n for n in self.override_domains(now) if _rotation_prone(n))
        overridden = {_bare_name(n) for n in override}
        allow = () if tier.live else tuple(n for n in self.allow_domains() if _rotation_prone(n))
        deny = (
            ()
            if tier.runs_dnsmasq
            else tuple(
                n
                for n in self.deny_domains()
                if _rotation_prone(n) and _bare_name(n) not in overridden
            )
        )
        if not (allow or deny or override):
            return None
        return RotationRisk(tier=tier, allow=allow, deny=deny, override=override)


@dataclass(frozen=True, slots=True)
class OverrideSeed:
    """One element of the t10 override set: an address, and when its override runs out.

    Attributes:
        address: An IP or CIDR, in nft's canonical text.
        deadline: Epoch seconds at which the override ends — the kernel drops
            the element then — or ``None`` for an override that never expires.
    """

    address: str
    deadline: float | None = None


@dataclass(frozen=True, slots=True)
class PinnedAllow:
    """One project allow the shield holds to exact addresses, as the pinned-allow sets seed it.

    Attributes:
        entry: The allow as authored: ``target`` or ``target:port``.
        addresses: The addresses it opens, in nft's canonical text — its own
            for an IP or a CIDR, the ones its name resolved to on the host.
        port: The one port it opens on them, TCP and UDP; ``None`` opens
            every port.
    """

    entry: str
    addresses: tuple[str, ...]
    port: int | None = None


def pinned_allows(
    entries: Iterable[PolicyEntry], resolution: Mapping[str, Sequence[str]]
) -> list[PinnedAllow]:
    """What the pinned-allow sets hold for the project tier's *entries*.

    A project allow is pinned in two cases.  One that carries a port is held
    to that port, on its own address or on every address *resolution* gives
    for its name.  One without a port is pinned to its private addresses
    only: the pinned allow sits above the private-range reject, so it is what
    opens a LAN host; the public addresses stay with the ordinary allow sets.

    A pinned allow never follows DNS: *resolution* is what the host answered
    when the policy was last written.  ``+localhost:PORT`` grants and ``-``
    entries are not project allows, and a name absent from *resolution* —
    a ``*.`` entry, or one that answered nothing — pins nothing.
    """
    pins: list[PinnedAllow] = []
    for entry in entries:
        if entry.action != "+" or entry.target == LOCALHOST:
            continue
        named = [entry.target] if is_ip(entry.target) else resolution.get(entry.target, ())
        addresses = [
            address
            for address in filter(None, map(_canonical_ip, named))
            if entry.port is not None or _private(address)
        ]
        if addresses:
            pins.append(PinnedAllow(render_target(entry), tuple(_dedup(addresses)), entry.port))
    return pins


# ── Rotation risk: names a DNS tier pins to launch-time addresses ──

STABLE_LOCAL_NAMES = frozenset({LOCALHOST, *CONTAINER_HOST_ALIASES})
"""Names that never rotate: the host's own ``localhost`` and the aliases the shield pins to it.

``*.localhost`` names (RFC 6761) count too — they never leave the loopback.
"""

_NAMES_SHOWN = 3
"""How many names a warning line spells out before it just counts the rest."""


def _rotation_prone(name: str) -> bool:
    """Whether *name* resolves to addresses that can rotate — any name but a stable local one."""
    bare = _bare_name(name)
    return bare not in STABLE_LOCAL_NAMES and not bare.endswith(f".{LOCALHOST}")


def _name_list(names: tuple[str, ...]) -> str:
    """The first few *names*, then a count of the rest — a warning line stays one line."""
    shown = ", ".join(names[:_NAMES_SHOWN])
    rest = len(names) - _NAMES_SHOWN
    return f"{shown}, and {rest} more" if rest > 0 else shown


def _grammar(count: int, noun: str) -> tuple[str, str, str]:
    """``(counted noun, pronoun, which one)`` agreeing with *count*: ``1 name`` / ``it`` / ``it``."""
    if count == 1:
        return f"1 {noun}", "it", "it"
    return f"{count} {noun}s", "they", "one of them"


@dataclass(frozen=True)
class RotationRisk:
    """Policy names the container's DNS tier pins to the addresses they resolved to.

    A name the shield resolves itself — once at launch, again at most hourly
    on a posture change — is enforced by those addresses only, and the
    provider behind it can move to another at any time.  What that costs
    depends on the name's tier and on the posture, so the value keeps the
    three kinds apart and words them per posture
    ([`lines`][terok_shield.state.RotationRisk.lines]).

    Computed on read from the bundle — the recorded DNS tier and the
    authored policy ([`recorded_rotation_risk`][terok_shield.state.recorded_rotation_risk])
    — so it never disagrees with what the container runs.  IP and CIDR
    entries cannot rotate and stable local names
    ([`STABLE_LOCAL_NAMES`][terok_shield.state.STABLE_LOCAL_NAMES]) never
    do, so neither is ever listed.

    Attributes:
        tier: The DNS tier the container launched with.
        allow: Allowlisted names (t30, t40, runtime ``+``) on a tier that
            resolves them once — every tier but ``dnsmasq-live``.  While the
            shield is UP, an address they rotate to is refused.
        deny: Denied names (t20, runtime ``-``) on a tier that runs no dnsmasq
            (``lookup``, ``getent``), where nothing sinkholes them: the deny
            blocks the resolved addresses only.  The name grants no pins,
            but another grant can still admit a new address.
        override: Break-glass names (t10), resolved once on *every* tier — the
            live tier included, since dnsmasq never populates the override
            set.  An address they rotate to is not reached.
    """

    tier: DnsTier
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    override: tuple[str, ...] = ()

    def lines(self, posture: ShieldState | None = None) -> list[str]:
        """The warning lines that matter in *posture*, worded for it.

        *posture* ``None`` means a launch or restart: the container boots UP
        and may be lowered afterwards, so every line counts and the deny line
        names both ways out.  In UP every line counts; in DOWN only the deny
        line — accept-by-default makes a pinned allow moot, while the security
        tier is still meant to hold; DISENGAGED enforces nothing, so nothing
        is worth a word.
        """
        if posture is ShieldState.DOWN:
            wanted = [self._deny_line(posture)]
        elif posture in (None, ShieldState.UP):
            wanted = [self._allow_line(), self._override_line(), self._deny_line(posture)]
        else:
            wanted = []
        return [line for line in wanted if line]

    def _allow_line(self) -> str:
        """The allow side: false refusals while the shield is UP."""
        if not self.allow:
            return ""
        noun, they, one_of = _grammar(len(self.allow), "allowlisted name")
        return (
            f"DNS tier {self.tier.value} pins {noun} to the addresses {they} resolved to: "
            f"an address {one_of} rotates to is refused until the shield re-resolves it: "
            f"{_name_list(self.allow)}"
        )

    def _override_line(self) -> str:
        """The break-glass side: an override that stops reaching its host."""
        if not self.override:
            return ""
        noun, they, one_of = _grammar(len(self.override), "break-glass override name")
        verb = "is" if len(self.override) == 1 else "are"
        return (
            f"{noun.capitalize()} {verb} pinned to the addresses {they} resolved to — overrides "
            f"never follow DNS, on any tier — so an address {one_of} rotates to is not reached: "
            f"{_name_list(self.override)}"
        )

    def _deny_line(self, posture: ShieldState | None) -> str:
        """A denied name can move to an address the packet filter does not block."""
        if not self.deny:
            return ""
        noun, they, one_of = _grammar(len(self.deny), "denied name")
        if posture is ShieldState.DOWN:
            way_out = f"the shield is down, so an address {one_of} rotates to may be accepted"
        elif posture is ShieldState.UP:
            way_out = (
                f"an address {one_of} rotates to may be accepted when an allowlisted name "
                "shares it or a bypass window is open"
            )
        else:
            way_out = (
                f"an address {one_of} rotates to may be accepted whenever the shield is "
                "down or a bypass window is open"
            )
        return (
            f"Security: DNS tier {self.tier.value} cannot stop {noun} from resolving. "
            f"The deny prevents pins but blocks only the addresses {they} resolved to; {way_out}: "
            f"{_name_list(self.deny)}"
        )


# ── Refusals ────────────────────────────────────────────


class ShieldRefusal(RuntimeError):
    """A verdict the shield turned down: every allow and deny stays as it was.

    Any other error of an allow or a deny can leave a part of it in place.
    """


# ── Tier authority: the t20 security tier ───────────────


class SecurityTierRefusal(ShieldRefusal):
    """A grant the t20 security tier refuses: only a break-glass override reaches the target.

    The security tier (``policy/20-security-deny``) holds what the
    orchestrator denies direct egress to — the vault-relayed provider hosts,
    above all.  A live allow may lift the operator's own runtime deny, never
    this tier: the one way past it is the t10 override, authored with a
    reason and an expiry and sitting above the deny.  Raised before anything
    changes, so a refused allow leaves the ruleset and the bundle as they were.

    Attributes:
        target: The domain or IP the caller asked to allow.
        entry: The security-tier name, address or range that refuses it.
        address: The address the target shares with the tier, when the
            refusal is by address; empty when the name itself is refused.
    """

    def __init__(self, target: str, *, entry: str, address: str = "") -> None:
        """Record what was refused and by which entry; the message names a shared address."""
        self.target = target
        self.entry = entry
        self.address = address
        super().__init__(f"{self.cause} — break-glass only")

    @property
    def cause(self) -> str:
        """One clause saying why the security tier refuses the target."""
        if not self.address:
            if _bare_name(self.target) == _bare_name(self.entry):
                return f"{self.target} is a security-tier host"
            return f"{self.target} is under the security-tier domain {self.entry}"
        if _canonical_ip(self.target) == self.address:
            if self.entry == self.address:
                return f"{self.target} is a security-tier address"
            return f"{self.target} overlaps the security-tier entry {self.entry}"
        if self.entry == self.address:
            return f"{self.target} shares the address {self.address} with the security tier"
        return (
            f"{self.target} resolves to {self.address}, inside the security-tier range {self.entry}"
        )


@dataclass(frozen=True)
class SecurityTier:
    """The t20 security tier as one matcher — by name, by suffix, by address.

    Read from a bundle by
    [`StateBundle.read_security_tier`][terok_shield.state.StateBundle.read_security_tier].
    The runtime overlay's ``-`` entries are left out on purpose: those are the
    operator's own denies, which a live allow may lift.  Nothing a live allow
    does may lift *this* tier, so it is what a grant is checked against.

    Attributes:
        names: The tier's domains as authored.  A name refuses itself and
            every name under it — the reach of its dnsmasq sinkhole — and a
            ``*.`` entry refuses its apex as well.
        addresses: The tier's literal IPs and CIDRs plus the addresses its
            names resolved to.  Overlap is enough to refuse: a range target
            that would take in one security address is as refused as the
            address itself.
    """

    names: tuple[str, ...] = ()
    addresses: tuple[str, ...] = ()

    def refusal(self, target: str, addresses: Iterable[str] = ()) -> SecurityTierRefusal | None:
        """Why the tier refuses *target*, or any of the *addresses* it resolved to; else ``None``.

        The name goes first, so a security host is refused as itself even when
        it resolved to nothing just now.  The addresses follow — an IP or CIDR
        target's own, then the resolved ones — so a name that merely *shares*
        an address with the tier, a CDN front say, is refused naming that
        address: allowing it would hand the agent the vault host's door too.
        """
        candidates = list(addresses)
        if is_ip(target):
            candidates.insert(0, target)
        elif (name := self.name_refusing(target)) is not None:
            return SecurityTierRefusal(target, entry=name)
        for candidate in candidates:
            if (entry := self.address_refusing(candidate)) is not None:
                address = _canonical_ip(candidate) or candidate
                return SecurityTierRefusal(target, entry=entry, address=address)
        return None

    def name_refusing(self, name: str) -> str | None:
        """The tier's name that refuses *name* — that very name, or a domain above it."""
        wanted = _bare_name(name)
        for entry in self.names:
            base = _bare_name(entry)
            if wanted == base or wanted.endswith(f".{base}"):
                return entry
        return None

    def address_refusing(self, address: str) -> str | None:
        """The tier's address or range that *address* overlaps (canonical text), else ``None``.

        The narrowest overlapping entry wins: an exact security address says
        more than the range around it.
        """
        try:
            wanted = ipaddress.ip_network(address.strip(), strict=False)
        except ValueError:
            return None
        narrowest: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
        for entry in self.addresses:
            try:
                denied = ipaddress.ip_network(entry.strip(), strict=False)
            except ValueError:
                continue
            if not isinstance(denied, type(wanted)) or not wanted.overlaps(denied):
                continue
            if narrowest is None or denied.prefixlen > narrowest.prefixlen:
                narrowest = denied
        return None if narrowest is None else _nft_spelling(narrowest)


# ── Tier authority: the private ranges ──────────────────


class PrivateRangeRefusal(ShieldRefusal):
    """A live allow the private-range reject would void: the address would join a set below it.

    A live allow feeds the allow sets, and the private-range reject sits
    above them.  An address in a private range would join its set and stay
    refused, so the allow would pass for a grant and open nothing.  Two
    things open such an address: a project allow, which the policy authoring
    pins above the reject, and a break-glass override.  Raised before
    anything changes.

    Attributes:
        target: The domain, IP or CIDR the caller asked to allow.
        address: The private address or range the target is, or resolved to.
    """

    def __init__(self, target: str, *, address: str) -> None:
        """Record what was refused and the private address behind it."""
        self.target = target
        self.address = address
        super().__init__(f"{self.cause} — only a project allow or a break-glass override opens it")

    @property
    def cause(self) -> str:
        """One clause saying why a live allow opens nothing for the target."""
        if _canonical_ip(self.target) == self.address:
            return f"{self.target} is in a private network range"
        return f"{self.target} resolves to {self.address}, in a private network range"


def check_private_range(target: str, addresses: Iterable[str]) -> None:
    """Refuse a live allow of *target* when any of *addresses* lies in a private range.

    *addresses* are the target's own: itself for an IP or a CIDR, what it
    resolved to for a name.  The test is the one that pins a project allow
    (``pinned_allows``), so what a live allow refuses is what a project
    allow opens.  One private address refuses the whole target, as the
    security tier does: a grant of the public addresses alone would report
    a host as allowed while part of it stays refused.

    Raises:
        PrivateRangeRefusal: Naming the first private address.
    """
    for address in filter(None, map(_canonical_ip, addresses)):
        if _private(address):
            raise PrivateRangeRefusal(target, address=address)


STATE_DIR_MODE = 0o700
"""Permission mode for ``state_dir`` and its subdirectories.

Owner-only.  The OCI hook in ``_oci_state.py`` rejects ``state_dir`` if
``st_mode & 0o022`` (group- or world-writable), because a loose mode
would let any local peer drop a ``ruleset.nft`` for the hook to apply
with ``CAP_NET_ADMIN``.  ``mkdir(mode=…)`` is masked by ``umask``, so
the writer side has to ``chmod`` after creation to guarantee the bit
pattern the validator demands.
"""


@dataclass(frozen=True)
class StateBundle:
    """File-layout contract for a single shielded container's ``state_dir``.

    Frozen so the per-task instance is safe to pass through hook
    callbacks without anyone smuggling a mutated ``state_dir`` into a
    later stage.  Every property is a pure derivation off ``state_dir``;
    the IO methods ([`read_effective`][terok_shield.state.StateBundle.read_effective],
    [`read_effective_ips`][terok_shield.state.StateBundle.read_effective_ips],
    [`read_denied_ips`][terok_shield.state.StateBundle.read_denied_ips],
    [`ensure_dirs`][terok_shield.state.StateBundle.ensure_dirs]) bundle
    the small handful of read-and-compose / setup helpers that previously
    floated as free functions taking ``state_dir`` repeatedly.
    """

    state_dir: Path

    # ── OCI hook paths ──────────────────────────────────────

    @property
    def ruleset(self) -> Path:
        """Path to the pre-generated nft ruleset file."""
        return self.state_dir / "ruleset.nft"

    # ── Network configuration ──────────────────────────────

    @property
    def upstream_dns(self) -> Path:
        """Path to the persisted upstream DNS address."""
        return self.state_dir / "upstream.dns"

    @property
    def dns_tier(self) -> Path:
        """Path to the persisted DNS tier value."""
        return self.state_dir / "dns.tier"

    def read_dns_tier(self) -> DnsTier | None:
        """The tier ``pre_start`` recorded for this container, or ``None`` when there is none.

        ``None`` means the container was never shielded, or the file is not a
        tier name; a retired name reads as the tier it named.
        """
        try:
            return DnsTier.parse(self.dns_tier.read_text().strip())
        except (OSError, ValueError):  # absent, or non-UTF-8 content
            return None

    def read_rotation_risk(self) -> RotationRisk | None:
        """The [`RotationRisk`][terok_shield.state.RotationRisk] of this bundle, computed on read.

        ``None`` when the container was never shielded, when its policy
        names nothing a rotation can hurt, and when the bundle cannot be read
        — a warning must never be what breaks a launch or a status poll.
        """
        tier = self.read_dns_tier()
        if tier is None:
            return None
        try:
            return self.read_effective().rotation_risk(tier)
        except (OSError, ValueError):  # unreadable, or a policy line the grammar rejects
            return None

    @property
    def network_mode(self) -> Path:
        """Path to the persisted rootless network mode (``pasta``/``slirp4netns``).

        Detected once at ``pre_start`` and read back by ``HookMode.refresh``,
        which derives the ruleset's gateway addresses from it — a restart
        rebuilds the bundle without paying for a ``podman info`` probe, and
        cannot pick a mode the running container was not launched with.
        """
        return self.state_dir / "network.mode"

    def read_network_mode(self) -> str:
        """The rootless network mode ``pre_start`` recorded, or ``""`` when there is none.

        A read that must never fail a caller: an absent or unreadable file
        reads as no mode, the way [`read_dns_tier`][terok_shield.state.StateBundle.read_dns_tier]
        treats its own.
        """
        try:
            return self.network_mode.read_text().strip()
        except (OSError, ValueError):  # absent, or non-UTF-8 content
            return ""

    @property
    def network_gateways(self) -> Path:
        """Path to the gateways a slirp4netns container launched with: ``"<IPv4> <IPv6>"``.

        Recorded once at ``pre_start``, from the ``containers.conf`` of that
        moment.  A running container keeps the gateway it started with, so
        every later reader takes it from here — see
        [`read_gateways`][terok_shield.state.StateBundle.read_gateways].
        """
        return self.state_dir / "network.gateways"

    def record_gateways(self, gateway_v4: str, gateway_v6: str) -> None:
        """Record the gateways the container launches with; pasta has none to record."""
        if gateway_v4 or gateway_v6:
            self.network_gateways.write_text(f"{gateway_v4} {gateway_v6}\n")
        else:
            self.network_gateways.unlink(missing_ok=True)

    def read_gateways(self) -> tuple[str, str]:
        """The ``(IPv4, IPv6)`` gateways the container launched with — ``("", "")`` but under slirp4netns.

        Only slirp4netns has gateways, so only a slirp4netns bundle reads the
        record.  The ruleset opens the host-service ports at them and
        refuses the rest of the host's loopback there, above t10.

        Raises:
            RuntimeError: A slirp4netns bundle without the record — prepared
                before the record existed.  Guessing the gateway from
                ``containers.conf`` now could open the wrong address, so the
                task must be re-created.
        """
        if self.read_network_mode() != "slirp4netns":
            return "", ""
        try:
            gateway_v4, gateway_v6 = self.network_gateways.read_text().split()
        except (OSError, ValueError) as exc:  # absent, unreadable or malformed
            raise RuntimeError(
                f"{self.state_dir} records no slirp4netns gateways — the bundle predates "
                "them; re-create the task"
            ) from exc
        return gateway_v4, gateway_v6

    def host_loopback(self) -> frozenset[str]:
        """The addresses that reach the host's own loopback from this container.

        What ``host.containers.internal`` names under the recorded network
        mode: pasta's constant map, or the gateways a slirp4netns container
        launched with ([`host_loopback_addresses`][terok_shield.podman_info.network.host_loopback_addresses]).
        """
        mode = self.read_network_mode()
        return host_loopback_addresses(mode, self.read_gateways())

    @property
    def loopback_ports(self) -> Path:
        """Path to the per-container host-loopback TCP ports list.

        Written by ``HookMode.pre_start`` from the caller-supplied
        ``ShieldConfig.loopback_ports`` (the per-container triple of
        gate / token-broker / ssh-signer ports the supervisor binds).
        Read back by ``shield_up`` / ``shield_down`` when they rebuild
        the nft ruleset — so a fresh ``Shield`` constructed without
        the override still emits the correct
        ``tcp dport <p> ip daddr 10.0.2.2 accept`` rules.
        """
        return self.state_dir / "loopback.ports"

    def read_loopback_ports(self) -> tuple[int, ...]:
        """Read persisted loopback ports; empty tuple when the file is absent."""
        if not self.loopback_ports.is_file():
            return ()
        return tuple(
            int(line.strip())
            for line in self.loopback_ports.read_text().splitlines()
            if line.strip()
        )

    def read_effective_loopback_ports(self) -> tuple[int, ...]:
        """Every host-loopback port the ruleset preamble opens, from both sources.

        The supervisor's ports persisted in ``loopback.ports`` come first, then
        the ``+localhost:PORT`` grants authored across the policy tiers —
        deduplicated, order preserved.  The ruleset builder reads this, not
        the file alone, so a profile's host-service grant reaches the preamble.
        """
        ports = (*self.read_loopback_ports(), *self.read_effective().localhost_ports())
        return tuple(dict.fromkeys(ports))

    # ── v15 tiered policy bundle ────────────────────────────

    @property
    def policy_dir(self) -> Path:
        """Directory holding the per-tier ``+``/``-`` policy files."""
        return self.state_dir / POLICY_DIR

    def tier_path(self, tier: str) -> Path:
        """Path to one tier's policy file (``tier`` is a [`TIER_FILES`][terok_shield.state.TIER_FILES] key)."""
        return self.policy_dir / TIER_FILES[tier]

    @property
    def policy_live(self) -> Path:
        """Path to the runtime overlay (``shield allow``/``deny`` append here)."""
        return self.policy_dir / LIVE_FILE

    @property
    def resolved_cache(self) -> Path:
        """Derived per-container cache of resolved allow IPs (the t40 set seed).

        Separate from the authored ``policy/`` tiers so resolution can be
        reused across task starts and invalidated independently — keyed on
        [`policy_mtime`][terok_shield.state.StateBundle.policy_mtime].
        """
        return self.state_dir / "resolved.ips"

    @property
    def override_resolved(self) -> Path:
        """Derived per-container cache of the t10 override names' addresses (part of the t10 seed).

        The t10 override sits *above* the security-deny tier and is a separate
        nft set, so it is resolved and cached apart from the allow tiers.
        Statically resolved at pre_start — break-glass entries are rare and
        specific, and dnsmasq interception would populate t40 (below the deny),
        defeating the override.  Keyed by name, one line each
        ([`read_name_resolution`][terok_shield.state.read_name_resolution]):
        every override carries its own expiry, and an address can only be
        timed to the expiry of the override that resolved to it.
        """
        return self.state_dir / "override_resolved.ips"

    @property
    def project_resolved(self) -> Path:
        """Derived per-container cache of the t40 project names' addresses (the pinned-allow seed).

        What the host answered for each name of the project tier when the
        policy was last written — resolved statically on every DNS tier, as
        the override names are, because a pinned allow is held to exact
        addresses.  Keyed by name, one line each
        ([`read_name_resolution`][terok_shield.state.read_name_resolution]):
        an entry that carries a port pairs its own name's addresses with it.
        A name that answers nothing at a refresh keeps the addresses it had.
        """
        return self.state_dir / "project_resolved.ips"

    @property
    def override_expiry(self) -> Path:
        """Derived: the expiring t10 addresses and their deadlines, for the OCI hook to time.

        Written beside ``ruleset.nft``, which keeps only the overrides that
        never expire.  The hook turns each deadline into the seconds left when
        it applies the ruleset, so a start that replays an old ruleset never
        re-grants an override past its expiry.
        """
        return self.state_dir / OVERRIDE_EXPIRY_FILE_NAME

    @property
    def change_lock(self) -> Path:
        """The lock file [`change`][terok_shield.state.StateBundle.change] holds.

        Empty; only its ``flock`` matters.  Created on first use.
        """
        return self.state_dir / "change.lock"

    def change(self) -> contextlib.AbstractContextManager[None]:
        """Hold the container's lock for one change to its posture or its policy.

        A change reads the policy, moves the running ruleset to it and
        records what it did.  Two changes interleaved would each act on a
        policy the other just changed: a revoked address back in the kernel,
        a rebuild that seeds a deny the operator lifted, an allow recorded in
        an overlay that another verb then overwrote.  So every change holds
        this lock from its first read of the policy through its last write.
        That is a live allow, deny and lift, a grant and a revoke, a table
        rebuild from the posture it reads, a reset, the timed window, and
        each group of files an authoring writes.

        The lock is held for kernel and file work only.  Names are resolved
        and dnsmasq is restarted outside it, so a revoke or a deny never
        waits on a resolver.  Quarantine takes no lock: it reads no policy,
        and it must never wait.

        The lock is an exclusive ``flock`` on
        [`change_lock`][terok_shield.state.StateBundle.change_lock],
        reentrant on one thread, and released when the outermost block ends,
        however it ends.

        Raises:
            RuntimeError: When there is no state directory to hold the lock:
                no bundle, so nothing to change.
        """
        return _exclusive(self.change_lock)

    @contextlib.contextmanager
    def undone_on_failure(self, *, dnsmasq_conf: bool) -> Iterator[None]:
        """Leave the runtime denies and what a start replays as they were when the block fails.

        The files are copied before the block changes them.  So the way back
        is a rename: it needs no space on a full disk, and a cache comes back
        with its age.

        *dnsmasq_conf* says whether the block writes that file too.  A reload
        for another verdict can write it meanwhile, because a reload does not
        hold the lock, and its config must stay.
        """
        files = [self.live_deny_resolved, self.policy_live, self.ruleset, self.override_expiry]
        if dnsmasq_conf:
            files.append(self.dnsmasq_conf)
        with tempfile.TemporaryDirectory(
            dir=self.state_dir, prefix=".undo.", ignore_cleanup_errors=True
        ) as spare:
            kept = {path: shutil.copy2(path, spare) for path in files if path.is_file()}
            try:
                yield
            except BaseException:
                for path in files:
                    if path in kept:
                        os.replace(kept[path], path)
                    else:
                        path.unlink(missing_ok=True)
                raise

    @property
    def authoring_lock(self) -> Path:
        """The lock file [`authoring`][terok_shield.state.StateBundle.authoring] holds.

        Empty; only its ``flock`` matters.  Created on first use.
        """
        return self.state_dir / "authoring.lock"

    def authoring(self) -> contextlib.AbstractContextManager[None]:
        """Hold the container's authoring lock: one launch, restart refresh or reload at a time.

        An authoring writes every tier from its caller's data, resolves the
        names, and writes the files a start replays.  A reload then rebuilds
        the running ruleset from them.  Two authorings interleaved could pair
        the tiers of one caller with the addresses the other resolved, and
        publish a policy that neither asked for.  So each holds this lock
        from its first tier through its last step, the lookups included.

        Only an authoring takes it.  The live verbs take
        [`change`][terok_shield.state.StateBundle.change] alone, so none of
        them waits on the resolver of an authoring.  An authoring takes
        ``change`` inside this lock, for each group of files it writes and
        for the rebuild of a reload, and never the other way round.

        Raises:
            RuntimeError: When there is no state directory to hold the lock.
        """
        return _exclusive(self.authoring_lock)

    @property
    def deny_resolved(self) -> Path:
        """Derived per-container cache of the security tier's resolved IPs (part of the t20 seed).

        Denied domains must reach the packet filter as addresses: the deny
        set is what survives a ``shield down`` (the down posture keeps enforcing it),
        and an address-level deny also catches direct-IP access that never
        consults the DNS plane.  Statically resolved at pre_start on every
        DNS tier, cached apart from the allow-side ``resolved.ips`` so the
        two invalidate independently — and apart from
        [`live_deny_resolved`][terok_shield.state.StateBundle.live_deny_resolved],
        so these addresses stay attributable to the security tier.

        Keyed by name, one line each
        ([`read_name_resolution`][terok_shield.state.read_name_resolution]): a
        refresh in which one name answers nothing keeps that name's addresses
        while the others take their new ones, so a single timed-out lookup
        never drops a vault host out of the t20 set.
        """
        return self.state_dir / "deny_resolved.ips"

    @property
    def live_deny_resolved(self) -> Path:
        """Derived cache of the addresses the runtime overlay's denied names resolve to.

        The other half of the t20 seed.  Kept apart from
        [`deny_resolved`][terok_shield.state.StateBundle.deny_resolved] so
        each address keeps its provenance: the security tier's are what tier
        authority checks a live allow against, these stem from the
        operator's own runtime denies, which a live allow may lift.  Keyed by
        name like its sibling, with the same rule: a name that answers nothing
        at a refresh keeps the addresses it had.
        """
        return self.state_dir / "live_deny_resolved.ips"

    def policy_mtime(self) -> float:
        """Newest mtime among the policy files (``0.0`` when none exist yet).

        Feeds the resolver's content-aware freshness check: a resolved cache
        older than this means the authored allowlist changed since we resolved.
        """
        mtimes = [
            p.stat().st_mtime
            for p in (*(self.tier_path(t) for t in TIER_FILES), self.policy_live)
            if p.is_file()
        ]
        return max(mtimes, default=0.0)

    def read_tier(self, path: Path) -> list[PolicyEntry]:
        """Parse one policy file; an absent file is an empty tier."""
        return parse_policy(path.read_text()) if path.is_file() else []

    def write_tier(self, tier: str, content: str) -> None:
        """Write a tier file only when *content* differs, and atomically.

        Skipping no-op writes preserves the file's mtime, which the resolver's
        content-aware freshness keys on — so an unchanged allowlist stays a
        cache hit across task starts instead of forcing a re-resolution.

        The new text goes to a temp file renamed over the tier, so a write
        that fails — a full disk — leaves the tier as it was.  A live grant
        the tier cannot record can then say what the next rebuild seeds in
        its place: the earlier record, whole, never a torn line.
        """
        path = self.tier_path(tier)
        if not path.is_file() or path.read_text() != content:
            _replace_text(path, content)

    def write_ruleset(self, text: str) -> None:
        """Publish the complete ruleset atomically for a concurrent container start."""
        _replace_text(self.ruleset, text)

    def write_dnsmasq_conf(self, text: str) -> None:
        """Replace the dnsmasq config atomically.

        The next rewrite reads the listen address off this file, and the
        container's start reads the file whole.  A write that fails part-way
        leaves the config as it was, so neither reads a torn one.
        """
        _replace_text(self.dnsmasq_conf, text)

    def read_effective(self) -> EffectivePolicy:
        """Read and compose every tier into an [`EffectivePolicy`][terok_shield.state.EffectivePolicy]."""
        return EffectivePolicy(
            override=self.read_tier(self.tier_path("override")),
            security_deny=self.read_tier(self.tier_path("security_deny")),
            provider_allow=self.read_tier(self.tier_path("provider_allow")),
            project_allow=self.read_tier(self.tier_path("project_allow")),
            live=self.read_tier(self.policy_live),
        )

    def overlay_set(self, action: Action, *targets: str) -> None:
        """Upsert ``{action}{target}`` for each of *targets* into the runtime overlay (``policy/live``).

        The targets are validated through the parser, and written as one: a
        malformed domain/IP raises with none of them on record.  Any prior
        entry for one of them, however it is spelled, is dropped first, so a
        later ``shield allow`` flips an earlier ``deny`` (and vice-versa)
        rather than stacking.

        An allow also edits the cache of what denied names resolved to, or a
        rebuild would bring the deny back after the flip.  An allowed name
        leaves it with all its addresses.  An allowed address leaves the
        answers of every denied name, but only until the name is resolved
        again: the deny of the name then holds the address again.  To keep
        the address, allow the name.
        """
        entries = [entry for (entry,) in (parse_policy(f"{action}{target}") for target in targets)]
        named = [entry.target for entry in entries]
        kept = [
            entry
            for entry in self.read_tier(self.policy_live)
            if not any(_same_target(entry.target, target) for target in named)
        ]
        if action == "+":
            self._forget_deny_answers(set(named))
        _replace_text(self.policy_live, render_policy([*kept, *entries]))

    def live_denies_of(self, target: str, addresses: Iterable[str] = ()) -> list[PolicyEntry]:
        """The operator's own runtime denies of *target*: its ``-`` entries in the overlay.

        A runtime deny of a name leaves two kinds of entry on every DNS
        tier: ``-name`` and one ``-address`` for each address the name
        had then.  So the entries for *target* and for each of *addresses*,
        which are what the target resolves to now, all count.  A target is
        compared the way the shield compares targets: a network by the
        network it names, a name in any case.
        """
        return _denies_of(self.read_tier(self.policy_live), (target, *addresses))

    def lift_live_denies(self, target: str, addresses: Iterable[str] = ()) -> list[PolicyEntry]:
        """Drop the operator's own runtime denies of *target* from the bundle; return the entries dropped.

        The entries are the ones
        [`live_denies_of`][terok_shield.state.StateBundle.live_denies_of]
        finds.  The line of a dropped name leaves
        [`live_deny_resolved`][terok_shield.state.StateBundle.live_deny_resolved]
        too, or the deny set would still be seeded from it.  The cache is
        written before the overlay, so it never post-dates the policy: a
        cache newer than its policy counts as fresh, and the lines that stay
        are as old as they were.  A cache in the flat form keeps no names, so
        it stays as it is and denies until the next refresh writes it again.
        Every ``+`` entry stays and none is added: a lift grants nothing.
        When no entry matches, no file is written.
        """
        entries = self.read_tier(self.policy_live)
        dropped = _denies_of(entries, (target, *addresses))
        if not dropped:
            return []
        self._forget_deny_answers({entry.target for entry in dropped if not is_ip(entry.target)})
        _replace_text(self.policy_live, render_policy([e for e in entries if e not in dropped]))
        return dropped

    def _forget_deny_answers(self, lifted: set[str]) -> None:
        """Take *lifted* out of the deny cache before the overlay is published.

        A name goes with all its answers, an address goes from the answers of
        every name.  The flat form has only addresses.
        """
        cached = _read_cached_ips(self.live_deny_resolved)
        kept: list[str] = []
        for line in cached:
            head, *answers = line.split()
            left = [ip for ip in answers if ip not in lifted]
            if head.lower() not in lifted and (left or not answers):
                kept.append(" ".join([head, *left]))
        if kept != cached:
            _replace_text(self.live_deny_resolved, "".join(f"{line}\n" for line in kept))

    def upsert_override(self, target: str, expires: str, *, reason: str) -> None:
        """Record ``+target %expires=… %reason=…`` in the t10 tier, replacing any earlier entry for *target*.

        The live break-glass path's record
        ([`override_entry`][terok_shield.state.override_entry] builds the
        line): the tier is what every rebuild re-seeds the override set from,
        so the grant survives a ``shield down``/``up``.  A grant writes it
        once the kernel holds what it seeded, so the tier never records a
        grant the kernel did not take.  The tier as it stands is read afresh
        for the write, and only *target*'s entries change in it — every one
        [`override_entries`][terok_shield.state.StateBundle.override_entries]
        finds for it, however spelled, gives way; a write that fails leaves it
        as it was ([`write_tier`][terok_shield.state.StateBundle.write_tier]).
        The tier stays the orchestrator's to author, though — the next
        ``refresh`` rewrites it from the orchestrator's own policy.
        """
        entry = override_entry(target, expires, reason=reason)
        tier = self.read_tier(self.tier_path("override"))
        self.write_tier("override", render_policy(_upserted(tier, entry)))

    def override_entries(self, target: str) -> list[PolicyEntry]:
        """Every t10 entry recorded for *target*, in force or not.

        *target* matches the way the shield compares targets: an IP or CIDR by
        the network it names, a name case-insensitively.  The entries may come
        from a live grant
        ([`upsert_override`][terok_shield.state.StateBundle.upsert_override])
        or from the orchestrator's authored ``shield.override``.  The tier
        does not tell the two apart, and a revoke ends either.
        """
        return [
            entry
            for entry in self.read_tier(self.tier_path("override"))
            if _same_target(entry.target, target)
        ]

    def remove_override(self, target: str) -> list[PolicyEntry]:
        """Drop every t10 entry for *target* from the tier; return the entries dropped.

        The revoke path's record, and the counterpart of
        [`upsert_override`][terok_shield.state.StateBundle.upsert_override].
        Every rebuild re-seeds the override set from this tier, so once the
        entry is gone no ``shield down``/``up`` re-opens it.  The tier is
        still the orchestrator's to author: the next ``refresh`` rewrites it
        from the orchestrator's own policy, and an override authored there
        comes back.  Matching follows
        [`override_entries`][terok_shield.state.StateBundle.override_entries].
        When nothing matches, the file is not written.
        """
        entries = self.read_tier(self.tier_path("override"))
        kept = [entry for entry in entries if not _same_target(entry.target, target)]
        if len(kept) < len(entries):
            self.write_tier("override", render_policy(kept))
        return [entry for entry in entries if _same_target(entry.target, target)]

    # ── dnsmasq runtime ────────────────────────────────────

    @property
    def dnsmasq_conf(self) -> Path:
        """Path to the generated dnsmasq configuration file."""
        return self.state_dir / DNSMASQ_CONF_FILE_NAME

    @property
    def dnsmasq_pid(self) -> Path:
        """Path to the dnsmasq PID file (PID is in the container netns)."""
        return self.state_dir / DNSMASQ_PID_FILE_NAME

    @property
    def dnsmasq_command(self) -> Path:
        """Path to the symbolic or explicitly configured dnsmasq launch choice."""
        return self.state_dir / DNSMASQ_COMMAND_FILE_NAME

    @property
    def dnsmasq_bin(self) -> Path:
        """Path to the live dnsmasq executable identity, never a launch choice."""
        return self.state_dir / DNSMASQ_BIN_FILE_NAME

    @property
    def dnsmasq_log(self) -> Path:
        """Path to the dnsmasq query log (consumed by ``shield watch``)."""
        return self.state_dir / "dnsmasq.log"

    @property
    def resolv_conf(self) -> Path:
        """Path to the resolv.conf bind-mounted over ``/etc/resolv.conf`` on every tier."""
        return self.state_dir / "resolv.conf"

    # ── Container identity and observability ────────────────

    @property
    def container_id(self) -> Path:
        """Path to the persisted podman container ID file."""
        return self.state_dir / "container.id"

    def read_container_id(self) -> str | None:
        """The short container id the OCI hook recorded, or ``None`` when there is none.

        The hook writes it at ``createRuntime``, cut from the OCI state's full
        id.  ``None`` means the container has not started under the hook yet,
        or the file holds something that is not a podman id.
        """
        try:
            recorded = self.container_id.read_text().strip()
        except (OSError, ValueError):  # absent, or non-UTF-8 content
            return None
        if not SAFE_CONTAINER_ID.fullmatch(recorded):
            return None
        return recorded[:SHORT_ID_LEN].lower()

    @property
    def reader_pid(self) -> Path:
        """Path where the bridge hook tracks the live NFLOG reader PID."""
        return self.state_dir / "reader.pid"

    @property
    def reader_log(self) -> Path:
        """Path where the NFLOG reader says why it could not start, or ended."""
        return self.state_dir / "reader.log"

    @property
    def audit(self) -> Path:
        """Path to the per-container audit log."""
        return self.state_dir / "audit.jsonl"

    @property
    def audit_flag(self) -> Path:
        """Path to the creation-time audit flag (``true`` / ``false``).

        Written once, at ``pre_start``, from the config the container was
        created with — the same value its ``audit_enabled`` annotation
        carries.  The NFLOG reader runs inside the container's netns and
        reads no config, so this file is how it learns the operator's
        choice; a harvest reads it back to tell "audit was off" apart from
        "nothing to harvest".
        """
        return self.state_dir / "audit.enabled"

    def read_audit_enabled(self) -> bool:
        """Whether audit was on when this container was created.

        Only an explicit ``false`` says off.  An absent or unreadable flag
        reads as on: the shield's default, and how a bundle that never
        recorded the flag behaved.
        """
        try:
            return self.audit_flag.read_text().strip() != "false"
        except (OSError, ValueError):  # absent, or non-UTF-8 content
            return True

    @property
    def meta_path(self) -> Path:
        """Persisted-meta-path pointer file under ``state_dir``.

        Mirrors the resource-side ``META_PATH_FILE_NAME`` constant — one
        filename on both sides of the hook boundary so package code that
        reads it (``Shield.up()``/``down()``) and resource code that
        writes it (the bridge ``createRuntime`` hook) can never drift
        on path convention.
        """
        return self.state_dir / "meta_path"

    # ── State readers ──────────────────────────────────────

    def read_denied_ips(self) -> set[str]:
        """The tier-20 security-deny set seed: literal denied IPs + resolved denied domains.

        Unions the current literal ``-`` IPs (security-deny tier + runtime
        overlay) with both statically resolved caches —
        [`deny_resolved`][terok_shield.state.StateBundle.deny_resolved] and
        [`live_deny_resolved`][terok_shield.state.StateBundle.live_deny_resolved].
        This is what ``shield down``/``up`` repopulate the deny set from — a
        denied *domain* must keep denying by address across every rebuild, or
        the down posture would silently un-deny it.
        """
        effective = self.read_effective()
        answers = _read_resolved_addresses(
            self.live_deny_resolved, denied_names=set(effective.live_deny_targets())
        )
        return (
            _canonical_ips(effective.deny_ips())
            | set(_read_resolved_addresses(self.deny_resolved))
            | set(answers)
        )

    def read_live_denied_ips(self) -> set[str]:
        """The operator's own runtime denies, by address — the part of t20 a live allow may lift.

        The literal ``-`` IPs and CIDRs of ``policy/live`` plus the addresses
        its denied names resolved to.  The security tier's addresses are not
        among them, and nothing a live allow does takes them out of the set.
        """
        denies = [e for e in self.read_tier(self.policy_live) if e.action == "-"]
        answers = _read_resolved_addresses(
            self.live_deny_resolved, denied_names=set(domain_targets(denies))
        )
        return _canonical_ips(ip_targets(denies)) | set(answers)

    def read_security_tier(self, extra_addresses: Iterable[str] = ()) -> SecurityTier:
        """The t20 security tier this bundle records, as a [`SecurityTier`][terok_shield.state.SecurityTier] matcher.

        Names and literal addresses come from ``policy/20-security-deny``; the
        resolved addresses from
        [`deny_resolved`][terok_shield.state.StateBundle.deny_resolved], plus
        *extra_addresses* — a fresher resolution of the same names, for a
        caller on a tier where a vault host's address can rotate past the
        launch-time cache.  The runtime overlay stays out: its denies are the
        operator's to lift.
        """
        denies = [e for e in self.read_tier(self.tier_path("security_deny")) if e.action == "-"]
        addresses = [
            *ip_targets(denies),
            *_read_resolved_addresses(self.deny_resolved),
            *extra_addresses,
        ]
        return SecurityTier(
            names=tuple(_dedup(domain_targets(denies))),
            addresses=tuple(_dedup(addresses)),
        )

    def read_effective_ips(self) -> list[str]:
        """The tier-40 project-allow set seed: resolved allow IPs minus denied.

        Unions the derived [`resolved_cache`][terok_shield.state.StateBundle.resolved_cache]
        (literal allow IPs plus resolved allow-domains, refreshed at pre_start)
        with the policy tiers' current literal allow IPs — so a runtime
        ``shield allow`` of a raw IP survives a ``shield up`` rebuild even
        before the next resolution — then subtracts the denied IPs.
        """
        eff = self.read_effective()
        denied = set(eff.deny_ips())
        seed = [ip for ip in _read_cached_ips(self.resolved_cache) if ip not in denied]
        return _dedup(seed + eff.effective_ips())

    def read_pinned_allows(self) -> list[PinnedAllow]:
        """The pinned-allow set seed: each project allow held to exact addresses, with those addresses.

        The project tier's entries that no deny names
        ([`pinned_entries`][terok_shield.state.EffectivePolicy.pinned_entries]),
        with the addresses the
        [`project_resolved`][terok_shield.state.StateBundle.project_resolved]
        cache holds for their names ([`pinned_allows`][terok_shield.state.pinned_allows]).
        A deny wins twice.  By name, here: a denied target pins nothing.  By
        address, in the ruleset: the deny set sits above the pinned allow, so
        an address another deny holds stays refused, and no address is
        subtracted here.  Every rebuild re-seeds the sets from here — they
        hold no learned state.
        """
        entries = self.read_effective().pinned_entries()
        return pinned_allows(entries, read_name_resolution(self.project_resolved) or {})

    def pins_of(self, target: str) -> list[PinnedAllow]:
        """What the project tier's allows of *target* pin when no deny names it.

        These are the pins a lift can restore, not a reading of the running
        sets.  The target is compared as targets are: a name in any case,
        a network by the network it names.
        """
        entries = [e for e in self.read_effective().project_allow if _same_target(e.target, target)]
        return pinned_allows(entries, read_name_resolution(self.project_resolved) or {})

    def read_override_ips(self, now: float | None = None) -> list[str]:
        """The tier-10 override set seed's addresses at *now* — see [`read_override_seeds`][terok_shield.state.StateBundle.read_override_seeds]."""
        return [seed.address for seed in self.read_override_seeds(now)]

    def read_override_seeds(
        self,
        now: float | None = None,
        *,
        policy: EffectivePolicy | None = None,
        resolution: Mapping[str, Sequence[str]] | None = None,
    ) -> list[OverrideSeed]:
        """The tier-10 override set seed at *now*: every address a still-valid override may open.

        Literal ``+`` override IPs come from the tier itself, the addresses of
        override names from the name-keyed
        [`override_resolved`][terok_shield.state.StateBundle.override_resolved]
        cache.  Each address carries the deadline of the override that named
        it — the latest one when several did, however each spelled it, none
        at all when any of them never expires.  Overrides that already ran
        out are left out
        ([`active_override`][terok_shield.state.EffectivePolicy.active_override]),
        and so are addresses another seed covers, which an interval set would
        refuse.  Denies are *not* subtracted — the whole point of an override
        is to sit above the security-deny tier.

        What no override may open is left out too, whichever path refreshed
        the cache: the host's own loopback under the recorded network mode,
        and the hard-deny floor
        ([`read_override_refusals`][terok_shield.state.StateBundle.read_override_refusals]
        says which).  A grant checks its own target's fresh answer, yet it
        re-resolves the other names too, and so do a refresh and a rebuild
        over a stale cache — a name rebound onto the slirp4netns gateway must
        not ride into t10 on any of them.

        *policy* stands in for the policy the bundle records, *resolution*
        for its override cache: a live grant seeds the t10 tier as it will
        leave it ([`with_override`][terok_shield.state.EffectivePolicy.with_override]),
        from the answers it resolved, before the tier or the cache records
        anything.  The network mode is the bundle's either way.
        """
        moment = time.time() if now is None else now
        deadlines: dict[str, float | None] = {}
        for entry, address, barred in self._override_addresses(moment, policy, resolution):
            if barred is None:
                deadline = _deadline(entry)
                deadlines[address] = (
                    _later(deadlines[address], deadline) if address in deadlines else deadline
                )
        return _disjoint(deadlines)

    def read_override_refusals(self, now: float | None = None) -> list[str]:
        """One line for each address a still-valid override names that no override may open.

        The other half of
        [`read_override_seeds`][terok_shield.state.StateBundle.read_override_seeds]:
        the host's own loopback and the hard-deny floor sit above t10, so the
        seed leaves them out, and these lines say so.  A name rebound onto one
        of them is worth an operator's attention — that is what a DNS
        rebinding of a break-glass name looks like.
        """
        moment = time.time() if now is None else now
        return [
            f"t10 override {entry.target} reaches {address}, {barred}: no override opens it, "
            "so the t10 set leaves it out"
            for entry, address, barred in self._override_addresses(moment)
            if barred is not None
        ]

    def _override_addresses(
        self,
        now: float,
        policy: EffectivePolicy | None = None,
        resolution: Mapping[str, Sequence[str]] | None = None,
    ) -> Iterator[tuple[PolicyEntry, str, str | None]]:
        """Each still-valid override with every address it names, and why none may open it.

        A literal IP or CIDR names itself, a name the addresses *resolution*
        holds for it — the override cache's, when it is ``None``; a
        ``+localhost:PORT`` grant names none.  The third item is ``None`` for
        an address an override may open.  The overrides are *policy*'s, the
        recorded policy's when it is ``None``.
        """
        if resolution is None:
            resolution = read_name_resolution(self.override_resolved) or {}
        host = self.host_loopback()
        effective = self.read_effective() if policy is None else policy
        for entry in effective.active_override(now):
            if entry.target == LOCALHOST:
                continue
            named = [entry.target] if is_ip(entry.target) else resolution.get(entry.target, [])
            for address in filter(None, map(_canonical_ip, named)):
                yield entry, address, _never_overridden(address, host)

    # ── Setup ──────────────────────────────────────────────

    def ensure_dirs(self) -> None:
        """Create the state directory and its required subdirectories.

        Both directories are forced to
        [`STATE_DIR_MODE`][terok_shield.state.STATE_DIR_MODE]
        (``0o700``) on every call — the OCI hook rejects anything
        looser, and a prior run under a permissive ``umask`` (Fedora's
        default ``0o002`` is a common offender) would otherwise leave
        the bundle stranded.
        """
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.chmod(STATE_DIR_MODE)
        self.policy_dir.mkdir(parents=True, exist_ok=True)
        self.policy_dir.chmod(STATE_DIR_MODE)


def recorded_dns_tier(state_dir: Path) -> DnsTier | None:
    """The DNS tier a shielded container launched with, read from *state_dir*.

    Thin public wrapper over
    [`StateBundle.read_dns_tier`][terok_shield.state.StateBundle.read_dns_tier]
    so callers that only want the tier need not know the bundle layout.
    """
    return StateBundle(state_dir).read_dns_tier()


def recorded_container_id(state_dir: Path) -> str | None:
    """The short id of the container shielded from *state_dir*, as its OCI hook recorded it.

    The 12-character short id is the one key every per-container surface
    shares: the NFLOG reader stamps it on each event, and the clearance hub
    keys its socket and its mute by it.  A caller that holds only the state
    dir — a task's orchestrator — names the container exactly as those
    surfaces do, instead of by a podman name they have never seen.  Thin
    public wrapper over
    [`StateBundle.read_container_id`][terok_shield.state.StateBundle.read_container_id],
    like [`recorded_dns_tier`][terok_shield.state.recorded_dns_tier];
    ``None`` until the container's first start.
    """
    return StateBundle(state_dir).read_container_id()


def recorded_rotation_risk(state_dir: Path) -> RotationRisk | None:
    """What the DNS tier of the container shielded from *state_dir* pins to resolved addresses.

    A file read — the recorded tier and the authored policy — computed on
    read, so an orchestrator shows the same warning the shield logs without
    a ``Shield`` or a container to ask: at launch, in a task pane, after a
    posture change.  Thin public wrapper over
    [`StateBundle.read_rotation_risk`][terok_shield.state.StateBundle.read_rotation_risk],
    like [`recorded_dns_tier`][terok_shield.state.recorded_dns_tier]; ``None``
    when nothing is at risk or nothing was recorded.
    """
    return StateBundle(state_dir).read_rotation_risk()
