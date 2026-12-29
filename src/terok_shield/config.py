# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shield configuration types, enums, and mode protocol.

Defines the vocabulary shared across the entire codebase: what a shield
configuration looks like, what modes and states exist, and what contract
a mode backend must satisfy.
"""

from __future__ import annotations

import enum
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

# ── OCI annotation keys ─────────────────────────────────

# Delimiter for list-valued annotations (profiles).
# Podman ≤4.9.x registers --annotation as StringSliceVar (pflag), which
# splits values on commas.  Fixed in 5.0.0 (containers/podman#20945).
# Colons are safe across all versions.
ANNOTATION_LIST_SEP = ":"

ANNOTATION_KEY = "terok.shield.profiles"
ANNOTATION_NAME_KEY = "terok.shield.name"
ANNOTATION_STATE_DIR_KEY = "terok.shield.state_dir"
ANNOTATION_VERSION_KEY = "terok.shield.version"
ANNOTATION_AUDIT_ENABLED_KEY = "terok.shield.audit_enabled"
ANNOTATION_UPSTREAM_DNS_KEY = "terok.shield.upstream_dns"
ANNOTATION_DNS_TIER_KEY = "terok.shield.dns_tier"


# ── DNS tier ────────────────────────────────────────────


class DnsTier(enum.Enum):
    """How domain allowlists reach the nft allow sets.

    DNSMASQ_LIVE: dnsmasq with ``--nftset`` adds every answered address to the
        allow sets before the reply reaches the workload.  Follows IP rotation,
        covers subdomains, accepts wildcard entries, names blocked domains.
    DNSMASQ_STATIC: a dnsmasq built without nftset support.  The allow sets are
        resolved once at launch; the query log still names blocked domains.
    LOOKUP: no dnsmasq.  The allow sets are resolved once at launch with
        ``dig`` or ``drill``.
    GETENT: no dnsmasq and no lookup tool.  The allow sets are resolved once
        at launch with ``getent hosts``.
    """

    DNSMASQ_LIVE = "dnsmasq-live"
    DNSMASQ_STATIC = "dnsmasq-static"
    LOOKUP = "lookup"
    GETENT = "getent"

    @property
    def live(self) -> bool:
        """True when the allow sets follow DNS answers as they arrive."""
        return self is DnsTier.DNSMASQ_LIVE

    @property
    def runs_dnsmasq(self) -> bool:
        """True when a per-container dnsmasq serves the container's DNS."""
        return self in (DnsTier.DNSMASQ_LIVE, DnsTier.DNSMASQ_STATIC)

    @property
    def hint(self) -> str:
        """What a degraded tier lacks and what restores the live one; empty for the live tier."""
        return _TIER_HINTS.get(self, "")

    @classmethod
    def parse(cls, recorded: str) -> DnsTier | None:
        """The tier a recorded name means; ``None`` for a name that is not a tier.

        A retired name reads as the tier it named, so a container recorded under
        it restarts instead of being recreated.
        """
        try:
            return cls(_RETIRED_TIER_NAMES.get(recorded, recorded))
        except ValueError:
            return None


_TIER_HINTS = {
    DnsTier.DNSMASQ_STATIC: (
        "This dnsmasq has no nftset support, so allow sets are fixed at launch. "
        "A dnsmasq built with nftset support restores live resolution."
    ),
    DnsTier.LOOKUP: (
        "No dnsmasq: allow sets are fixed at launch and blocked connections show "
        "IP addresses only. Install dnsmasq with nftset support for live resolution."
    ),
    DnsTier.GETENT: (
        "No dnsmasq and no dig: allow sets are fixed at launch through getent and "
        "blocked connections show IP addresses only. "
        "Install dnsmasq with nftset support for live resolution."
    ),
}
"""The operator-facing line for each degraded tier."""

_RETIRED_TIER_NAMES = {"dig": "lookup", "dnsmasq": "dnsmasq-live"}
"""Recorded tier names that a rename retired, mapped to the current name."""

WILDCARDS_NEED_LIVE_TIER = (
    "Wildcard entries need live DNS resolution, and this host runs the {tier} tier: {names}. "
    "Use an allowlist without wildcard entries, or install dnsmasq with nftset support."
)
"""Launch refusal for a ``*.`` entry on a tier that resolves names once."""


def detect_dns_tier(
    has: Callable[[str], bool], *, dnsmasq_usable: bool = False, nftset: bool = False
) -> DnsTier:
    """The best tier the host supports.

    Args:
        has: Says whether a named tool exists on the host (``dig``, ``drill``).
        dnsmasq_usable: A dnsmasq binary was found and can read its config
            from the state directory.
        nftset: That dnsmasq is built with nftset support.
    """
    if dnsmasq_usable:
        return DnsTier.DNSMASQ_LIVE if nftset else DnsTier.DNSMASQ_STATIC
    if has("dig") or has("drill"):
        return DnsTier.LOOKUP
    return DnsTier.GETENT


# ── Shield mode and state ───────────────────────────────


class ShieldMode(enum.Enum):
    """Operating mode for the shield firewall.

    Currently only HOOK is supported.  Future modes (e.g. bridge)
    will add members here.
    """

    HOOK = "hook"


class ShieldState(enum.Enum):
    """Per-container shield state, derived from the live nft ruleset.

    QUARANTINE: Total network blackout — all traffic dropped, dropped traffic logged.
    UP: Normal enforcing mode (deny-all with allowlists).
    DOWN: Accept-by-default posture, private-range protection retained (RFC 1918 + RFC 6598 + RFC 4193).
    DISENGAGED: Accept-everything posture — no deny set, no private-range or hard-deny reject.
    OFFLINE: No ruleset found (container stopped or unshielded).
    ERROR: Ruleset present but unrecognised.

    [`confirmed_posture`][terok_shield.config.ShieldModeBackend.confirmed_posture],
    which a live allow and a revoke route on, keeps OFFLINE for a container podman says runs
    no process — stopped, or gone.  A running container whose ruleset could
    not be read, or that carries none (unshielded), is ERROR there.
    """

    QUARANTINE = "quarantine"
    UP = "up"
    DOWN = "down"
    DISENGAGED = "disengaged"
    OFFLINE = "offline"
    ERROR = "error"


@dataclass(frozen=True)
class ShieldReading:
    """One reading of a container's live ruleset: its posture and its timed window.

    Both come out of a single ``nft -T list table`` — the listing that
    classifies the posture already holds the window set — so a caller that
    shows both (a status line, a task pane) pays for one netns entry, not two,
    and never pairs a posture with a window read a moment apart.

    Attributes:
        state: The posture the listing classifies as.
        bypass_remaining: Whole seconds left on the timed allow-all window
            (``0`` in its last second), or ``None`` when none is open.  Only the
            UP chain reads the window set, so any other posture reads ``None``.
    """

    state: ShieldState
    bypass_remaining: int | None = None


@dataclass(frozen=True)
class OverrideRevocation:
    """What revoking a break-glass override closed, and when the revoke takes hold.

    Returned by [`Shield.revoke_override`][terok_shield.Shield.revoke_override].
    An operator told that a break-glass ended needs two things a bare success
    would hide.  A running container drops the override at once, while a
    stopped one only stops opening it at its next start.  And an address the
    override held can stay reachable above the security tier through another
    override that covers it — a range, say — which a revoke of this one
    leaves alone.  So the addresses are split into the ones closed and the
    ones still open.

    Attributes:
        target: The domain, IP or CIDR whose override ended, as its tier entry
            recorded it.
        closed: The addresses the override held that no t10 element admits
            any more.
        kept: The addresses the override held that another override still in
            force admits above the security tier, because it covers them.
        live: True when the container was running, so its ruleset no longer
            holds the override now; False when podman said no process runs
            for it — it is stopped, or gone — so the revoke applies from its
            next start.
    """

    target: str
    closed: tuple[str, ...] = ()
    kept: tuple[str, ...] = ()
    live: bool = True


# ── ShieldRuntime ───────────────────────────────────────


class ShieldRuntime(enum.Enum):
    """Container runtime category — drives DNS-reachability assumptions.

    DEFAULT: crun / runc / youki.  The container shares the netns,
        so dnsmasq on ``127.0.0.1`` is reachable directly.
    KRUN: libkrun microVM.  The guest has its own loopback isolated
        from the netns, so dnsmasq must bind to a link-local address
        on netns ``lo`` that the guest can reach via passt.
    """

    DEFAULT = "default"
    KRUN = "krun"

    @classmethod
    def from_runtime_name(cls, name: str | None) -> ShieldRuntime:
        """Map a podman ``--runtime <name>`` string (or ``None``) to the enum.

        Centralises the wire-format vocabulary so callers don't repeat
        ``"krun" → KRUN`` mappings inline.  Anything other than
        ``"krun"`` (including ``None`` and unknown runtime names) maps
        to ``DEFAULT`` — the loopback-shared-with-netns assumption holds
        for every runtime shield has been tested against besides krun.
        """
        return cls.KRUN if name == "krun" else cls.DEFAULT


# ── ShieldConfig ────────────────────────────────────────


@dataclass(frozen=True)
class ShieldConfig:
    """Per-container shield configuration.

    The library is a pure function of its inputs.  Given a
    ``ShieldConfig`` with ``state_dir``, it writes to that directory
    and nowhere else.  No env-var reading, no config-file parsing.
    """

    state_dir: Path
    mode: ShieldMode = ShieldMode.HOOK
    default_profiles: tuple[str, ...] = ()
    """Profiles to compose when a call's *profiles* argument is ``None``; empty composes no profile."""
    loopback_ports: tuple[int, ...] = ()
    audit_enabled: bool = True
    profiles_dir: Path | None = None
    runtime: ShieldRuntime = ShieldRuntime.DEFAULT
    dns_cache_dir: Path | None = None
    """Resolved-allowlist cache shared across containers.

    The one deliberate exception to the state_dir-only rule: many tasks with the
    same allowlist share one resolve.  ``None`` selects
    [`dns_cache_dir`][terok_shield.paths.dns_cache_dir] under the shield state
    root.  Only the tiers that resolve at launch use it.
    """
    bypass_duration: str = "5m"
    """How long the timed allow-all window stays open when a caller names no duration.

    An nft timeout (``30s``, ``5m``, ``2h``).  The kernel closes the window when
    the element expires, so nothing outlives the timeout it was opened with.
    """
    dnsmasq_path: Path | None = None
    """The dnsmasq binary to run; ``None`` finds one on the current host PATH.

    Set it for a dnsmasq built outside the distro package, for example one
    built with nftset support in the operator's home.
    """


# ── ShieldModeBackend protocol ──────────────────────────


@runtime_checkable
class ShieldModeBackend(Protocol):
    """Strategy protocol for shield mode implementations.

    Each concrete backend (e.g. ``HookMode``) provides the full
    lifecycle: per-container firewalling, live allow/deny, posture
    transitions, and preview.
    """

    def pre_start(
        self,
        container: str,
        profiles: list[str],
        *,
        security_deny: Sequence[str] = (),
        provider_allow: Sequence[str] = (),
        project_allow: Sequence[str] = (),
        override: Sequence[str] = (),
    ) -> list[str]:
        """Prepare for container start; return extra podman args.

        *security_deny* / *provider_allow* / *project_allow* / *override* are the
        caller-generated t20 / t30 / t40 / t10 tiers
        (see [`Shield.pre_start`][terok_shield.Shield.pre_start]).
        """
        ...

    def refresh(
        self,
        container: str,
        profiles: list[str],
        *,
        security_deny: Sequence[str] = (),
        provider_allow: Sequence[str] = (),
        project_allow: Sequence[str] = (),
        override: Sequence[str] = (),
    ) -> None:
        """Recompute an existing container's policy bundle before a plain restart.

        Same tier data as
        [`pre_start`][terok_shield.config.ShieldModeBackend.pre_start], no
        launch half — rewrites tiers, caches, and pre-applied artifacts only.
        """
        ...

    def reload(
        self,
        container: str,
        profiles: list[str],
        *,
        security_deny: Sequence[str] = (),
        provider_allow: Sequence[str] = (),
        project_allow: Sequence[str] = (),
        override: Sequence[str] = (),
    ) -> ShieldState:
        """Apply the caller's current policy to a container now, in the posture it holds.

        [`refresh`][terok_shield.config.ShieldModeBackend.refresh], and for a
        running container a rebuild of its ruleset from the refreshed bundle.
        Returns the posture, which stays as it was.
        """
        ...

    def resolve(self, *, force: bool = False) -> list[str]:
        """Re-resolve the authored policy into its static-resolution caches.

        Rewrites no tier; *force* re-resolves even when a cache is fresh.
        """
        ...

    def check_security_tier(self, target: str, ips: Sequence[str]) -> None:
        """Raise when the t20 security tier refuses *target* (by name, suffix or any of *ips*)."""
        ...

    def allow_ip(self, container: str, *ips: str) -> None:
        """Allow *ips* on a running container, all or none; one in the security tier is refused."""
        ...

    def allow_offline(self, target: str, ips: Sequence[str] = ()) -> None:
        """Record an allow of *target* and *ips*, its addresses, for a stopped container's next start."""
        ...

    def allow_domain(self, container: str, domain: str) -> None:
        """Live-allow a domain (reload dnsmasq if active)."""
        ...

    def lift_deny(self, container: str, target: str, ips: Sequence[str]) -> ShieldState | None:
        """Lift the operator's own runtime deny of *target* and grant nothing; return the posture, ``None`` when no deny held it."""
        ...

    def override(self, container: str, target: str, expires: str, *, reason: str) -> list[str]:
        """Break glass for *target* on a running container until *expires* runs out, for *reason*; return its addresses."""
        ...

    def revoke_override(self, container: str, target: str) -> OverrideRevocation:
        """End *target*'s break-glass now, ahead of its expiry; raise when none is in force."""
        ...

    def deny_ip(self, container: str, ip: str) -> None:
        """Deny an IP on a container, in its running ruleset when it has one."""
        ...

    def deny_domain(self, container: str, domain: str, ips: Sequence[str] = ()) -> None:
        """Deny a domain and *ips*, the addresses it has now (reload dnsmasq if active)."""
        ...

    def list_rules(self, container: str) -> str:
        """Return the current nft rules for a running container."""
        ...

    def shield_down(self, container: str, *, disengaged: bool = False) -> None:
        """Switch a container to the DOWN posture."""
        ...

    def shield_quarantine(self, container: str) -> None:
        """Total network blackout — drop all traffic."""
        ...

    def shield_up(self, container: str) -> None:
        """Restore normal deny-all mode for a container."""
        ...

    def shield_reset(self, container: str) -> None:
        """Forget learned allow-set state, keeping the authored policy seeds."""
        ...

    def shield_state(self, container: str) -> ShieldState:
        """Query a container's shield state from the live ruleset."""
        ...

    def confirmed_posture(self, container: str) -> ShieldState:
        """The posture allow and revoke route on: OFFLINE only when podman says no process runs.

        A container podman has no record of runs no process either.  A
        running one whose ruleset could not be read, or that carries none,
        is ERROR.  When podman cannot say whether it runs, a RuntimeError is
        raised before anything changes.
        """
        ...

    def inspect(self, container: str) -> ShieldReading:
        """Read the posture and the timed window's countdown from one ruleset listing."""
        ...

    def arm_window(self, container: str, timeout: str) -> None:
        """Open the timed allow-all window for *timeout*; refused outside the UP posture."""
        ...

    def disarm_window(self, container: str) -> None:
        """Close the timed allow-all window now."""
        ...

    def preview(
        self, *, down: bool = False, disengaged: bool = False, profiles: Sequence[str] = ()
    ) -> str:
        """Generate the ruleset without applying it, composing *profiles* in."""
        ...
