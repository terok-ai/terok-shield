# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the HookMode class."""

import errno
import fcntl
import itertools
import json
import logging
import os
import re
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from threading import Event, get_ident
from typing import Any
from unittest import mock
from urllib.parse import unquote

import pytest
from terok_util import SetupCheck, SetupRequiredError, SetupStatus

from terok_shield.config import (
    ANNOTATION_AUDIT_ENABLED_KEY,
    ANNOTATION_STATE_DIR_KEY,
    DnsTier,
    OverrideRevocation,
    ShieldConfig,
    ShieldReading,
    ShieldRuntime,
    ShieldState,
)
from terok_shield.dns import dnsmasq
from terok_shield.dns.resolver import DnsResolver
from terok_shield.hooks.mode import (
    _BUNDLE_ALONE_CHANGED,
    OVERRIDE_NEEDS_RULESET,
    WINDOW_NEEDS_UP,
    HookMode,
    _covered,
)
from terok_shield.nft.constants import (
    CONTAINER_HOST_ALIAS,
    DNSMASQ_BIND_DEFAULT,
    DNSMASQ_BIND_KRUN,
    NFT_TABLE,
    PASTA_DNS,
    PASTA_HOST_LOOPBACK_MAP,
    TIER_PROJECT_ALLOW,
    TIER_PROJECT_SEED,
    TIER_SECURITY_DENY,
)
from terok_shield.nft.rules import (
    RulesetBuilder,
    add_deny_elements_dual,
    add_elements_dual,
    add_learned_elements_dual,
    flush_pinned_sets,
    flush_sets,
)
from terok_shield.policy import LOCALHOST, expiry_deadline
from terok_shield.run import ExecError, ShieldNeedsSetup
from terok_shield.state import (
    SecurityTierRefusal,
    ShieldRefusal,
    StateBundle,
    read_name_resolution,
)

from ..testfs import DNSMASQ_SBIN
from ..testnet import (
    ANY_IPV4,
    ANY_IPV6,
    AWS_IMDS_V4,
    BROAD_CIDR_8,
    CONTAINER_HOSTNAME,
    DOCKER_HOSTNAME,
    IPV6_CLOUDFLARE,
    IPV6_VERBOSE,
    IPV6_VERBOSE_CANONICAL,
    KRUN_DNSMASQ_BIND,
    LAN_DOMAIN,
    LAN_HOST,
    LOCALHOST_GRANT,
    LOCALHOST_GRANT_PORT,
    PINNED_PORT,
    RFC1918_CIDR_10,
    RFC1918_CIDR_192,
    RFC1918_HOST,
    SLIRP4NETNS_DNS,
    SLIRP4NETNS_GATEWAY,
    SLIRP4NETNS_GATEWAY_V6,
    TEST_CUSTOM_CIDR_192,
    TEST_CUSTOM_GATEWAY_192,
    TEST_DOMAIN,
    TEST_DOMAIN2,
    TEST_IP1,
    TEST_IP2,
    TEST_IP3,
    TEST_IP4,
    TEST_IP99,
    TEST_NET1,
    TEST_NET1_HOST,
    VAULT_HOST,
    VAULT_SUBDOMAIN,
)
from .helpers import write_lines

# Modern podman info JSON — hooks-dir persists (>= 5.6.0), pasta default
_MODERN_PODMAN_INFO = json.dumps(
    {"host": {"rootlessNetworkCmd": "pasta"}, "version": {"Version": "5.8.0"}}
)
# dnsmasq --version output with nftset support compiled in
_DNSMASQ_VERSION_NFTSET = (
    "Dnsmasq version 2.92  Copyright (c) 2000-2025 Simon Kelley\n"
    "Compile time options: IPv6 GNU-getopt DBus no-UBus i18n IDN2 DHCP DHCPv6 "
    "no-Lua TFTP conntrack ipset nftset auth DNSSEC loop-detect inotify dumpfile\n"
)
_DNSMASQ_VERSION_NO_NFTSET = _DNSMASQ_VERSION_NFTSET.replace(" nftset ", " no-nftset ")

ConfigFactory = Callable[..., ShieldConfig]


@dataclass
class HookModeHarness:
    """A ``HookMode`` instance plus its config and mock collaborators."""

    mode: HookMode
    config: ShieldConfig
    runner: mock.MagicMock
    audit: mock.MagicMock
    dns: mock.MagicMock
    profiles: mock.MagicMock
    ruleset: mock.MagicMock


HookModeHarnessFactory = Callable[..., HookModeHarness]


@pytest.fixture
def make_hook_mode(make_config: ConfigFactory) -> HookModeHarnessFactory:
    """Create a ``HookMode`` with mock collaborators."""

    def _make_hook_mode(
        config: ShieldConfig | None = None,
        *,
        runner: mock.MagicMock | None = None,
        audit: mock.MagicMock | None = None,
        dns: mock.MagicMock | None = None,
        profiles: mock.MagicMock | None = None,
        ruleset: mock.MagicMock | None = None,
    ) -> HookModeHarness:
        config = config or make_config()
        if runner is None:
            runner = mock.MagicMock()
            runner.podman_inspect.return_value = "aabbccddee11223344556677"
        audit = audit or mock.MagicMock()
        dns = dns or mock.MagicMock()
        profiles = profiles or mock.MagicMock()
        ruleset = ruleset or mock.MagicMock()
        return HookModeHarness(
            mode=HookMode(
                config=config,
                runner=runner,
                audit=audit,
                dns=dns,
                profiles=profiles,
                ruleset=ruleset,
            ),
            config=config,
            runner=runner,
            audit=audit,
            dns=dns,
            profiles=profiles,
            ruleset=ruleset,
        )

    return _make_hook_mode


def _annotation_value(args: list[str], key: str) -> str:
    """Extract an annotation value from the podman args returned by pre_start()."""
    prefix = f"{key}="
    for index, arg in enumerate(args[:-1]):
        if arg == "--annotation" and args[index + 1].startswith(prefix):
            return args[index + 1][len(prefix) :]
    raise AssertionError(f"annotation not found: {key}")


def _set_euid(monkeypatch: pytest.MonkeyPatch, value: int) -> None:
    """Patch ``os.geteuid()`` for rootless/rootful pre_start tests."""
    monkeypatch.setattr("os.geteuid", lambda: value)


def test_hook_mode_stores_collaborators(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """Construction keeps the injected collaborators and config."""
    config = make_config()
    runner = mock.MagicMock()
    audit = mock.MagicMock()
    dns = mock.MagicMock()
    profiles = mock.MagicMock()
    ruleset = mock.MagicMock()
    harness = make_hook_mode(
        config=config,
        runner=runner,
        audit=audit,
        dns=dns,
        profiles=profiles,
        ruleset=ruleset,
    )

    # HookMode intentionally has no public collaborator accessors; this
    # white-box test verifies constructor wiring directly.
    assert harness.mode._config is config
    assert harness.mode._runner is runner
    assert harness.mode._audit is audit
    assert harness.mode._dns is dns
    assert harness.mode._profiles is profiles
    assert harness.mode._ruleset is ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_uses_pasta_for_rootless_mode(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() uses pasta and loopback flags in rootless mode."""
    _set_euid(monkeypatch, 1000)
    harness = make_hook_mode(config=make_config(loopback_ports=(8080,)))
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

    args = harness.mode.pre_start("test", ["dev-standard"])

    network_arg = args[args.index("--network") + 1]
    assert network_arg.startswith("pasta:")
    assert "--map-host-loopback" in network_arg
    assert PASTA_HOST_LOOPBACK_MAP in network_arg
    assert "-T," not in network_arg

    add_host_arg = args[args.index("--add-host") + 1]
    assert add_host_arg == f"{CONTAINER_HOSTNAME}:{PASTA_HOST_LOOPBACK_MAP}"
    assert f"{DOCKER_HOSTNAME}:{PASTA_HOST_LOOPBACK_MAP}" in args


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_installs_hooks_and_creates_state_dirs(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() installs OCI hook files and state directories."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"])

    assert not (config.state_dir / "hooks").exists()
    assert not (config.state_dir / "terok-shield-hook").exists()


@pytest.mark.parametrize(
    ("config_kwargs", "annotation_key", "expected_value"),
    [
        pytest.param(
            {}, ANNOTATION_STATE_DIR_KEY, lambda cfg: str(cfg.state_dir.resolve()), id="state-dir"
        ),
        pytest.param(
            {"audit_enabled": False},
            ANNOTATION_AUDIT_ENABLED_KEY,
            lambda _cfg: "false",
            id="audit-enabled",
        ),
    ],
)
@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_includes_expected_annotations(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    config_kwargs: dict[str, object],
    annotation_key: str,
    expected_value: Callable[[ShieldConfig], str],
) -> None:
    """pre_start() includes the expected state and audit annotations."""
    _set_euid(monkeypatch, 0)
    harness = make_hook_mode(config=make_config(**config_kwargs))
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    args = harness.mode.pre_start("test", ["dev-standard"])
    assert _annotation_value(args, annotation_key) == expected_value(harness.config)


@pytest.mark.parametrize("audit_enabled", [True, False], ids=["audit-on", "audit-off"])
@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_records_the_audit_flag_in_the_bundle(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    audit_enabled: bool,
) -> None:
    """The NFLOG reader reads no config: the creation-time audit choice reaches it in the bundle.

    The bundle flag and the annotation carry the same value, so the reader
    and anything reading the annotation never disagree.
    """
    _set_euid(monkeypatch, 0)
    harness = make_hook_mode(config=make_config(audit_enabled=audit_enabled))
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    args = harness.mode.pre_start("test", ["dev-standard"])

    bundle = StateBundle(harness.config.state_dir)
    assert bundle.read_audit_enabled() is audit_enabled
    assert bundle.audit_flag.read_text().strip() == _annotation_value(
        args, ANNOTATION_AUDIT_ENABLED_KEY
    )


_DENY_FLUSH = (
    f"flush set {NFT_TABLE} t20_security_deny_v4\nflush set {NFT_TABLE} t20_security_deny_v6\n"
)
"""The start of every swap of the deny set, and all of it when nothing is denied."""


@pytest.mark.parametrize(
    ("verb", "ip", "expected"),
    [
        (
            "allow_ip",
            TEST_IP1,
            f"add element {NFT_TABLE} t40_project_allow_v4 {{ {TEST_IP1} }}\n{_DENY_FLUSH}",
        ),
        (
            "allow_ip",
            IPV6_CLOUDFLARE,
            f"add element {NFT_TABLE} t40_project_allow_v6 {{ {IPV6_CLOUDFLARE} }}\n{_DENY_FLUSH}",
        ),
        (
            "deny_ip",
            TEST_IP1,
            f"{_DENY_FLUSH}add element {NFT_TABLE} t20_security_deny_v4 {{ {TEST_IP1} }}\n",
        ),
    ],
    ids=["allow-ipv4", "allow-ipv6", "deny-ipv4"],
)
def test_allow_and_deny_are_one_nft_transaction(
    make_hook_mode: HookModeHarnessFactory, verb: str, ip: str, expected: str
) -> None:
    """Both swap the deny set, and an allow first adds to its family's policy set, in one call each."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.LOOKUP)

    getattr(harness.mode, verb)("test-ctr", ip)

    assert _stdins(harness) == [expected]


def test_allow_persists_and_deduplicates_overlay(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """allow_ip() records ``+ip`` in the overlay without duplicate lines."""
    harness = make_hook_mode(config=make_config())
    _launched(harness.config.state_dir, DnsTier.LOOKUP)

    harness.mode.allow_ip("test-ctr", TEST_IP1)
    harness.mode.allow_ip("test-ctr", TEST_IP1)

    lines = StateBundle(harness.config.state_dir).policy_live.read_text().splitlines()
    assert lines.count(f"+{TEST_IP1}") == 1


@pytest.mark.parametrize(("ip", "fam"), [(TEST_IP1, "v4"), (IPV6_CLOUDFLARE, "v6")])
def test_allow_ip_seeds_only_the_untimed_set_on_the_live_tier(
    make_hook_mode: HookModeHarnessFactory, ip: str, fam: str
) -> None:
    """An address dnsmasq also learns keeps its independent policy grant."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)

    harness.mode.allow_ip("test-ctr", ip)

    assert _stdins(harness) == [
        f"add element {NFT_TABLE} t40_project_seed_{fam} {{ {ip} }}\n{_DENY_FLUSH}",
    ]


@pytest.mark.parametrize("verb", ["allow_ip", "shield_reset"])
def test_no_grant_or_flush_without_a_recorded_dns_tier(
    make_hook_mode: HookModeHarnessFactory, verb: str
) -> None:
    """Without the tier, t40_project_allow could hold either policy or DNS answers."""
    harness = make_hook_mode()
    with pytest.raises(RuntimeError, match="no persisted DNS tier"):
        if verb == "allow_ip":
            harness.mode.allow_ip("test-ctr", TEST_IP1)
        else:
            harness.mode.shield_reset("test-ctr")
    harness.runner.nft_via_nsenter.assert_not_called()


def test_allow_ip_propagates_a_failed_grant_without_lifting_the_deny(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A refused write is not a missing set: report it without probing the table."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", TEST_IP1)
    harness.runner.nft_via_nsenter.side_effect = _NFT_REFUSED

    with pytest.raises(ExecError) as raised:
        harness.mode.allow_ip("test-ctr", TEST_IP1)

    assert raised.value is _NFT_REFUSED
    harness.runner.nft_via_nsenter.assert_called_once()
    assert TEST_IP1 in bundle.read_denied_ips()


@pytest.mark.parametrize(
    ("ruleset", "said"),
    [
        pytest.param(RulesetBuilder().build_up(), "reload", id="mixed-table"),
        pytest.param(RulesetBuilder.build_quarantine(), "no .* allow sets", id="quarantine"),
    ],
)
def test_allow_ip_on_a_live_ruleset_without_policy_seeds_leaves_the_deny_in_place(
    make_hook_mode: HookModeHarnessFactory, ruleset: str, said: str
) -> None:
    """An old table takes no permanent grant until a reload separates its sets, a quarantine none."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", TEST_IP1)
    harness.runner.nft_via_nsenter.side_effect = [_NO_SUCH_SET, ruleset]

    with pytest.raises(ShieldRefusal, match=said):
        harness.mode.allow_ip("test-ctr", TEST_IP1)

    _refused_grant, listing = _nft_calls(harness)
    assert "list" in listing
    assert TEST_IP1 in bundle.read_denied_ips()


@pytest.mark.parametrize("listing", ["", RulesetBuilder.build_quarantine()])
def test_reset_does_not_mistake_a_missing_policy_table_for_the_old_layout(
    make_hook_mode: HookModeHarnessFactory,
    listing: str,
) -> None:
    """No allow sets means there is no policy to reload."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    harness.runner.nft_via_nsenter.return_value = listing
    with pytest.raises(RuntimeError, match="no running project allow sets"):
        harness.mode.shield_reset("test-ctr")
    assert not any(_stdins(harness))


def test_allow_ip_writes_no_timeout_without_dnsmasq_tier(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """allow_ip() writes a plain element where the set has no timeout to outlast."""
    harness = make_hook_mode(config=make_config())
    sd = harness.config.state_dir.resolve()
    StateBundle(sd).dns_tier.write_text(f"{DnsTier.LOOKUP.value}\n")

    harness.mode.allow_ip("test-ctr", TEST_IP1)

    (grant,) = _stdins(harness)
    assert f"{{ {TEST_IP1} }}" in grant


@pytest.mark.parametrize("preallow", [True, False], ids=["allowed-ip-flips", "fresh-deny"])
def test_deny_persists_to_overlay(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    preallow: bool,
) -> None:
    """deny_ip() records ``-ip`` in the overlay regardless of source."""
    harness = make_hook_mode(config=make_config())
    bundle = StateBundle(harness.config.state_dir)
    if preallow:
        bundle.overlay_set("+", TEST_IP1)

    harness.mode.deny_ip("test-ctr", TEST_IP1)

    assert TEST_IP1 in bundle.read_denied_ips()
    assert TEST_IP1 not in bundle.read_effective_ips()


def test_allow_after_deny_clears_deny(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """allow_ip() flips a denied IP back to allowed in the overlay."""
    harness = make_hook_mode(config=make_config())
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_IP1)
    bundle.overlay_set("-", TEST_IP2)

    harness.mode.allow_ip("test-ctr", TEST_IP1)
    denied = bundle.read_denied_ips()
    assert TEST_IP1 not in denied
    assert TEST_IP2 in denied


def _deny_swap(*denied: str) -> str:
    """The one nft transaction that makes *denied* the running deny set."""
    return flush_sets(TIER_SECURITY_DENY) + add_deny_elements_dual(sorted(denied))


def _deny_swaps(harness: HookModeHarness) -> list[str]:
    """Every swap of the running deny set, in order: the last part of the transaction that has one."""
    head = flush_sets(TIER_SECURITY_DENY)
    return [stdin[stdin.index(head) :] for stdin in _stdins(harness) if head in stdin]


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(ExecError(["nft"], 1, "Error: Operation not permitted"), id="nft-refuses"),
        pytest.param(OSError("nft is gone"), id="nft-does-not-run"),
    ],
)
def test_a_deny_that_nft_refuses_is_an_error_with_the_deny_on_record(
    make_hook_mode: HookModeHarnessFactory, failure: Exception
) -> None:
    """The caller hears that the running container is not denied yet, and what applies the deny.

    Nothing else happens or is logged: a clearance popup shows the first lines of stderr.
    A repeated deny sends the swap again: the bundle cannot say that it is still owed.
    """
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    harness.runner.podman_inspect.return_value = "4242"
    harness.runner.nft_via_nsenter.side_effect = failure

    with pytest.raises(
        RuntimeError, match=f"deny of {TEST_IP1}.*next shield up or down.*could not swap the deny"
    ):
        harness.mode.deny_ip("test-ctr", TEST_IP1)

    harness.audit.log_event.assert_not_called()
    assert TEST_IP1 in bundle.read_denied_ips()
    assert TEST_IP1 in bundle.ruleset.read_text()
    harness.runner.nft_via_nsenter.side_effect = None
    harness.runner.nft_via_nsenter.reset_mock()
    harness.mode.deny_ip("test-ctr", TEST_IP1)
    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1)]


@pytest.mark.parametrize(
    ("owner", "step"),
    [
        pytest.param(StateBundle, "overlay_set", id="the-overlay"),
        pytest.param(HookMode, "_write_ruleset", id="the-ruleset"),
    ],
)
@pytest.mark.parametrize(
    ("verb", "target"),
    [
        pytest.param("deny_ip", (TEST_IP1,), id="an-address"),
        pytest.param("deny_domain", (TEST_DOMAIN, [TEST_IP1]), id="a-name"),
    ],
)
def test_a_deny_that_cannot_be_written_still_closes_the_running_container(
    make_hook_mode: HookModeHarnessFactory, verb: str, target: tuple, owner: type, step: str
) -> None:
    """nft needs no file, so a full disk keeps nothing open that the operator closed."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_IP2)

    with (
        mock.patch.object(owner, step, side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        getattr(harness.mode, verb)("test-ctr", *target)

    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1, TEST_IP2)]
    harness.audit.log_event.assert_not_called()


def test_a_deny_that_reaches_neither_the_disk_nor_nft_reports_both(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The operator must know that the container is still open."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.LOOKUP)
    harness.runner.nft_via_nsenter.side_effect = _NFT_REFUSED

    with (
        mock.patch.object(StateBundle, "overlay_set", side_effect=OSError("disk full")),
        pytest.raises(
            RuntimeError,
            match="^disk full; and nft could not close test-ctr either: .*not permitted",
        ),
    ):
        harness.mode.deny_ip("test-ctr", TEST_IP1)


def test_a_deny_that_cannot_be_written_closes_what_the_project_pins_for_the_name_too(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The name can have moved since the launch that pinned it."""
    harness, _bundle = _pinning_a_name(make_hook_mode, make_config)

    with (
        mock.patch.object(StateBundle, "overlay_set", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN, [RFC1918_HOST])

    assert _stdins(harness) == [_deny_swap(LAN_HOST, RFC1918_HOST)]


@pytest.mark.parametrize(
    "damaged",
    [
        pytest.param("policy_live", id="the-overlay"),
        pytest.param("live_deny_resolved", id="the-cache"),
    ],
)
def test_a_deny_closes_the_running_container_also_when_the_bundle_cannot_be_read(
    make_hook_mode: HookModeHarnessFactory, damaged: str
) -> None:
    """Without the other denies there is no set to swap in, so the address joins the running one."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    getattr(bundle, damaged).write_bytes(b"\xff")

    with pytest.raises(ValueError):
        harness.mode.deny_ip("test-ctr", TEST_IP1)

    assert _stdins(harness) == [add_deny_elements_dual([TEST_IP1])]


def test_an_allow_that_cannot_be_recorded_leaves_the_running_sets_alone(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """nft has the allow by then, and a repeat records it."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.LOOKUP)

    with (
        mock.patch.object(StateBundle, "overlay_set", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        harness.mode.allow_ip("test-ctr", TEST_IP1)

    (granted,) = _stdins(harness)
    assert granted.endswith(_deny_swap())


@pytest.mark.parametrize(
    ("posture", "denied"),
    [
        pytest.param(ShieldState.OFFLINE, True, id="stopped"),
        pytest.param(ShieldState.QUARANTINE, True, id="quarantine"),
        pytest.param(ShieldState.ERROR, False, id="running-without-a-ruleset"),
        pytest.param(RuntimeError("podman cannot say"), False, id="podman-cannot-say"),
        pytest.param(OSError("podman does not run"), False, id="podman-does-not-run"),
    ],
)
def test_a_deny_needs_a_deny_set_only_where_something_gets_out(
    make_hook_mode: HookModeHarnessFactory, posture: ShieldState | Exception, denied: bool
) -> None:
    """A stopped container takes the deny at its next start, and a quarantine drops everything."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    harness.runner.nft_via_nsenter.side_effect = _NO_SUCH_SET

    with mock.patch.object(HookMode, "confirmed_posture", side_effect=[posture]):
        if denied:
            harness.mode.deny_ip("test-ctr", TEST_IP1)
        else:
            with pytest.raises(RuntimeError, match="could not swap the deny set"):
                harness.mode.deny_ip("test-ctr", TEST_IP1)

    assert TEST_IP1 in bundle.ruleset.read_text()


def test_a_denied_range_takes_the_place_of_the_address_inside_it(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """Both stay on record, so an allow of the range leaves the address denied."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)

    harness.mode.deny_ip("test-ctr", TEST_NET1_HOST)
    harness.mode.deny_ip("test-ctr", TEST_NET1)
    assert bundle.read_denied_ips() == {TEST_NET1_HOST, TEST_NET1}
    harness.mode.allow_ip("test-ctr", TEST_NET1)

    assert _deny_swaps(harness) == [_deny_swap(ip) for ip in (TEST_NET1_HOST, TEST_NET1)] + [
        _deny_swap(TEST_NET1_HOST)
    ]


def test_allow_ip_refuses_an_address_that_a_denied_range_still_holds(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The deny set sits above the allow sets, so the grant would open nothing."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    denies = f"-{TEST_NET1}\n-{ANY_IPV4}\n-{TEST_NET1_HOST}\n-{IPV6_CLOUDFLARE}\n"
    bundle.policy_live.write_text(denies)

    with pytest.raises(ShieldRefusal, match=f"allow {ANY_IPV4} to lift that deny"):
        harness.mode.allow_ip("test-ctr", TEST_NET1_HOST)

    harness.runner.nft_via_nsenter.assert_not_called()
    assert bundle.policy_live.read_text() == denies


@pytest.mark.parametrize(
    ("covered", "error"),
    [
        pytest.param(TEST_NET1_HOST, f"stays refused.*allow {TEST_NET1}", id="denied-range"),
        pytest.param(TEST_IP2, "security-tier address", id="security-tier"),
        pytest.param(f"{IPV6_CLOUDFLARE}%eth0", "Invalid IP/CIDR", id="zone"),
    ],
)
def test_allow_ip_checks_every_address_before_it_sends_any(
    make_hook_mode: HookModeHarnessFactory, covered: str, error: str
) -> None:
    """One address that cannot open refuses all of them: nothing is sent or recorded."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    bundle.policy_live.write_text(denies := f"-{TEST_NET1}\n-{TEST_IP3}\n")

    with pytest.raises((RuntimeError, ValueError), match=error):
        harness.mode.allow_ip("test-ctr", TEST_IP3, covered)

    harness.runner.nft_via_nsenter.assert_not_called()
    assert bundle.policy_live.read_text() == denies


def test_allow_ip_takes_all_addresses_and_lifts_their_denies_in_one_transaction(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The grants of both families and the swap of the deny set go to nft together."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    for denied in (TEST_IP1, TEST_IP2):
        bundle.overlay_set("-", denied)

    harness.mode.allow_ip("test-ctr", TEST_IP1, IPV6_CLOUDFLARE)

    assert _stdins(harness) == [
        add_elements_dual(TIER_PROJECT_ALLOW, [TEST_IP1, IPV6_CLOUDFLARE]) + _deny_swap(TEST_IP2)
    ]
    assert bundle.policy_live.read_text().splitlines() == [
        f"-{TEST_IP2}",
        f"+{TEST_IP1}",
        f"+{IPV6_CLOUDFLARE}",
    ]
    assert TEST_IP1 in bundle.ruleset.read_text()


@pytest.mark.parametrize(
    ("tier", "seed"),
    [(DnsTier.LOOKUP, TIER_PROJECT_ALLOW), (DnsTier.DNSMASQ_LIVE, TIER_PROJECT_SEED)],
    ids=["lookup", "dnsmasq-live"],
)
@pytest.mark.parametrize(
    ("held", "wanted", "outermost"),
    [
        pytest.param(TEST_NET1_HOST, TEST_NET1, TEST_NET1, id="range-over-a-host"),
        pytest.param(TEST_NET1, TEST_NET1_HOST, TEST_NET1, id="host-inside-a-range"),
    ],
)
def test_allow_ip_seeds_the_policy_set_again_when_nft_finds_an_overlap(
    make_hook_mode: HookModeHarnessFactory,
    tier: DnsTier,
    seed: str,
    held: str,
    wanted: str,
    outermost: str,
) -> None:
    """One transaction holds the whole policy with the new grant, and the swap that lifts its deny."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, tier)
    for allowed in (held, IPV6_CLOUDFLARE):
        bundle.overlay_set("+", allowed)
    bundle.overlay_set("-", wanted)
    harness.runner.nft_via_nsenter.side_effect = [_OVERLAPS, ""]

    harness.mode.allow_ip("test-ctr", wanted)

    assert _stdins(harness) == [
        add_elements_dual(seed, [wanted]) + _deny_swap(),
        flush_sets(seed) + add_elements_dual(seed, [outermost, IPV6_CLOUDFLARE]) + _deny_swap(),
    ]
    assert bundle.read_denied_ips() == set()
    assert f"+{wanted}" in bundle.policy_live.read_text().splitlines()


def test_allow_ip_that_nft_refuses_twice_records_nothing(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The second transaction can fail too, and the deny stays on record then."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_IP1)
    harness.runner.nft_via_nsenter.side_effect = [_OVERLAPS, _NFT_REFUSED, ""]

    with pytest.raises(ExecError, match="not permitted"):
        harness.mode.allow_ip("test-ctr", TEST_IP1)
    assert bundle.policy_live.read_text() == f"-{TEST_IP1}\n"

    harness.mode.allow_ip("test-ctr", TEST_IP1)
    assert _deny_swaps(harness) == [_deny_swap()] * 3
    assert bundle.policy_live.read_text() == f"+{TEST_IP1}\n"


@pytest.mark.parametrize("prefix", ["/32", "/128"])
@pytest.mark.parametrize("denied_as_a_network", [True, False], ids=["deny-net", "allow-net"])
def test_an_address_and_its_network_of_one_are_the_same_target(
    make_hook_mode: HookModeHarnessFactory, prefix: str, denied_as_a_network: bool
) -> None:
    """A deny under one spelling is lifted by an allow under the other."""
    host = TEST_IP1 if prefix == "/32" else IPV6_CLOUDFLARE
    denied, allowed = (host + prefix, host) if denied_as_a_network else (host, host + prefix)
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)

    harness.mode.deny_ip("test-ctr", denied)
    harness.mode.allow_ip("test-ctr", allowed)

    assert _deny_swaps(harness) == [_deny_swap(host), _deny_swap()]
    assert bundle.policy_live.read_text() == f"+{host}\n"


def test_an_allow_lifts_a_deny_that_the_overlay_spells_as_a_network_of_one(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The overlay keeps the text of its entries, and they are compared by the network they name."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.policy_live.write_text(f"-{TEST_IP1}/32\n")

    harness.mode.allow_ip("test-ctr", TEST_IP1)

    assert _deny_swaps(harness) == [_deny_swap()]
    assert bundle.policy_live.read_text() == f"+{TEST_IP1}\n"


def _security_tier(state_dir: Path, *, tier: DnsTier = DnsTier.DNSMASQ_LIVE) -> StateBundle:
    """A launched bundle whose security tier denies VAULT_HOST, resolved at launch to TEST_IP1."""
    bundle = _launched(state_dir.resolve(), tier)
    bundle.write_tier("security_deny", f"-{VAULT_HOST}\n-{TEST_IP2}\n")
    bundle.deny_resolved.write_text(f"{VAULT_HOST} {TEST_IP1}\n")
    return bundle


@pytest.mark.parametrize(
    "ip",
    [pytest.param(TEST_IP1, id="resolved-vault-address"), pytest.param(TEST_IP2, id="literal")],
)
def test_allow_ip_refuses_a_security_tier_address_and_lifts_no_deny(
    make_hook_mode: HookModeHarnessFactory, ip: str
) -> None:
    """A vault address is refused at the API itself — never deleted from the live t20 set.

    The hole this closes: the old un-deny dropped *any* denied address from
    the deny set, so a live allow of a vault host punched through t20 until
    the next rebuild, while the persisted policy still denied it.
    """
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)

    with pytest.raises(SecurityTierRefusal) as ctx:
        harness.mode.allow_ip("test-ctr", ip)

    assert ctx.value.address == ip
    harness.runner.nft_via_nsenter.assert_not_called()
    assert not bundle.policy_live.exists()
    assert ip in bundle.read_denied_ips()


def test_allow_ip_lifts_the_operators_own_deny_from_the_deny_set(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A runtime deny is the operator's: allowing it again takes it out of t20 and flips it."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    bundle.overlay_set("-", TEST_IP3)

    harness.mode.allow_ip("test-ctr", TEST_IP3)

    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1, TEST_IP2)]
    assert TEST_IP3 not in bundle.read_denied_ips()
    (replayed,) = re.findall(r"add element .* t20_security_deny_v4 .*", bundle.ruleset.read_text())
    assert TEST_IP3 not in replayed
    assert f"+{TEST_IP3}" in bundle.policy_live.read_text()


@pytest.mark.parametrize(
    ("cached", "left"),
    [
        pytest.param(f"{TEST_IP4}\n{TEST_IP3}\n", f"{TEST_IP3}\n", id="flat"),
        pytest.param(
            f"{TEST_DOMAIN2} {TEST_IP4} {TEST_IP3}\n", f"{TEST_DOMAIN2} {TEST_IP3}\n", id="by-name"
        ),
        pytest.param(
            f"{TEST_DOMAIN2} {TEST_IP4}\n{TEST_DOMAIN} {TEST_IP3}\n",
            f"{TEST_DOMAIN} {TEST_IP3}\n",
            id="its-last-answer",
        ),
    ],
)
def test_allow_ip_lifts_an_address_the_overlays_denied_name_resolved_to(
    make_hook_mode: HookModeHarnessFactory, cached: str, left: str
) -> None:
    """An address a runtime-denied name resolved to is the operator's deny too, and liftable.

    It leaves the cached answers as well, and stays open until the name is
    resolved again: the deny of the name then holds it again.  Only an allow
    of the name keeps it.
    """
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    bundle.overlay_set("-", TEST_DOMAIN)
    bundle.overlay_set("-", TEST_DOMAIN2)
    bundle.live_deny_resolved.write_text(cached)

    harness.mode.allow_ip("test-ctr", TEST_IP4)

    assert bundle.live_deny_resolved.read_text() == left
    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1, TEST_IP2, TEST_IP3)]
    assert bundle.read_denied_ips() == {TEST_IP1, TEST_IP2, TEST_IP3}


def test_allow_ip_seeds_the_deny_set_even_for_an_address_that_the_bundle_does_not_deny(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The running set can still hold it, and would refuse it above the grant.

    A denied name that resolves to another address now leaves the earlier one
    in the running set: a refresh changes the cache alone.
    """
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    bundle.overlay_set("-", TEST_DOMAIN)
    bundle.live_deny_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP4}\n")
    assert TEST_IP3 not in bundle.read_denied_ips()

    harness.mode.allow_ip("test-ctr", TEST_IP3)

    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1, TEST_IP2, TEST_IP4)]


# ── the lift of a runtime deny ──────────────────────────


def _replayed(harness: HookModeHarness, bundle: StateBundle) -> None:
    """Write what a start replays from *bundle* as it stands: its ruleset and its dnsmasq config."""
    sd = bundle.state_dir
    harness.mode._rewrite_replayed_artifacts(sd, dnsmasq_conf=False)
    dnsmasq.rewrite_config(sd, PASTA_DNS, [], deny_domains=dnsmasq.read_denied_domains(sd))


def _sinkhole(name: str) -> str:
    """The dnsmasq line that stops *name* from resolving."""
    return f"local=/{name}/"


def _nft_calls(harness: HookModeHarness) -> list[tuple[str, ...]]:
    """Every nft command the harness's runner was handed, in order."""
    return [c.args for c in harness.runner.nft_via_nsenter.call_args_list]


def test_lift_deny_takes_the_operators_deny_out_of_the_bundle_and_the_running_set(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The deny leaves the overlay and the deny set, and nothing joins an allow set."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST)
    bundle.overlay_set("-", RFC1918_HOST)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        posture = harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

    assert posture is ShieldState.UP
    assert bundle.policy_live.read_text() == f"-{RFC1918_HOST}\n"
    assert _stdins(harness) == [_deny_swap(RFC1918_HOST)]
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "deny_lifted", dest=LAN_HOST, detail=LAN_HOST
    )


def test_lift_deny_of_a_target_no_deny_holds_changes_nothing_and_asks_no_posture(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Nothing to take back: the caller's refusal stands, and podman is not asked."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", RFC1918_HOST)

    with mock.patch.object(HookMode, "confirmed_posture") as confirmed_posture:
        assert harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST]) is None

    confirmed_posture.assert_not_called()
    assert bundle.policy_live.read_text() == f"-{RFC1918_HOST}\n"
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()


def test_lift_deny_changes_nothing_when_nobody_says_whether_the_container_runs(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The posture is asked before the bundle lets go, so the lift can be tried again."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST)

    with (
        mock.patch.object(HookMode, "confirmed_posture", side_effect=RuntimeError("try again")),
        pytest.raises(RuntimeError, match="try again"),
    ):
        harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

    assert bundle.policy_live.read_text() == f"-{LAN_HOST}\n"
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()


def test_an_interrupted_lift_puts_the_deny_back_into_the_running_sets_too(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Ctrl-C can come after nft took the lift, and before anybody knows."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST, LAN_DOMAIN)
    harness.runner.nft_via_nsenter.side_effect = [KeyboardInterrupt, ""]

    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.UP),
        pytest.raises(KeyboardInterrupt),
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert bundle.policy_live.read_text() == f"-{LAN_HOST}\n-{LAN_DOMAIN}\n"
    assert _stdins(harness) == [
        _LIFT_WITH_ITS_PIN + _PORT_SEED,
        _deny_swap(LAN_HOST) + flush_pinned_sets() + _PORT_SEED,
    ]


def test_an_interrupted_lift_on_a_stopped_container_asks_nft_for_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The files alone hold the deny then."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST)

    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.OFFLINE),
        mock.patch.object(HookMode, "_rewrite_replayed_artifacts", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

    assert bundle.policy_live.read_text() == f"-{LAN_HOST}\n"
    harness.runner.nft_via_nsenter.assert_not_called()


def test_a_failed_lift_reloads_dnsmasq_after_a_reload_that_has_read_the_lift(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A reload for another verdict needs no lock, and would leave the name without its sinkhole."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST, LAN_DOMAIN, TEST_DOMAIN2)
    loaded = []
    rewrite = harness.mode._reload_dnsmasq

    def reload(*where: object) -> bool:
        rewrite(*where)
        loaded.append(bundle.dnsmasq_conf.read_text())
        return True

    def refuses_beside_a_reload(*_args: object, **_kwargs: object) -> None:
        reload("test-ctr", config.state_dir)
        raise _NFT_REFUSED

    reload("test-ctr", config.state_dir)
    harness.runner.nft_via_nsenter.side_effect = refuses_beside_a_reload
    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=reload),
        pytest.raises(RuntimeError, match="the same allow can be repeated"),
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert [f"/{LAN_DOMAIN}/" in conf for conf in loaded] == [True, False, True]
    assert all(f"/{TEST_DOMAIN2}/" in conf for conf in loaded)


@pytest.mark.parametrize(
    "also_held_by",
    [pytest.param("security-tier", id="security-tier"), pytest.param("name", id="denied-name")],
)
def test_lift_deny_leaves_an_address_another_deny_still_holds_in_the_running_set(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, also_held_by: str
) -> None:
    """The set says an address once, whoever denied it: only what no deny holds leaves it."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST)
    if also_held_by == "security-tier":
        bundle.write_tier("security_deny", f"-{LAN_HOST}\n")
    else:
        bundle.overlay_set("-", TEST_DOMAIN2)
        bundle.live_deny_resolved.write_text(f"{TEST_DOMAIN2} {LAN_HOST}\n")

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        assert harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST]) is ShieldState.UP

    assert f"-{LAN_HOST}\n" not in bundle.policy_live.read_text()
    harness.runner.nft_via_nsenter.assert_not_called()
    assert LAN_HOST in bundle.read_denied_ips()


def test_lift_deny_of_a_name_lifts_every_address_it_held_and_reloads_dnsmasq(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The name's cache line goes with its deny, and dnsmasq stops sinkholing the name."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST)
    bundle.overlay_set("-", LAN_DOMAIN)
    bundle.live_deny_resolved.write_text(f"{LAN_DOMAIN} {LAN_HOST} {RFC1918_HOST}\n")
    _replayed(harness, bundle)
    assert _sinkhole(LAN_DOMAIN) in bundle.dnsmasq_conf.read_text()

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [_deny_swap()]
    reload_dnsmasq.assert_called_once()
    assert reload_dnsmasq.call_args.args[0] == "test-ctr"
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "deny_lifted", dest=LAN_DOMAIN, detail=f"{LAN_HOST}, {LAN_DOMAIN}"
    )


def test_lift_deny_of_an_address_leaves_dnsmasq_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A deny of an address put no name in the sinkhole, so there is none to take out."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane") as sync,
    ):
        harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

    sync.assert_not_called()


def test_a_lift_that_dnsmasq_does_not_follow_holds_by_address(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """dnsmasq reloads outside the lock, where other verdicts land, so there is no way back."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST, LAN_DOMAIN)

    def _reload(*_args: object, **_kwargs: object) -> None:
        assert not _lock_held(bundle)
        raise RuntimeError("dnsmasq dead")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane", side_effect=_reload),
        pytest.raises(
            RuntimeError,
            match=f"^the deny of {LAN_DOMAIN} is lifted by address, but dnsmasq could not reload: "
            "dnsmasq dead; to resolve the name again, run shield up, and restart the container "
            "if that does not help$",
        ),
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [_LIFT_WITH_ITS_PIN + _PORT_SEED]
    harness.audit.log_event.assert_called_once()


def _bundle_files(bundle: StateBundle) -> dict[Path, bytes]:
    """The content of every file of *bundle* but its lock."""
    files = {path for path in bundle.state_dir.rglob("*") if path.is_file()}
    return {path: path.read_bytes() for path in files - {bundle.change_lock}}


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(ExecError(["nft"], 1, "netns gone"), id="nft-fails"),
        pytest.param(OSError("No such file or directory: netns gone"), id="nft-does-not-run"),
    ],
)
@pytest.mark.parametrize("pinned", [False, True], ids=["no-pin", "pin"])
def test_a_lift_that_nft_refuses_changes_nothing_and_can_be_repeated(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    failure: Exception,
    pinned: bool,
) -> None:
    """The running sets take the lift in one transaction, so nothing of it is left in them."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("project_allow", f"+{LAN_HOST}\n" if pinned else "")
    bundle.overlay_set("-", LAN_HOST)
    _replayed(harness, bundle)
    before = _bundle_files(bundle)
    swap, sets = (_LIFT_WITH_ITS_PIN, "pinned sets") if pinned else (_deny_swap(), "deny set")
    harness.runner.nft_via_nsenter.side_effect = failure

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        with pytest.raises(
            RuntimeError,
            match=f"^the deny of {LAN_HOST} stays.*can be repeated.*could not swap the {sets} "
            "of test-ctr's running ruleset.*netns gone",
        ):
            harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

        assert _bundle_files(bundle) == before
        assert _stdins(harness) == [swap]
        harness.audit.log_event.assert_not_called()

        harness.runner.nft_via_nsenter.side_effect = None
        assert harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST]) is ShieldState.UP

    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [swap, swap]
    harness.audit.log_event.assert_called_once()


def test_a_lift_on_a_table_from_before_the_pinned_allow_empties_the_deny_set_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The next rebuild brings the pinned sets, and seeds them from the bundle."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST, LAN_DOMAIN)
    harness.runner.nft_via_nsenter.side_effect = [_NO_SUCH_SET, ""]

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        posture = harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert posture is ShieldState.UP
    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [_LIFT_WITH_ITS_PIN + _PORT_SEED, _deny_swap()]


@pytest.mark.parametrize(
    "failure", [OSError("disk full"), RuntimeError("disk full")], ids=["os-error", "runtime-error"]
)
@pytest.mark.parametrize(
    ("owner", "step", "posture"),
    [
        pytest.param(StateBundle, "lift_live_denies", ShieldState.UP, id="the-overlay"),
        pytest.param(HookMode, "_write_ruleset", ShieldState.UP, id="the-ruleset"),
        pytest.param(HookMode, "_write_ruleset", ShieldState.OFFLINE, id="the-next-ruleset"),
        pytest.param(dnsmasq, "rewrite_config", ShieldState.OFFLINE, id="the-next-config"),
    ],
)
def test_a_lift_that_cannot_be_written_changes_nothing_and_can_be_repeated(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    owner: object,
    step: str,
    failure: Exception,
    posture: ShieldState,
) -> None:
    """Whichever file fails, those written before it go back, and nft is not asked."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_STATIC)
    bundle.overlay_set("-", LAN_HOST, LAN_DOMAIN)
    bundle.live_deny_resolved.write_text(f"{LAN_DOMAIN} {LAN_HOST} {RFC1918_HOST}\n")
    _replayed(harness, bundle)
    before = _bundle_files(bundle)

    def lift() -> ShieldState | None:
        return harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=posture),
        mock.patch.object(HookMode, "_sync_dns_plane"),
    ):
        with (
            mock.patch.object(owner, step, side_effect=failure),
            pytest.raises(
                RuntimeError, match=f"^the deny of {LAN_DOMAIN} stays.*can be repeated: disk full$"
            ),
        ):
            lift()

        assert _bundle_files(bundle) == before
        harness.runner.nft_via_nsenter.assert_not_called()
        harness.audit.log_event.assert_not_called()

        assert lift() is posture

    assert bundle.read_denied_ips() == set()
    assert LAN_HOST not in bundle.ruleset.read_text()
    harness.audit.log_event.assert_called_once()


def test_lift_deny_on_a_running_container_rewrites_the_ruleset_a_plain_start_replays(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A plain podman start replays ruleset.nft, which must not bring the deny back.

    The dnsmasq config on disk stays as it is: the reload decides by
    comparing it with the policy, so it is the reload that writes it.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST)
    bundle.overlay_set("-", LAN_DOMAIN)
    _replayed(harness, bundle)
    assert LAN_HOST in bundle.ruleset.read_text()

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane") as sync,
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert LAN_HOST not in bundle.ruleset.read_text()
    assert _sinkhole(LAN_DOMAIN) in bundle.dnsmasq_conf.read_text()
    sync.assert_called_once_with("test-ctr", config.state_dir.resolve(), strict=True)


def test_lift_deny_on_a_stopped_container_rewrites_what_its_next_start_replays(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No ruleset runs, so the lift goes to the files the next start applies, and is audited so."""
    config = make_config()
    harness = _stopped(make_hook_mode(config=config))
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", LAN_HOST)
    bundle.overlay_set("-", LAN_DOMAIN)
    _replayed(harness, bundle)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.OFFLINE),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        posture = harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert posture is ShieldState.OFFLINE
    assert LAN_HOST not in bundle.ruleset.read_text()
    assert _sinkhole(LAN_DOMAIN) not in bundle.dnsmasq_conf.read_text()
    harness.runner.nft_via_nsenter.assert_not_called()
    reload_dnsmasq.assert_not_called()
    harness.audit.log_event.assert_called_once_with(
        "test-ctr",
        "deny_lifted",
        dest=LAN_DOMAIN,
        detail=f"{LAN_HOST}, {LAN_DOMAIN}; at next start",
    )


@pytest.mark.parametrize(
    ("target", "ips", "entry"),
    [
        pytest.param(VAULT_HOST, [], VAULT_HOST, id="by-name"),
        pytest.param(VAULT_SUBDOMAIN, [TEST_IP3], VAULT_HOST, id="by-suffix"),
        pytest.param(TEST_DOMAIN, [TEST_IP3, TEST_IP1], TEST_IP1, id="by-shared-address"),
    ],
)
def test_check_security_tier_refuses_by_name_suffix_and_address(
    make_hook_mode: HookModeHarnessFactory, target: str, ips: list[str], entry: str
) -> None:
    """The whole target is checked before anything changes, every resolved address included."""
    harness = make_hook_mode()
    _security_tier(harness.config.state_dir)

    with pytest.raises(SecurityTierRefusal) as ctx:
        harness.mode.check_security_tier(target, ips)

    assert ctx.value.entry == entry
    harness.runner.nft_via_nsenter.assert_not_called()


@pytest.mark.parametrize(
    ("tier", "refused"),
    [
        pytest.param(DnsTier.LOOKUP, True, id="lookup-re-resolves"),
        pytest.param(DnsTier.GETENT, True, id="getent-re-resolves"),
        pytest.param(DnsTier.DNSMASQ_LIVE, False, id="dnsmasq-sinkholes-the-name"),
        pytest.param(DnsTier.DNSMASQ_STATIC, False, id="dnsmasq-static-too"),
    ],
)
def test_check_security_tier_catches_a_rotated_vault_address_where_nothing_sinkholes_it(
    make_hook_mode: HookModeHarnessFactory, tier: DnsTier, refused: bool
) -> None:
    """Without dnsmasq the security names are re-resolved, so a rotated address is still refused.

    On those tiers a vault host's new address reaches the operator as a bare,
    unattributed refusal; the launch-time cache alone would wave it through.
    """
    harness = make_hook_mode()
    _security_tier(harness.config.state_dir, tier=tier)
    harness.dns.resolve_domains.return_value = [TEST_IP4]  # the address it rotated to

    if refused:
        with pytest.raises(SecurityTierRefusal, match=TEST_IP4):
            harness.mode.check_security_tier(TEST_IP4, [TEST_IP4])
        harness.dns.resolve_domains.assert_called_once_with([VAULT_HOST], quiet=True)
    else:
        harness.mode.check_security_tier(TEST_IP4, [TEST_IP4])
        harness.dns.resolve_domains.assert_not_called()


def test_check_security_tier_lets_an_unrelated_target_through(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A target the tier does not refuse passes silently."""
    harness = make_hook_mode()
    _security_tier(harness.config.state_dir, tier=DnsTier.LOOKUP)
    harness.dns.resolve_domains.return_value = [TEST_IP1]

    harness.mode.check_security_tier(TEST_DOMAIN, [TEST_IP3])


def test_allow_offline_records_the_target_for_the_next_start_without_nft(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A stopped container takes the grant in its overlay; nothing reaches nft."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)

    harness.mode.allow_offline(TEST_DOMAIN)

    assert f"+{TEST_DOMAIN}" in bundle.policy_live.read_text().splitlines()
    assert TEST_DOMAIN in bundle.read_effective().allow_targets()
    harness.runner.nft_via_nsenter.assert_not_called()


def test_allow_offline_flips_a_prior_deny_of_the_same_address(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """An IP is normalized first, so it flips the deny ``deny_ip`` recorded canonically."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    bundle.overlay_set("-", IPV6_VERBOSE_CANONICAL)

    harness.mode.allow_offline(IPV6_VERBOSE)

    assert bundle.policy_live.read_text().splitlines() == [f"+{IPV6_VERBOSE_CANONICAL}"]


def test_allow_offline_of_a_denied_name_lifts_the_addresses_denied_with_it(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A deny of a name denies its addresses one by one, and each would outlive the name's deny."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    for denied in (TEST_IP1, IPV6_CLOUDFLARE, TEST_IP3, TEST_DOMAIN):
        bundle.overlay_set("-", denied)

    harness.mode.allow_offline(TEST_DOMAIN, [TEST_IP1, IPV6_CLOUDFLARE])

    assert bundle.read_denied_ips() == {TEST_IP3}
    assert bundle.policy_live.read_text().splitlines() == [
        f"-{TEST_IP3}",
        f"+{TEST_IP1}",
        f"+{IPV6_CLOUDFLARE}",
        f"+{TEST_DOMAIN}",
    ]
    (replayed,) = re.findall(r"add element .* t20_security_deny_v\d .*", bundle.ruleset.read_text())
    assert TEST_IP1 not in replayed


@pytest.mark.parametrize("target", [TEST_NET1_HOST, TEST_DOMAIN])
def test_allow_offline_refuses_an_address_that_a_denied_range_still_holds(
    make_hook_mode: HookModeHarnessFactory, target: str
) -> None:
    """The next start would refuse the address all the same, so nothing is recorded."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_NET1)

    with pytest.raises(ShieldRefusal, match=f"allow {TEST_NET1} to lift that deny"):
        harness.mode.allow_offline(target, [TEST_IP1, TEST_NET1_HOST])

    assert bundle.policy_live.read_text() == f"-{TEST_NET1}\n"


@pytest.mark.parametrize("target", [TEST_IP1, TEST_DOMAIN2])
def test_allow_offline_refuses_an_address_that_a_denied_name_still_holds(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, target: str
) -> None:
    """The next resolution of the name denies the address again, so nothing is recorded.

    An allow on the running container took the address out of the name's
    cached answers.  The name resolves again here, however fresh that cache is.
    """
    config = make_config()
    harness = _resolving(make_hook_mode, config, {TEST_DOMAIN: [TEST_IP3, TEST_IP1]})
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_DOMAIN)
    bundle.live_deny_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP3}\n")
    _replayed(harness, bundle)
    overlay, ruleset = bundle.policy_live.read_text(), bundle.ruleset.read_text()

    with pytest.raises(
        ShieldRefusal,
        match=f"^{TEST_IP1} stays refused: .* deny of {TEST_DOMAIN} holds it, "
        f"so allow {TEST_DOMAIN} to lift that deny$",
    ):
        harness.mode.allow_offline(target, [TEST_IP1])

    assert bundle.policy_live.read_text() == overlay
    assert bundle.ruleset.read_text() == ruleset


def test_allow_offline_takes_an_address_whose_deny_goes_while_the_names_resolve(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A lookup holds no lock, so its answer can outlast the deny of the name."""
    config = make_config()
    harness = _resolving(make_hook_mode, config, {})
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_DOMAIN)

    def _answer_after_the_lift(_name: str, **_kwargs: object) -> list[str]:
        bundle.lift_live_denies(TEST_DOMAIN)
        return [TEST_IP1]

    harness.runner.lookup_all.side_effect = _answer_after_the_lift

    harness.mode.allow_offline(TEST_IP1, [TEST_IP1])

    assert bundle.policy_live.read_text() == f"+{TEST_IP1}\n"


@pytest.mark.parametrize("target", [TEST_DOMAIN, TEST_DOMAIN.upper()])
def test_allow_offline_of_the_denied_name_itself_opens_its_addresses(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, target: str
) -> None:
    """Its own deny goes with the allow, so the name resolves without denying anything."""
    config = make_config()
    harness = _resolving(make_hook_mode, config, {TEST_DOMAIN: [TEST_IP1]})
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", TEST_IP1)
    bundle.overlay_set("-", TEST_DOMAIN)

    harness.mode.allow_offline(target, [TEST_IP1])
    harness.mode.resolve(force=True)

    assert bundle.read_denied_ips() == set()
    assert bundle.read_effective_ips() == [TEST_IP1]


def test_allow_offline_refuses_a_bundle_no_launch_prepared(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """No start would ever read that overlay — a mistyped container must not look like success."""
    harness = make_hook_mode()
    bundle = StateBundle(harness.config.state_dir.resolve())

    with pytest.raises(RuntimeError, match="pre_start never completed"):
        harness.mode.allow_offline(TEST_DOMAIN)

    assert not bundle.policy_live.exists()


def test_allow_offline_refuses_a_security_host(make_hook_mode: HookModeHarnessFactory) -> None:
    """The overlay is no way around the security tier either."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)

    with pytest.raises(SecurityTierRefusal):
        harness.mode.allow_offline(VAULT_SUBDOMAIN)
    with pytest.raises(SecurityTierRefusal):
        harness.mode.allow_offline(TEST_DOMAIN, [TEST_IP3, TEST_IP1])

    assert not bundle.policy_live.exists()


@pytest.mark.parametrize("fact", ["upstream_dns", "network_mode"])
def test_allow_offline_refuses_a_bundle_missing_a_launch_fact(
    make_hook_mode: HookModeHarnessFactory, fact: str
) -> None:
    """The rewrite reads every launch-time fact from the bundle; without one, nothing is recorded."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir)
    getattr(bundle, fact).unlink()

    with pytest.raises(RuntimeError, match="pre_start never completed"):
        harness.mode.allow_offline(TEST_DOMAIN)

    assert not bundle.policy_live.exists()


def test_allow_offline_rewrites_the_ruleset_the_next_start_replays(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The OCI hook replays ruleset.nft as it stands, so the grant must be in it before the start.

    The addresses that the name has now seed the rewritten ruleset: a plain
    ``podman start`` applies the allow, with nobody re-authoring the bundle
    first.
    """
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir, tier=DnsTier.LOOKUP)

    harness.mode.allow_offline(TEST_DOMAIN, [TEST_IP3])

    grant = f"add element {NFT_TABLE} t40_project_allow_v4 {{ {TEST_IP3} }}"
    assert grant in bundle.ruleset.read_text().splitlines()
    harness.runner.nft_via_nsenter.assert_not_called()


def test_allow_offline_rewrites_the_dnsmasq_config_where_it_listens(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The live tier learns the name per query, so the config needs its nftset line before the start.

    The listen address and query logging come off the config being replaced,
    never off the caller's: the CLI holds a default config, and a krun
    container's dnsmasq listens on a link-local address its guest can reach.
    """
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir, tier=DnsTier.DNSMASQ_LIVE)
    bundle.dnsmasq_conf.write_text(f"listen-address={KRUN_DNSMASQ_BIND}\nlog-queries\n")

    harness.mode.allow_offline(TEST_DOMAIN)

    conf = bundle.dnsmasq_conf.read_text().splitlines()
    assert f"listen-address={KRUN_DNSMASQ_BIND}" in conf
    assert "log-queries" in conf
    assert any(line.startswith(f"nftset=/{TEST_DOMAIN}/") for line in conf)
    harness.runner.nft_via_nsenter.assert_not_called()


def test_list_rules_returns_runner_output(make_hook_mode: HookModeHarnessFactory) -> None:
    """list_rules() returns the nft ruleset text on success."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = "table inet terok_shield {}"
    assert "terok_shield" in harness.mode.list_rules("test-ctr")


def test_list_rules_returns_empty_on_exec_error(make_hook_mode: HookModeHarnessFactory) -> None:
    """list_rules() tolerates ExecError and returns an empty string."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "error")
    assert harness.mode.list_rules("test-ctr") == ""


@pytest.mark.parametrize(
    ("disengaged", "verify_errors", "expected_message"),
    [
        pytest.param(False, [], None, id="success"),
        pytest.param(True, [], None, id="disengaged"),
        pytest.param(
            False, ["error: missing policy"], "verification failed", id="verification-failure"
        ),
    ],
)
def test_shield_down_builds_down_ruleset(
    make_hook_mode: HookModeHarnessFactory,
    disengaged: bool,
    verify_errors: list[str],
    expected_message: str | None,
) -> None:
    """shield_down() applies the down posture and verifies the resulting ruleset."""
    harness = make_hook_mode()
    # Mock DNS reading so _container_ruleset returns the mock ruleset
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.side_effect = [
        "table inet terok_shield {}",  # current table
        "",  # apply down ruleset
        "bad output" if verify_errors else "valid output",  # verify
    ]
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = verify_errors

    if expected_message is None:
        harness.mode.shield_down("test-ctr", disengaged=disengaged)
        assert harness.runner.nft_via_nsenter.call_count == 3
        harness.ruleset.build_down.assert_called_once_with(disengaged=disengaged)
        assert harness.ruleset.verify_down.call_args == mock.call(
            "valid output", disengaged=disengaged
        )
    else:
        with pytest.raises(RuntimeError, match=expected_message):
            harness.mode.shield_down("test-ctr", disengaged=disengaged)


@pytest.mark.parametrize(
    ("allowed_ips", "verify_errors", "expected_calls"),
    [
        pytest.param([], [], 3, id="no-cached-ips"),
        pytest.param([TEST_IP1], [], 4, id="readds-cached-ips"),
        pytest.param([], ["error"], 3, id="verification-failure"),
    ],
)
def test_shield_up_reapplies_hook_ruleset(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    allowed_ips: list[str],
    verify_errors: list[str],
    expected_calls: int,
) -> None:
    """shield_up() restores hook mode, optionally re-adding effective IPs.

    One listing supplies the current table and its learned addresses.
    Only a non-empty policy needs a seed after the table is applied.
    """
    harness = make_hook_mode(config=make_config())
    if allowed_ips:
        write_lines(StateBundle(harness.config.state_dir).resolved_cache, allowed_ips)
    # Mock DNS reading so _container_ruleset returns the mock ruleset
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.side_effect = [
        "table inet terok_shield {}",  # current table
        *[""] * (expected_calls - 2),  # apply + optional elements
        "valid output" if not verify_errors else "bad output",  # verify
    ]
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.verify_up.return_value = verify_errors
    harness.ruleset.add_elements_dual.return_value = (
        f"add element {TEST_IP1}" if allowed_ips else ""
    )

    if verify_errors:
        with pytest.raises(RuntimeError):
            harness.mode.shield_up("test-ctr")
    else:
        harness.mode.shield_up("test-ctr")
    assert harness.runner.nft_via_nsenter.call_count == expected_calls


def _snapshot_output(elements: str, *, mixed: bool = False) -> str:
    """The live table with learned IPv4 addresses, optionally from before the split."""
    listing = RulesetBuilder(set_timeout="30m").build_up()
    if mixed:
        listing = "\n".join(line for line in listing.splitlines() if "t40_project_seed" not in line)
    return listing.replace(
        "set t40_project_allow_v4 { type ipv4_addr; flags interval, timeout; timeout 30m; }",
        "set t40_project_allow_v4 {\n"
        "        type ipv4_addr\n"
        "        flags interval,timeout\n"
        "        timeout 30m\n"
        f"        elements = {{ {elements} }}\n"
        "    }",
    )


@pytest.mark.parametrize(
    ("transition", "kwargs"),
    [("up", {}), ("down", {}), ("down", {"disengaged": True})],
    ids=["up", "down", "disengaged"],
)
def test_a_rebuild_reseeds_policy_and_restores_only_learned_addresses(
    make_hook_mode: HookModeHarnessFactory, transition: str, kwargs: dict[str, bool]
) -> None:
    """Policy and learned copies may overlap.  A denied address stays out of both."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{TEST_IP1}\n")
    bundle.overlay_set("+", TEST_IP2)
    bundle.overlay_set("-", TEST_IP4)
    listing = _snapshot_output(
        f"{TEST_IP1} timeout 30m expires 2m, {TEST_IP3} expires 3s, {TEST_IP4} timeout 30m"
    )
    harness.runner.nft_via_nsenter.return_value = (
        listing if transition == "up" else RulesetBuilder(set_timeout="30m").build_down(**kwargs)
    )
    with mock.patch.object(HookMode, "_list_table", return_value=listing):
        getattr(harness.mode, f"shield_{transition}")("test-ctr", **kwargs)

    writes = "".join(_stdins(harness))
    assert f"t40_project_seed_v4 {{ {TEST_IP1}, {TEST_IP2} }}" in writes
    assert add_learned_elements_dual([TEST_IP1, TEST_IP3]) in writes
    assert not any(
        "timeout" in line for line in writes.splitlines() if line.startswith("add element")
    )
    if transition == "down":
        assert "t40_project_seed_v4 {" in _stdins(harness)[0]
        assert TEST_IP2 in _stdins(harness)[0]


@pytest.mark.parametrize("tier", list(DnsTier))
def test_a_rebuild_never_mistakes_a_policy_seed_for_a_learned_address(
    make_hook_mode: HookModeHarnessFactory, tier: DnsTier
) -> None:
    """Neither an old mixed table nor a static tier carries stale policy into the new table."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, tier)
    bundle.overlay_set("+", TEST_IP2)
    builder = RulesetBuilder(set_timeout="30m" if tier.live else "")
    harness.runner.nft_via_nsenter.return_value = builder.build_up()
    old = _snapshot_output(f"{TEST_IP1} timeout 30m, {TEST_IP3} timeout 3650d", mixed=tier.live)

    with mock.patch.object(HookMode, "_list_table", return_value=old):
        harness.mode.shield_up("test-ctr")

    writes = "".join(_stdins(harness))
    assert TEST_IP1 not in writes and TEST_IP3 not in writes
    assert builder.add_elements_dual([TEST_IP2]) in writes


def test_shield_up_survives_restore_failure(
    make_hook_mode: HookModeHarnessFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed restore is logged: a cold learned set beats staying down."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    harness.runner.nft_via_nsenter.side_effect = [
        _snapshot_output(f"{TEST_IP3} timeout 30m"),
        "",
        ExecError(["nft"], 1, "conflict"),
        RulesetBuilder(set_timeout="30m").build_up(),
    ]

    with caplog.at_level(logging.WARNING):
        harness.mode.shield_up("test-ctr")

    assert any("restore failed" in r.message for r in caplog.records)


def test_covered_matches_overlap_and_ignores_garbage() -> None:
    """_covered(): interval overlap in either direction counts; unparseable
    skip entries and family mismatches are ignored."""
    assert _covered(TEST_IP1, [TEST_IP1])
    assert _covered(TEST_IP1, [TEST_NET1])  # inside a skip CIDR
    assert _covered(TEST_NET1, [TEST_IP1])  # skip IP inside the element
    assert not _covered(TEST_IP1, ["not-an-ip", IPV6_CLOUDFLARE])
    assert not _covered(TEST_IP1, [TEST_IP3])


def test_shield_reset_flushes_only_the_learned_sets(make_hook_mode: HookModeHarnessFactory) -> None:
    """The policy and any live grants stay in place without a reseed."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("+", TEST_IP1)
    harness.runner.nft_via_nsenter.return_value = _snapshot_output(TEST_IP1)

    harness.mode.shield_reset("test-ctr")

    assert "".join(_stdins(harness)) == (
        f"flush set {NFT_TABLE} t40_project_allow_v4\nflush set {NFT_TABLE} t40_project_allow_v6\n"
    )
    assert TEST_IP1 in bundle.read_effective_ips()


def test_shield_reset_refuses_to_flush_a_mixed_table(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A reload must separate the grants first or a reset would remove them."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, DnsTier.DNSMASQ_LIVE)
    harness.runner.nft_via_nsenter.return_value = _snapshot_output(TEST_IP1, mixed=True)

    with pytest.raises(RuntimeError, match="reload"):
        harness.mode.shield_reset("test-ctr")

    assert not any(_stdins(harness))


@pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT, DnsTier.DNSMASQ_STATIC])
def test_shield_reset_has_nothing_to_forget_on_a_static_tier(
    make_hook_mode: HookModeHarnessFactory, tier: DnsTier
) -> None:
    """The only t40 sets here hold policy, not learned addresses."""
    harness = make_hook_mode()
    _launched(harness.config.state_dir, tier)
    harness.mode.shield_reset("test-ctr")
    harness.runner.nft_via_nsenter.assert_not_called()


@pytest.mark.parametrize(
    ("nft_output", "verify_down", "verify_up", "expected"),
    [
        pytest.param("", None, None, ShieldState.OFFLINE, id="offline"),
        pytest.param(RulesetBuilder().build_up(), ["not down"], [], ShieldState.UP, id="up"),
        pytest.param(RulesetBuilder().build_down(), [], None, ShieldState.DOWN, id="down"),
        pytest.param("random nft stuff", ["not down"], ["not up"], ShieldState.ERROR, id="error"),
    ],
)
def test_shield_state_classifies_rulesets(
    make_hook_mode: HookModeHarnessFactory,
    nft_output: str,
    verify_down: list[str] | None,
    verify_up: list[str] | None,
    expected: ShieldState,
) -> None:
    """shield_state() distinguishes offline, up, down, and invalid rulesets."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = nft_output
    if verify_down is not None:
        harness.ruleset.verify_down.return_value = verify_down
    if verify_up is not None:
        harness.ruleset.verify_up.return_value = verify_up
    assert harness.mode.shield_state("test") == expected


def test_shield_state_detects_quarantine(make_hook_mode: HookModeHarnessFactory) -> None:
    """shield_state() returns QUARANTINE when verify_quarantine passes."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = "table inet terok_shield { policy drop }"
    harness.ruleset.verify_quarantine.return_value = []  # passes
    harness.ruleset.verify_down.return_value = ["not down"]
    assert harness.mode.shield_state("test") == ShieldState.QUARANTINE


def test_shield_quarantine_applies_block_ruleset(
    make_hook_mode: HookModeHarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """shield_quarantine() applies the quarantine ruleset and verifies it.

    ``build_quarantine`` / ``verify_quarantine`` are static class methods
    on ``RulesetBuilder`` (no config dependency by design — see
    ``HookMode.shield_quarantine``).  Patch at the class to stub them.
    """
    from terok_shield.nft.rules import RulesetBuilder

    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.side_effect = [
        "table inet terok_shield {}",  # shield_state() → list_rules
        "",  # apply quarantine ruleset
        "valid output",  # verify
    ]
    harness.ruleset.verify_down.return_value = ["not down"]
    harness.ruleset.verify_up.return_value = ["not up"]
    build_mock = mock.Mock(return_value="quarantine ruleset")
    verify_mock = mock.Mock(return_value=[])
    monkeypatch.setattr(RulesetBuilder, "build_quarantine", build_mock)
    monkeypatch.setattr(RulesetBuilder, "verify_quarantine", verify_mock)

    harness.mode.shield_quarantine("test-ctr")
    assert harness.runner.nft_via_nsenter.call_count == 3
    build_mock.assert_called_once()


def test_shield_quarantine_raises_on_verification_failure(
    make_hook_mode: HookModeHarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """shield_quarantine() raises RuntimeError when verification fails."""
    from terok_shield.nft.rules import RulesetBuilder

    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.side_effect = [
        "table inet terok_shield {}",  # shield_state()
        "",  # apply
        "bad output",  # verify
    ]
    harness.ruleset.verify_down.return_value = ["not down"]
    harness.ruleset.verify_up.return_value = ["not up"]
    monkeypatch.setattr(
        RulesetBuilder, "build_quarantine", mock.Mock(return_value="quarantine ruleset")
    )
    monkeypatch.setattr(
        RulesetBuilder, "verify_quarantine", mock.Mock(return_value=["policy is not drop"])
    )

    with pytest.raises(RuntimeError, match="Quarantine ruleset verification failed"):
        harness.mode.shield_quarantine("test-ctr")


def test_shield_quarantine_on_offline_applies_without_delete(
    make_hook_mode: HookModeHarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """shield_quarantine() on an offline container applies ruleset without delete prefix."""
    from terok_shield.nft.rules import RulesetBuilder

    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.side_effect = [
        "",  # shield_state() → OFFLINE
        "",  # apply
        "valid output",  # verify
    ]
    monkeypatch.setattr(
        RulesetBuilder, "build_quarantine", mock.Mock(return_value="quarantine ruleset")
    )
    monkeypatch.setattr(RulesetBuilder, "verify_quarantine", mock.Mock(return_value=[]))

    harness.mode.shield_quarantine("test-ctr")

    # Second call (apply) should NOT have "delete table" prefix
    apply_call = harness.runner.nft_via_nsenter.call_args_list[1]
    stdin_arg = apply_call.kwargs.get(
        "stdin", apply_call.args[1] if len(apply_call.args) > 1 else ""
    )
    assert "delete table" not in stdin_arg


@pytest.mark.parametrize("down", [False, True])
def test_preview_matches_the_live_tier_without_profiles(
    make_hook_mode: HookModeHarnessFactory, down: bool
) -> None:
    """Even a preview without profiles declares the live tier's two kinds of allow."""
    harness = make_hook_mode()
    builder = RulesetBuilder(set_timeout="30m")
    expected = builder.build_down(disengaged=True) if down else builder.build_up()
    assert harness.mode.preview(down=down, disengaged=down) == expected


@pytest.mark.parametrize("down", [False, True], ids=["up", "down"])
def test_preview_composes_profiles_into_the_live_tier_ruleset(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    down: bool,
) -> None:
    """preview(profiles=…) is the ruleset the hook applies for those profiles — without any state.

    The profiles' ``+localhost:PORT`` grants join the preamble next to the
    config's own ports, their literal IPs seed the t40 set, and their
    domains are absent: the live tier learns those per query, so the
    preview approximates nothing.  Nothing is resolved, inspected or written.
    """
    config = make_config(loopback_ports=(8080,))
    harness = make_hook_mode(config=config, ruleset=RulesetBuilder(loopback_ports=(8080,)))
    harness.profiles.compose_profiles.return_value = [LOCALHOST_GRANT, TEST_IP1, TEST_DOMAIN]

    ruleset = harness.mode.preview(down=down, profiles=["llm"])

    harness.profiles.compose_profiles.assert_called_once_with(["llm"])
    assert f"tcp dport 8080 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept" in ruleset
    assert f"tcp dport {LOCALHOST_GRANT_PORT} ip daddr {PASTA_HOST_LOOPBACK_MAP} accept" in ruleset
    assert f"add element inet terok_shield t40_project_seed_v4 {{ {TEST_IP1} }}" in ruleset
    assert TEST_DOMAIN not in ruleset
    assert ("policy accept" in ruleset) is down
    harness.runner.run.assert_not_called()
    harness.dns.resolve_and_cache.assert_not_called()
    assert not StateBundle(config.state_dir).ruleset.exists()


@pytest.mark.parametrize(
    ("runner_output", "expected"),
    [
        pytest.param(
            json.dumps({"host": {"rootlessNetworkCmd": "pasta"}, "version": {"Version": "5.8.0"}}),
            "pasta",
            id="pasta",
        ),
        pytest.param(
            json.dumps(
                {"host": {"rootlessNetworkCmd": "slirp4netns"}, "version": {"Version": "5.8.0"}}
            ),
            "slirp4netns",
            id="slirp4netns",
        ),
        pytest.param(
            json.dumps(
                {
                    "host": {
                        "slirp4netns": {"executable": "/usr/bin/slirp4netns"},
                        "pasta": {"executable": "/usr/bin/pasta"},
                    },
                    "version": {"Version": "4.9.3"},
                }
            ),
            "slirp4netns",
            id="podman4-fallback-to-slirp",
        ),
        pytest.param("", "pasta", id="empty-output-fallback"),
        pytest.param("not json", "pasta", id="invalid-json-fallback"),
    ],
)
def test_detect_rootless_network_mode(
    make_hook_mode: HookModeHarnessFactory,
    runner_output: str,
    expected: str,
) -> None:
    """Network mode detection via PodmanInfo.network_mode."""
    harness = make_hook_mode()
    harness.runner.run.return_value = runner_output
    info = harness.mode._get_podman_info()
    assert info.network_mode == expected


def test_role_scripts_are_stdlib_only(tmp_path: Path) -> None:
    """Both role scripts use ``/usr/bin/env python3`` and have no terok_shield imports.

    The shared ballast (``_oci_state.py``) is verified separately by
    ``test_hook_isolation`` — same stdlib-only contract.
    """
    from terok_shield.hooks.install import _RESOURCES

    for name in ("nft_hook.py", "reader_hook.py"):
        content = (_RESOURCES / name).read_text()
        assert content.splitlines()[0] == "#!/usr/bin/env python3", name
        assert "import terok_shield" not in content, name
        assert "from terok_shield" not in content, name
    # nft_hook is the one that actually emits ``ruleset.nft`` references —
    # keep the file-name literal grep here so a rename in state.py
    # tripwires both this test and ``test_nft_hook_path_strings_match_state_functions``.
    assert "ruleset.nft" in (_RESOURCES / "nft_hook.py").read_text()


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_writes_ruleset_nft(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() writes ruleset.nft to the state directory before container start."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"])

    ruleset_file = StateBundle(config.state_dir).ruleset
    assert ruleset_file.is_file(), "pre_start() must write ruleset.nft"
    content = ruleset_file.read_text()
    assert "terok_shield" in content


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_opens_a_profile_localhost_grant_in_the_preamble(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """A profile's ``+localhost:PORT`` grant lands as a preamble accept on the host-loopback map.

    The grant is authored into t40 like any other entry, but its port is
    served from the preamble — above the link-local hard-deny — exactly as
    the supervisor's own ``ShieldConfig.loopback_ports`` are.
    """
    _set_euid(monkeypatch, 0)
    config = make_config(loopback_ports=(8080,))
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = [LOCALHOST_GRANT]

    harness.mode.pre_start("test", ["llm"])

    bundle = StateBundle(config.state_dir)
    assert f"+{LOCALHOST_GRANT}" in bundle.tier_path("project_allow").read_text()
    ruleset = bundle.ruleset.read_text()
    assert f"tcp dport 8080 ip daddr {PASTA_HOST_LOOPBACK_MAP} accept" in ruleset
    assert f"tcp dport {LOCALHOST_GRANT_PORT} ip daddr {PASTA_HOST_LOOPBACK_MAP} accept" in ruleset


def test_hooks_installer_writes_role_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``HooksInstaller.install()`` lays down nft + reader hooks, ballast, and reader resource."""
    from terok_shield.hooks.install import HooksInstaller

    # Reader resource lands at ``$XDG_DATA_HOME/terok/shield/nflog-reader.py``;
    # redirect it under tmp_path so the test stays hermetic.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "share"))
    monkeypatch.setattr(
        "terok_shield.hooks.install._user_containers_conf",
        lambda: tmp_path / "containers.conf",
    )
    target = tmp_path / "hooks"
    monkeypatch.setattr("terok_shield.hooks.install.find_host_tool", lambda name: name)
    HooksInstaller(target_dir=target).install()

    # Shared ballast lands once — both role scripts import from it.
    assert (target / "_oci_state.py").is_file()

    # nft role: script + JSON pair.
    assert (target / "terok-shield-hook").is_file()
    assert (target / "terok-shield-hook").stat().st_mode & 0o100
    assert (target / "terok-shield-createRuntime.json").is_file()
    assert (target / "terok-shield-poststop.json").is_file()
    nft = json.loads((target / "terok-shield-createRuntime.json").read_text())
    assert nft["hook"]["path"] == sys.executable
    assert nft["hook"]["args"] == [
        sys.executable,
        "-I",
        str(target / "terok-shield-hook"),
        "createRuntime",
    ]

    # Reader role: own script + own JSON pair (no shared ``--bridge`` flag now).
    assert (target / "terok-shield-bridge-hook").is_file()
    assert (target / "terok-shield-bridge-hook").stat().st_mode & 0o100
    assert (target / "terok-shield-bridge-createRuntime.json").is_file()
    assert (target / "terok-shield-bridge-poststop.json").is_file()
    bridge = json.loads((target / "terok-shield-bridge-createRuntime.json").read_text())
    assert bridge["hook"]["path"] == sys.executable
    assert bridge["hook"]["args"] == [
        sys.executable,
        "-I",
        str(target / "terok-shield-bridge-hook"),
        "createRuntime",
    ]

    # NFLOG reader resource lands at the canonical XDG path.
    reader = tmp_path / "share" / "terok" / "shield" / "nflog-reader.py"
    assert reader.is_file()
    assert reader.stat().st_mode & 0o100


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_slirp4netns_network_args(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() generates correct slirp4netns network args."""
    _set_euid(monkeypatch, 1000)
    harness = make_hook_mode(config=make_config(loopback_ports=(9418,)))
    # Podman with slirp4netns
    harness.runner.run.return_value = json.dumps(
        {
            "host": {
                "slirp4netns": {"executable": "/usr/bin/slirp4netns"},
            },
            "version": {"Version": "5.8.0"},
        }
    )
    harness.profiles.compose_profiles.return_value = []

    args = harness.mode.pre_start("test", ["dev-standard"])

    assert "--network" in args
    net_arg = args[args.index("--network") + 1]
    assert net_arg == "slirp4netns:allow_host_loopback=true"
    assert f"{CONTAINER_HOSTNAME}:{SLIRP4NETNS_GATEWAY}" in args
    assert f"{DOCKER_HOSTNAME}:{SLIRP4NETNS_GATEWAY}" in args
    # The gateways the container launches with are recorded for every later reader.
    bundle = StateBundle(harness.config.state_dir)
    assert bundle.read_gateways() == (SLIRP4NETNS_GATEWAY, SLIRP4NETNS_GATEWAY_V6)


def test_pre_start_with_global_hooks_skips_hooks_dir(
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() with global hooks skips --hooks-dir."""
    _set_euid(monkeypatch, 0)
    harness = make_hook_mode(config=make_config())
    harness.runner.run.return_value = json.dumps(
        {
            "host": {},
            "version": {"Version": "5.8.0"},
        }
    )
    harness.profiles.compose_profiles.return_value = []

    with mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=()):
        args = harness.mode.pre_start("test", ["dev-standard"])

    assert "--hooks-dir" not in args
    harness.audit.log_event.assert_any_call(
        "test",
        "setup",
        detail=mock.ANY,
    )


def test_pre_start_no_global_hooks_raises(
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() without global hooks raises ShieldNeedsSetup."""

    _set_euid(monkeypatch, 0)
    harness = make_hook_mode(config=make_config())
    harness.runner.run.return_value = json.dumps(
        {
            "host": {},
            "version": {"Version": "5.8.0"},
        }
    )
    harness.profiles.compose_profiles.return_value = []

    with mock.patch(
        "terok_shield.hooks.mode.HooksInstaller.check_setup",
        return_value=(SetupCheck("terok-shield", "hooks", SetupStatus.MISSING),),
    ):
        with pytest.raises(SetupRequiredError, match="Run setup"):
            harness.mode.pre_start("test", ["dev-standard"])


def test_get_podman_info_caches_result(make_hook_mode: HookModeHarnessFactory) -> None:
    """_get_podman_info() caches the result across calls."""
    harness = make_hook_mode()
    harness.runner.run.return_value = _MODERN_PODMAN_INFO

    info1 = harness.mode._get_podman_info()
    info2 = harness.mode._get_podman_info()
    assert info1 is info2
    # run() called only once
    harness.runner.run.assert_called_once()


def test_read_container_dns(make_hook_mode: HookModeHarnessFactory) -> None:
    """_read_container_dns() reads nameserver from container resolv.conf."""
    harness = make_hook_mode()
    harness.runner.podman_inspect.return_value = "12345"
    harness.runner.run.return_value = "nameserver 10.0.2.3\n"

    dns = harness.mode._read_container_dns("test-ctr")
    assert dns == "10.0.2.3"


def test_read_container_dns_raises_on_missing_cat(
    make_hook_mode: HookModeHarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing host cat uses the normal DNS-read failure without launching it."""
    harness = make_hook_mode()
    monkeypatch.setattr("terok_shield.hooks.mode.find_host_tool", lambda _name: None)
    with pytest.raises(RuntimeError, match="Cannot determine DNS"):
        harness.mode._read_container_dns("test-ctr")
    harness.runner.run.assert_not_called()


def test_read_container_dns_raises_on_no_nameserver(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """_read_container_dns() raises when resolv.conf has no nameserver."""
    harness = make_hook_mode()
    harness.runner.podman_inspect.return_value = "12345"
    harness.runner.run.return_value = "# empty resolv.conf\n"

    with pytest.raises(RuntimeError, match="no nameserver"):
        harness.mode._read_container_dns("test-ctr")


def test_container_ruleset_returns_builder_with_dns(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """_container_ruleset() creates RulesetBuilder with resolved DNS."""
    from terok_shield.nft.rules import RulesetBuilder

    harness = make_hook_mode()
    StateBundle(harness.config.state_dir).dns_tier.write_text(DnsTier.GETENT.value)
    harness.runner.podman_inspect.return_value = "12345"
    harness.runner.run.return_value = "nameserver 10.0.2.3\n"

    ruleset = harness.mode._container_ruleset("test-ctr")
    assert isinstance(ruleset, RulesetBuilder)


def test_shield_up_on_offline_applies_without_delete(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """shield_up() on OFFLINE netns applies ruleset without delete table prefix."""
    harness = make_hook_mode(config=make_config())
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    # shield_state() → list_rules returns empty (OFFLINE)
    harness.runner.nft_via_nsenter.side_effect = [
        "",  # shield_state() → OFFLINE
        "",  # apply ruleset (no delete prefix)
        "valid output",  # verify
    ]
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""

    harness.mode.shield_up("test-ctr")

    # On an empty netns there is nothing to delete — no call should contain "delete table"
    for call in harness.runner.nft_via_nsenter.call_args_list:
        assert "delete" not in call.kwargs.get("stdin", "")


def test_shield_down_on_offline_applies_without_delete(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """shield_down() on OFFLINE netns applies the down ruleset without delete table prefix."""
    harness = make_hook_mode()
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    # shield_state() → list_rules returns empty (OFFLINE)
    harness.runner.nft_via_nsenter.side_effect = [
        "",  # shield_state() → OFFLINE
        "",  # apply down ruleset (no delete prefix)
        "valid output",  # verify
    ]
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = []

    harness.mode.shield_down("test-ctr", disengaged=False)

    # On an empty netns there is nothing to delete — no call should contain "delete table"
    for call in harness.runner.nft_via_nsenter.call_args_list:
        assert "delete" not in call.kwargs.get("stdin", "")


# ── allow_domain / deny_domain ────────────────────────────


class TestDomainOperations:
    """Tests for allow_domain, deny_domain, and dnsmasq reload."""

    def test_allow_domain_persists_and_reloads(
        self, make_hook_mode: HookModeHarnessFactory
    ) -> None:
        """allow_domain() records ``+domain`` in the overlay and reloads dnsmasq."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()
        StateBundle(sd).upstream_dns.write_text("169.254.1.1\n")
        StateBundle(sd).dnsmasq_pid.write_text("12345\n")

        with mock.patch("terok_shield.dns.dnsmasq.reload"):
            harness.mode.allow_domain("test-ctr", TEST_DOMAIN)

        assert f"+{TEST_DOMAIN}" in StateBundle(sd).policy_live.read_text()

    def test_allow_domain_reloads_dnsmasq(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """allow_domain() records the overlay entry and reloads dnsmasq for the container."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()
        StateBundle(sd).dns_tier.write_text(f"{DnsTier.DNSMASQ_LIVE.value}\n")
        StateBundle(sd).upstream_dns.write_text("169.254.1.1\n")

        with mock.patch("terok_shield.dns.dnsmasq.reload") as mock_reload:
            harness.mode.allow_domain("test-ctr", TEST_DOMAIN)
        mock_reload.assert_called_once()
        assert mock_reload.call_args.kwargs["container"] == "test-ctr"

    def test_deny_domain_removes_and_reloads(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """deny_domain() records ``-domain`` in the overlay and excludes it from the dnsmasq set."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        bundle = StateBundle(sd)
        bundle.ensure_dirs()
        bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")
        bundle.upstream_dns.write_text("169.254.1.1\n")
        bundle.dnsmasq_pid.write_text("12345\n")

        with mock.patch("terok_shield.dns.dnsmasq.reload"):
            harness.mode.deny_domain("test-ctr", TEST_DOMAIN)

        from terok_shield.dns.dnsmasq import read_merged_domains

        assert f"-{TEST_DOMAIN}" in bundle.policy_live.read_text()
        assert TEST_DOMAIN not in read_merged_domains(sd)

    def test_reload_raises_without_upstream_dns(
        self, make_hook_mode: HookModeHarnessFactory
    ) -> None:
        """_reload_dnsmasq() raises when upstream DNS is not persisted."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()

        with pytest.raises(RuntimeError, match="upstream DNS not persisted"):
            harness.mode._reload_dnsmasq("test-ctr", sd)

    @pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT])
    def test_a_name_verdict_without_dnsmasq_still_changes_what_the_host_resolves(
        self, tier: DnsTier, make_hook_mode: HookModeHarnessFactory
    ) -> None:
        """A rebuild must not seed the public address the denied name rotates to."""
        harness = make_hook_mode()
        bundle = _launched(harness.config.state_dir, tier)
        bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")

        with mock.patch.object(HookMode, "_reload_dnsmasq") as restart:
            harness.mode.deny_domain("test-ctr", TEST_DOMAIN)
            assert bundle.read_effective().allow_targets() == []
            assert bundle.read_effective().live_deny_targets() == [TEST_DOMAIN]

            harness.mode.allow_domain("test-ctr", TEST_DOMAIN)
            assert bundle.read_effective().allow_targets() == [TEST_DOMAIN]
            assert bundle.policy_live.read_text() == f"+{TEST_DOMAIN}\n"
        restart.assert_not_called()

    def test_allow_domain_passes_when_tier_absent(
        self, make_hook_mode: HookModeHarnessFactory
    ) -> None:
        """allow_domain() proceeds normally when dns_tier file does not exist (pre_start not run)."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()
        StateBundle(sd).upstream_dns.write_text("169.254.1.1\n")
        StateBundle(sd).dnsmasq_pid.write_text("12345\n")
        # dns_tier_path NOT written — pre_start has not run

        with mock.patch("terok_shield.dns.dnsmasq.reload"):
            harness.mode.allow_domain("test-ctr", TEST_DOMAIN)

        assert f"+{TEST_DOMAIN}" in StateBundle(sd).policy_live.read_text()


class TestPreStartDnsTierBranches:
    """pre_start() DNS tier branching — dnsmasq vs dig/getent code paths."""

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_dig_tier_resolves_all_entries(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """When tier is DIG, pre_start resolves all entries (domains + IPs) to cache and says why."""
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.return_value = _MODERN_PODMAN_INFO
        # Mock has() to return False for dnsmasq, True for dig
        harness.runner.has.side_effect = lambda name: name != "dnsmasq"
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN, TEST_IP1]

        args = harness.mode.pre_start("test", ["dev-standard"])

        # dig tier: resolve_and_cache called with ALL entries (domains + IPs)
        harness.dns.resolve_and_cache.assert_called_once()
        call_entries = harness.dns.resolve_and_cache.call_args[0][0]
        assert TEST_DOMAIN in call_entries
        assert TEST_IP1 in call_entries
        # No --dns flag for dig tier
        assert "--dns" not in args
        # The operator learns which tier runs and what restores the live one.
        assert DnsTier.LOOKUP.hint in capsys.readouterr().err

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_refuses_wildcards_on_a_static_tier(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
    ) -> None:
        """A ``*.`` entry stops a static-tier launch before anything resolves, naming the entry."""
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.return_value = _MODERN_PODMAN_INFO
        harness.runner.has.side_effect = lambda name: name != "dnsmasq"
        harness.profiles.compose_profiles.return_value = [f"*.{TEST_DOMAIN}"]

        with pytest.raises(ShieldNeedsSetup, match=rf"lookup tier: \*\.{TEST_DOMAIN}"):
            harness.mode.pre_start("test", ["dev-standard"])

        harness.dns.resolve_and_cache.assert_not_called()

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_records_and_probes_the_configured_dnsmasq(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        make_config: ConfigFactory,
        tmp_path: Path,
    ) -> None:
        """A configured binary is the one every probe runs and the one the bundle records."""
        _set_euid(monkeypatch, 0)
        binary = tmp_path / "dnsmasq-nftset"
        binary.write_text("#!/bin/sh\n")
        binary.chmod(0o755)
        harness = make_hook_mode(config=make_config(dnsmasq_path=binary))
        recorded = str(binary.resolve())
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NFTSET if cmd[0] == recorded else _MODERN_PODMAN_INFO
        )
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

        harness.mode.pre_start("test", ["dev-standard"])

        sd = harness.config.state_dir.resolve()
        assert StateBundle(sd).dnsmasq_command.read_text().strip() == recorded
        assert StateBundle(sd).read_dns_tier() is DnsTier.DNSMASQ_LIVE
        probes = [c.args[0] for c in harness.runner.run.call_args_list if c.args[0][0] != "podman"]
        assert probes
        assert all(cmd[0] == recorded for cmd in probes)
        harness.runner.has.assert_not_called()

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_refuses_a_configured_dnsmasq_that_is_missing(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        make_config: ConfigFactory,
        tmp_path: Path,
    ) -> None:
        """A configured path that does not exist stops the launch and is named."""
        _set_euid(monkeypatch, 0)
        missing = tmp_path / "dnsmasq-missing"
        harness = make_hook_mode(config=make_config(dnsmasq_path=missing))
        harness.runner.run.return_value = _MODERN_PODMAN_INFO

        with pytest.raises(ShieldNeedsSetup, match=str(missing)):
            harness.mode.pre_start("test", ["dev-standard"])

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_without_nftset_runs_dnsmasq_and_resolves_once(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
    ) -> None:
        """A dnsmasq built without nftset serves the container's DNS while the sets are static."""
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NO_NFTSET if Path(cmd[0]).name == "dnsmasq" else _MODERN_PODMAN_INFO
        )
        harness.runner.has.return_value = True
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

        harness.mode.pre_start("test", ["dev-standard"])

        sd = harness.config.state_dir.resolve()
        bundle = StateBundle(sd)
        assert bundle.read_dns_tier() is DnsTier.DNSMASQ_STATIC
        harness.dns.resolve_and_cache.assert_called_once()
        assert "nftset=" not in bundle.dnsmasq_conf.read_text()
        assert "127.0.0.1" in bundle.resolv_conf.read_text()

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_dig_tier_writes_resolv_conf_at_upstream(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
    ) -> None:
        """The dig and getent fallback still owns the container's resolv.conf.

        This guards against #1246. On the AppArmor fallback tiers, shield used
        to remove resolv.conf. The container then used podman's default, which
        lists the host's own nameservers. On a LAN one of those is a router,
        and the egress filter blocks the router as a private range. Shield now
        writes resolv.conf, points it at the forwarder the firewall allows, and
        bind-mounts it on this tier too.
        """
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.return_value = _MODERN_PODMAN_INFO
        harness.runner.has.side_effect = lambda name: name != "dnsmasq"  # dig tier
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

        # Seed a stale query log from a prior dnsmasq-tier launch. The fallback
        # must remove it, or `shield watch` shows historical queries after the
        # downgrade.
        sd = harness.config.state_dir.resolve()
        seed = StateBundle(sd)
        seed.ensure_dirs()
        seed.dnsmasq_log.write_text("stale query\n")

        args = harness.mode.pre_start("test", ["dev-standard"])

        # resolv.conf is bind-mounted :ro on the fallback tier too.
        volume_args = [args[i + 1] for i, a in enumerate(args) if a == "--volume"]
        assert any("/etc/resolv.conf:ro,Z" in v for v in volume_args)
        # ...and points at the upstream forwarder (pasta), not the dnsmasq
        # loopback (no dnsmasq here) and not a leaked host nameserver.
        resolv = StateBundle(sd).resolv_conf.read_text()
        assert f"nameserver {PASTA_DNS}" in resolv
        assert "127.0.0.1" not in resolv
        # No dnsmasq artifacts on the fallback tier, including the stale log.
        assert not StateBundle(sd).dnsmasq_conf.exists()
        assert not StateBundle(sd).dnsmasq_log.exists()

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_dnsmasq_tier_skips_pre_resolution(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
    ) -> None:
        """DNSMASQ tier: no pre-resolution — dnsmasq populates the allow sets per query.

        dnsmasq commits every answered A/AAAA record to the sets before
        forwarding the reply, so the workload cannot race its own answer;
        launch stays O(1) in allowlist size.  A stale ``resolved.ips`` from
        an earlier fallback-tier run is removed so the ruleset seeds from
        literal IPs only.
        """
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NFTSET if Path(cmd[0]).name == "dnsmasq" else _MODERN_PODMAN_INFO
        )
        harness.runner.has.return_value = True  # dnsmasq available (nftset probed via run)
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN, TEST_IP1]
        sd = harness.config.state_dir.resolve()
        stale_cache = StateBundle(sd)
        stale_cache.ensure_dirs()
        stale_cache.resolved_cache.write_text(f"{TEST_IP2}\n")

        args = harness.mode.pre_start("test", ["dev-standard"])

        # dnsmasq tier: no static resolution, and the stale cache is gone.
        harness.dns.resolve_and_cache.assert_not_called()
        assert not StateBundle(sd).resolved_cache.exists()
        # The composed profiles are written to the project-allow tier (domains
        # included) so dnsmasq's --nftset can add on-demand as new records arrive.
        project_allow = StateBundle(sd).tier_path("project_allow").read_text()
        assert f"+{TEST_DOMAIN}" in project_allow
        # No --dns flag (triggers pasta to bind host port 53, fails rootless).
        # Instead, resolv.conf is pre-written and bind-mounted :ro via --volume.
        assert "--dns" not in args
        assert "--volume" in args
        volume_args = [args[i + 1] for i, a in enumerate(args) if a == "--volume"]
        assert any("/etc/resolv.conf:ro,Z" in v for v in volume_args)
        # The resolv.conf source file exists and points to dnsmasq
        sd = harness.config.state_dir.resolve()
        resolv = StateBundle(sd).resolv_conf
        assert resolv.is_file()
        assert "127.0.0.1" in resolv.read_text()

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_dnsmasq_tier_krun_runtime_uses_link_local_bind(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        make_config: ConfigFactory,
    ) -> None:
        """Under the krun runtime, dnsmasq binds to the link-local address.

        The microVM guest can't reach netns ``127.0.0.1`` (its own
        loopback is separate from the netns), so shield writes the
        link-local bind into both the dnsmasq config and the
        bind-mounted resolv.conf.  The OCI hook adds the address to
        ``lo`` at createRuntime time.
        """
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode(config=make_config(runtime=ShieldRuntime.KRUN))
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NFTSET if Path(cmd[0]).name == "dnsmasq" else _MODERN_PODMAN_INFO
        )
        harness.runner.has.return_value = True
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

        harness.mode.pre_start("test", ["dev-standard"])

        sd = harness.config.state_dir.resolve()
        resolv = StateBundle(sd).resolv_conf
        assert resolv.is_file()
        assert DNSMASQ_BIND_KRUN in resolv.read_text()
        assert "127.0.0.1" not in resolv.read_text()
        conf = StateBundle(sd).dnsmasq_conf.read_text()
        assert f"listen-address={DNSMASQ_BIND_KRUN}" in conf

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_a_launch_takes_its_listen_address_from_the_callers_runtime(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        make_config: ConfigFactory,
    ) -> None:
        """A launch starts a new container, so the address an earlier one left does not decide.

        Only a refresh keeps the address on record: there the container is
        the one that was launched with it.
        """
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode(config=make_config(runtime=ShieldRuntime.KRUN))
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NFTSET if Path(cmd[0]).name == "dnsmasq" else _MODERN_PODMAN_INFO
        )
        harness.runner.has.return_value = True
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]
        bundle = StateBundle(harness.config.state_dir.resolve())
        bundle.ensure_dirs()
        bundle.dnsmasq_conf.write_text(f"listen-address={DNSMASQ_BIND_DEFAULT}\n")

        harness.mode.pre_start("test", ["dev-standard"])

        assert dnsmasq.listen_address(bundle.state_dir) == DNSMASQ_BIND_KRUN
        assert bundle.resolv_conf.read_text().startswith(f"nameserver {DNSMASQ_BIND_KRUN}\n")

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_a_launch_that_cannot_replace_the_dnsmasq_config_leaves_it_whole(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
        make_config: ConfigFactory,
    ) -> None:
        """A full disk at the config's replace fails the launch and keeps the earlier config."""
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode(config=make_config(runtime=ShieldRuntime.KRUN))
        harness.runner.run.side_effect = lambda cmd, **_kw: (
            _DNSMASQ_VERSION_NFTSET if Path(cmd[0]).name == "dnsmasq" else _MODERN_PODMAN_INFO
        )
        harness.runner.has.return_value = True
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]
        bundle = StateBundle(harness.config.state_dir.resolve())
        bundle.ensure_dirs()
        before = f"listen-address={DNSMASQ_BIND_DEFAULT}\n"
        bundle.dnsmasq_conf.write_text(before)
        replace = os.replace

        def full_at_the_config(source: str, destination: Path) -> None:
            if Path(destination).name == bundle.dnsmasq_conf.name:
                raise OSError("disk full")
            replace(source, destination)

        monkeypatch.setattr(os, "replace", full_at_the_config)

        with pytest.raises(OSError, match="disk full"):
            harness.mode.pre_start("test", ["dev-standard"])

        assert bundle.dnsmasq_conf.read_text() == before

    @mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
    def test_pre_start_getent_tier_resolves_all_entries(
        self,
        _has_hooks: mock.Mock,
        monkeypatch: pytest.MonkeyPatch,
        make_hook_mode: HookModeHarnessFactory,
    ) -> None:
        """When tier is GETENT (no dnsmasq, no dig), pre_start still resolves all entries."""
        _set_euid(monkeypatch, 0)
        harness = make_hook_mode()
        harness.runner.run.return_value = _MODERN_PODMAN_INFO
        harness.runner.has.return_value = False  # nothing available
        harness.profiles.compose_profiles.return_value = [TEST_DOMAIN]

        args = harness.mode.pre_start("test", ["dev-standard"])

        harness.dns.resolve_and_cache.assert_called_once()
        assert "--dns" not in args


class TestDenyDomainWithReload:
    """deny_domain() removes domain and triggers dnsmasq reload."""

    def test_deny_domain_triggers_reload(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """deny_domain() records ``-domain`` in the overlay and reloads dnsmasq."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        bundle = StateBundle(sd)
        bundle.ensure_dirs()
        bundle.dns_tier.write_text(f"{DnsTier.DNSMASQ_LIVE.value}\n")
        bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")
        bundle.upstream_dns.write_text("169.254.1.1\n")
        bundle.dnsmasq_pid.write_text("12345\n")

        with mock.patch("terok_shield.dns.dnsmasq.reload"):
            harness.mode.deny_domain("test-ctr", TEST_DOMAIN)

        assert f"-{TEST_DOMAIN}" in bundle.policy_live.read_text()

    def test_deny_domain_reloads_on_dnsmasq_tier(
        self, make_hook_mode: HookModeHarnessFactory
    ) -> None:
        """deny_domain() reloads dnsmasq on the dnsmasq tier (no dedup skip)."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        bundle = StateBundle(sd)
        bundle.ensure_dirs()
        bundle.dns_tier.write_text(f"{DnsTier.DNSMASQ_LIVE.value}\n")
        bundle.upstream_dns.write_text("169.254.1.1\n")

        with mock.patch("terok_shield.dns.dnsmasq.reload") as mock_reload:
            harness.mode.deny_domain("test-ctr", TEST_DOMAIN)
        mock_reload.assert_called_once()


class TestContainerRulesetDnsTier:
    """_container_ruleset() uses persisted DNS tier for set_timeout."""

    def test_dnsmasq_tier_enables_set_timeout(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """When dns.tier is 'dnsmasq', RulesetBuilder gets set_timeout."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()
        StateBundle(sd).upstream_dns.write_text("169.254.1.1\n")
        StateBundle(sd).dns_tier.write_text(f"{DnsTier.DNSMASQ_LIVE.value}\n")

        harness.runner.podman_inspect.return_value = "42"
        harness.runner.run.side_effect = [
            "nameserver 127.0.0.1\n",  # podman unshare cat resolv.conf
            "",  # podman unshare cat /proc/.../route
        ]

        ruleset = harness.mode._container_ruleset("test-ctr")
        assert ruleset._set_timeout == "30m"

    def test_dig_tier_no_set_timeout(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """When dns.tier is 'dig', RulesetBuilder has no timeout."""
        harness = make_hook_mode()
        sd = harness.config.state_dir.resolve()
        StateBundle(sd).ensure_dirs()
        StateBundle(sd).upstream_dns.write_text("169.254.1.1\n")
        StateBundle(sd).dns_tier.write_text(f"{DnsTier.LOOKUP.value}\n")

        harness.runner.podman_inspect.return_value = "42"
        harness.runner.run.side_effect = [
            "nameserver 169.254.1.1\n",
            "",
        ]

        ruleset = harness.mode._container_ruleset("test-ctr")
        assert ruleset._set_timeout == ""

    def test_no_tier_file_no_rebuild(self, make_hook_mode: HookModeHarnessFactory) -> None:
        """A rebuild must never let a running dnsmasq write to an untimed policy set."""
        harness = make_hook_mode()

        with pytest.raises(RuntimeError, match="no persisted DNS tier"):
            harness.mode._container_ruleset("test-ctr")


# ── Additional coverage tests ─────────────────────────────


def test_upstream_dns_for_mode_raises_on_unknown_mode() -> None:
    """_upstream_dns_for_mode() raises ValueError for unrecognised network modes."""
    from terok_shield.hooks.mode import _upstream_dns_for_mode

    with pytest.raises(ValueError, match="Cannot determine upstream DNS"):
        _upstream_dns_for_mode("bridge")


def test_gateways_for_mode_raises_on_unknown_mode() -> None:
    """_gateways_for_mode() raises ValueError for unrecognised network modes."""
    from terok_shield.hooks.mode import _gateways_for_mode

    with pytest.raises(ValueError, match="Cannot determine gateways"):
        _gateways_for_mode("bridge")


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_never_writes_per_task_hooks(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """Even future Podman versions use setup-installed global hooks."""
    _set_euid(monkeypatch, 1000)
    harness = make_hook_mode(config=make_config())
    # Do not infer hypothetical hook behavior from a version number.
    harness.runner.run.return_value = json.dumps(
        {"host": {"rootlessNetworkCmd": "pasta"}, "version": {"Version": "99.0.0"}}
    )
    harness.profiles.compose_profiles.return_value = []

    args = harness.mode.pre_start("test", ["dev-standard"])

    assert "--hooks-dir" not in args


def test_shield_state_returns_disengaged(make_hook_mode: HookModeHarnessFactory) -> None:
    """shield_state() returns DISENGAGED when the disengaged ruleset is active but not the down one."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = "some rules"
    # First call (disengaged=False): non-empty errors → not DOWN, continue
    # Second call (disengaged=True): empty list → DISENGAGED
    harness.ruleset.verify_down.side_effect = [["not down"], []]

    assert harness.mode.shield_state("test-ctr") == ShieldState.DISENGAGED


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_with_denied_ips_includes_deny_elements(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start(security_deny=…) writes the t20 tier and it reaches the ruleset."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"], security_deny=[TEST_IP1])

    bundle = StateBundle(config.state_dir)
    assert f"-{TEST_IP1}" in bundle.tier_path("security_deny").read_text()
    ruleset = bundle.ruleset.read_text()
    assert "t20_security_deny_v4" in ruleset
    assert TEST_IP1 in ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_writes_generated_provider_allow_tier(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start(provider_allow=…) writes the t30 tier as ``+host`` lines."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"], provider_allow=[TEST_DOMAIN])

    tier = StateBundle(config.state_dir).tier_path("provider_allow").read_text()
    assert f"+{TEST_DOMAIN}" in tier


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_clears_generated_tiers_when_absent(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start owns t20/t30 — a launch without a projection clears stale content."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    bundle = StateBundle(config.state_dir)
    bundle.ensure_dirs()
    bundle.write_tier("provider_allow", f"+{TEST_DOMAIN}\n")  # left by a prior launch

    harness.mode.pre_start("test", ["dev-standard"])

    assert bundle.tier_path("provider_allow").read_text() == ""


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_merges_project_allow_into_t40(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start(project_allow=…) merges authored hosts into the t40 project-allow tier."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = [TEST_DOMAIN2]

    harness.mode.pre_start("test", ["dev-standard"], project_allow=[TEST_DOMAIN])

    tier = StateBundle(config.state_dir).tier_path("project_allow").read_text()
    assert f"+{TEST_DOMAIN}" in tier  # authored
    assert f"+{TEST_DOMAIN2}" in tier  # composed profile — both land in t40


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_writes_override_tier_and_seeds_t10(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start(override=…) writes t10 and seeds the override nft set (above the deny)."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"], override=[TEST_IP1])

    bundle = StateBundle(config.state_dir)
    assert f"+{TEST_IP1}" in bundle.tier_path("override").read_text()
    ruleset = bundle.ruleset.read_text()
    assert "t10_override_v4" in ruleset
    assert TEST_IP1 in ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_statically_resolves_security_deny(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """t20 domains are statically resolved into the deny cache on every DNS tier.

    The deny must hold by *address*: it is what ``shield down`` repopulates
    the deny set from, and dnsmasq interception can never populate a deny.
    The resolved IPs must reach the pre-generated ruleset's deny elements.
    """
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    bundle = StateBundle(config.state_dir)

    def _fake_resolve(names: list[str], cache_path: Path, **_kw: object) -> None:
        if cache_path == bundle.deny_resolved:
            cache_path.write_text(f"{TEST_DOMAIN} {TEST_IP2}\n")

    harness.dns.resolve_names_and_cache.side_effect = _fake_resolve

    harness.mode.pre_start("test", ["dev-standard"], security_deny=[TEST_DOMAIN, TEST_IP3])

    deny_calls = [
        c
        for c in harness.dns.resolve_names_and_cache.call_args_list
        if c.args[1] == bundle.deny_resolved
    ]
    assert len(deny_calls) == 1
    # Names only — a literal reaches the set from the tier — and a name that
    # answers nothing at a later refresh keeps the addresses it had.
    assert deny_calls[0].args[0] == [TEST_DOMAIN]
    assert deny_calls[0].kwargs["keep_unanswered"] is True
    ruleset = bundle.ruleset.read_text()
    assert "t20_security_deny_v4" in ruleset
    assert TEST_IP2 in ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_clears_stale_deny_cache_when_deny_tier_empties(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """An emptied deny tier removes the stale resolved-deny cache."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    bundle = StateBundle(config.state_dir)
    bundle.ensure_dirs()
    bundle.deny_resolved.write_text(f"{TEST_IP2}\n")  # left by a prior launch

    harness.mode.pre_start("test", ["dev-standard"])

    assert not bundle.deny_resolved.exists()


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_override_range_is_seeded_and_logged(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """A CIDR in the override tier opens the whole range — loudly: warning + audit event."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    with caplog.at_level(logging.WARNING):
        harness.mode.pre_start("test", ["dev-standard"], override=[BROAD_CIDR_8])

    assert any(BROAD_CIDR_8 in record.message for record in caplog.records)
    harness.audit.log_event.assert_any_call("test", "override_range", detail=BROAD_CIDR_8)
    assert BROAD_CIDR_8 in StateBundle(config.state_dir).ruleset.read_text()


# ── Container ID persistence ─────────────────────────────


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_does_not_inspect_container(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """pre_start() must not call podman inspect (container doesn't exist yet)."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []

    harness.mode.pre_start("test", ["dev-standard"])

    harness.runner.podman_inspect.assert_not_called()
    assert not StateBundle(config.state_dir).container_id.exists()


def test_shield_up_repopulates_deny_sets(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """shield_up() repopulates deny sets from deny.list."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""
    harness.ruleset.verify_down.return_value = ["not down"]

    # Write a deny.list
    _b = StateBundle(config.state_dir)
    _b.ensure_dirs()
    _b.write_tier("security_deny", f"-{TEST_IP1}\n")

    harness.mode.shield_up("test-ctr")

    # Verify deny elements were sent via nsenter
    deny_calls = [c for c in harness.runner.nft_via_nsenter.call_args_list if c.kwargs.get("stdin")]
    assert any(TEST_IP1 in (c.kwargs.get("stdin", "") or "") for c in deny_calls)


def test_shield_down_repopulates_deny_sets(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """shield_down() repopulates deny sets from deny.list so denies survive shield-down."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = []

    # Write a deny.list before going down
    _b = StateBundle(config.state_dir)
    _b.ensure_dirs()
    _b.write_tier("security_deny", f"-{TEST_IP1}\n")

    harness.mode.shield_down("test-ctr", disengaged=False)

    # The table and its deny elements become visible in the same transaction.
    transactions = [stdin for stdin in _stdins(harness) if stdin]
    assert len(transactions) == 1
    assert "down ruleset" in transactions[0]
    assert TEST_IP1 in transactions[0]


@pytest.mark.parametrize("initial", [ShieldState.UP, ShieldState.OFFLINE])
def test_shield_down_installs_both_deny_families_and_override_atomically(
    make_hook_mode: HookModeHarnessFactory, initial: ShieldState
) -> None:
    """Every accepting table publication already contains its mandatory denies."""
    harness = make_hook_mode()
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = []
    bundle = StateBundle(harness.config.state_dir)
    bundle.ensure_dirs()
    bundle.write_tier("security_deny", f"-{TEST_IP1}\n-{IPV6_CLOUDFLARE}\n")
    bundle.write_tier("override", f"+{TEST_IP2}\n")

    listing = RulesetBuilder().build_up() if initial == ShieldState.UP else ""
    with mock.patch.object(HookMode, "_list_table", return_value=listing):
        harness.mode.shield_down("test-ctr")

    (transaction,) = [stdin for stdin in _stdins(harness) if stdin]
    assert ("delete table" in transaction) is (initial != ShieldState.OFFLINE)
    assert "down ruleset" in transaction
    assert f"t20_security_deny_v4 {{ {TEST_IP1}" in transaction
    assert f"t20_security_deny_v6 {{ {IPV6_CLOUDFLARE}" in transaction
    assert f"t10_override_v4 {{ {TEST_IP2}" in transaction


def test_shield_down_cannot_publish_without_reading_deny_seed(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """An unreadable policy prevents the accepting transaction from being sent."""
    harness = make_hook_mode()
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.ruleset.build_down.return_value = "down ruleset"
    with (
        mock.patch.object(HookMode, "_list_table", return_value=""),
        mock.patch.object(StateBundle, "read_denied_ips", side_effect=OSError("unreadable")),
        pytest.raises(OSError, match="unreadable"),
    ):
        harness.mode.shield_down("test-ctr")
    assert _stdins(harness) == []


def test_shield_down_failed_transaction_does_not_attempt_later_seed(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """An nft failure leaves no later accepting-table or seed transaction to run."""
    harness = make_hook_mode()
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "rejected")
    bundle = StateBundle(harness.config.state_dir)
    bundle.ensure_dirs()
    bundle.write_tier("security_deny", f"-{TEST_IP1}\n")
    with (
        mock.patch.object(HookMode, "_list_table", return_value=""),
        pytest.raises(ExecError),
    ):
        harness.mode.shield_down("test-ctr")
    (transaction,) = _stdins(harness)
    assert "down ruleset" in transaction
    assert TEST_IP1 in transaction


@pytest.mark.parametrize("transition", ["up", "down"])
def test_shield_transitions_reseed_override_set(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    transition: str,
) -> None:
    """shield_up()/shield_down() re-seed the t10 override set from the bundle.

    The table rebuild recreates every set empty; without the re-seed a
    break-glass override would silently die (still t20-denied) after one
    down/up cycle and only recover on container re-creation.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = [] if transition == "down" else ["not down"]

    _b = StateBundle(config.state_dir)
    _b.ensure_dirs()
    _b.write_tier("override", f"+{TEST_IP1}\n")

    getattr(harness.mode, f"shield_{transition}")("test-ctr")

    stdins = [
        c.kwargs.get("stdin", "") or "" for c in harness.runner.nft_via_nsenter.call_args_list
    ]
    assert any("t10_override_v4" in s and TEST_IP1 in s for s in stdins)


def test_disengaged_reseeds_the_override_but_no_deny_set(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """DISENGAGED tags break-glass traffic ``ALLOWED``, so it needs t10 — and no t20.

    Without the override set, a host the operator broke glass for would land
    in the ``DOWN`` catch-all's records as if UP would have refused it; the
    deny set, which DISENGAGED does not reference, stays empty for the next
    ``shield up`` to repopulate.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_down.return_value = []

    bundle = StateBundle(config.state_dir)
    bundle.ensure_dirs()
    bundle.write_tier("override", f"+{TEST_IP1}\n")
    bundle.write_tier("security_deny", f"-{TEST_IP2}\n")

    harness.mode.shield_down("test-ctr", disengaged=True)

    stdins = [
        c.kwargs.get("stdin", "") or "" for c in harness.runner.nft_via_nsenter.call_args_list
    ]
    assert any("t10_override_v4" in s and TEST_IP1 in s for s in stdins)
    assert not any("t20_security_deny" in s for s in stdins)


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_refresh_rewrites_tiers_and_ruleset(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """refresh() re-authors an existing bundle — current tier data replaces the frozen one.

    A plain restart replays ``ruleset.nft`` through the OCI hook, so a
    roster/config change between creation and restart must land in the
    regenerated artifacts, not just the tier files.
    """
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    harness.mode.pre_start("test", ["dev-standard"], security_deny=[TEST_IP1])

    harness.mode.refresh("test", ["dev-standard"], security_deny=[TEST_IP2])

    bundle = StateBundle(config.state_dir)
    tier = bundle.tier_path("security_deny").read_text()
    assert f"-{TEST_IP2}" in tier
    assert f"-{TEST_IP1}" not in tier
    ruleset = bundle.ruleset.read_text()
    assert TEST_IP2 in ruleset
    assert TEST_IP1 not in ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_refresh_override_range_is_logged(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """refresh() logs a CIDR override the way pre_start() does: a warning and an audit event."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    harness.mode.pre_start("test", ["dev-standard"])
    harness.audit.log_event.reset_mock()

    with caplog.at_level(logging.WARNING):
        harness.mode.refresh("test", ["dev-standard"], override=[BROAD_CIDR_8])

    assert any(BROAD_CIDR_8 in record.message for record in caplog.records)
    harness.audit.log_event.assert_any_call("test", "override_range", detail=BROAD_CIDR_8)
    assert BROAD_CIDR_8 in StateBundle(config.state_dir).ruleset.read_text()


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_refresh_reuses_persisted_network_mode(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """refresh() derives its gateways from the bundle, never from a fresh ``podman info``.

    A restart must rebuild for the network mode the container was launched
    with — re-detecting could disagree with the mounts and annotations, and
    would put a ``podman info`` probe on an interactive path.
    """
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    harness.mode.pre_start("test", ["dev-standard"])
    assert StateBundle(config.state_dir).network_mode.read_text().strip() == "pasta"
    harness.runner.run.reset_mock()

    harness.mode.refresh("test", ["dev-standard"])

    assert not [c for c in harness.runner.run.call_args_list if "info" in c.args[0]]


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_refresh_accepts_a_bundle_written_under_the_retired_tier_name(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """A container launched before the tier rename still restarts.

    Its bundle records ``dig``.  Read as a raw value that has to be a
    ``DnsTier``, that aborts the restart with a ValueError naming an enum;
    read through the bundle, it is the ``lookup`` tier it always was.
    """
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    harness.mode.pre_start("test", ["dev-standard"])
    StateBundle(config.state_dir).dns_tier.write_text("dig\n")

    harness.mode.refresh("test", ["dev-standard"])


def test_refresh_without_prepared_bundle_raises(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """refresh() refuses a state dir pre_start never prepared (no persisted DNS tier)."""
    harness = make_hook_mode(config=make_config())

    with pytest.raises(RuntimeError, match="persisted DNS tier"):
        harness.mode.refresh("test", ["dev-standard"])


def test_detect_dns_tier_audits_advisory_when_apparmor_blocks(
    make_hook_mode: HookModeHarnessFactory, tmp_path: Path
) -> None:
    """_detect_dns_tier falls back and audits the AppArmor advisory when dnsmasq is confined."""
    harness = make_hook_mode()
    harness.runner.has.side_effect = lambda name: name in ("dnsmasq", "dig")

    def _run(cmd: list[str], **_kw: object) -> str:
        if "--version" in cmd:
            return "Dnsmasq version 2.92\nCompile time options: nftset\n"
        if "--test" in cmd:
            raise ExecError(cmd, 3, "dnsmasq: cannot read config: Permission denied\n")
        return ""

    harness.runner.run.side_effect = _run

    tier = harness.mode._detect_dns_tier("some-task", tmp_path, DNSMASQ_SBIN)

    assert tier is DnsTier.LOOKUP
    harness.audit.log_event.assert_called_once()
    detail = harness.audit.log_event.call_args.kwargs["detail"]
    assert "AppArmor" in detail


# ── resolve() ────────────────────────────────────────────────────────────


def _authored_bundle(state_dir: Path, tier: DnsTier) -> StateBundle:
    """A bundle as a launch leaves it: a DNS tier and one domain in each resolved tier."""
    bundle = StateBundle(state_dir)
    bundle.ensure_dirs()
    bundle.dns_tier.write_text(f"{tier.value}\n")
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")
    bundle.write_tier("override", f"+{TEST_DOMAIN2}\n")
    bundle.write_tier("security_deny", f"-{CONTAINER_HOSTNAME}\n")
    return bundle


def test_resolve_needs_a_launched_bundle(make_hook_mode: HookModeHarnessFactory) -> None:
    """Without the DNS tier pre_start persists, resolve() has nothing to resolve against."""
    mode = make_hook_mode().mode
    with pytest.raises(RuntimeError, match="no persisted DNS tier"):
        mode.resolve()


@pytest.mark.parametrize("force", [False, True], ids=["fresh-cache", "force"])
def test_resolve_refreshes_every_cache_and_rewrites_no_tier(
    make_hook_mode: HookModeHarnessFactory, force: bool
) -> None:
    """On a static tier, resolve() re-resolves allow, override, project and deny; the authored tiers stay."""
    harness = make_hook_mode()
    bundle = _authored_bundle(harness.config.state_dir.resolve(), DnsTier.GETENT)
    tiers = ("project_allow", "override", "security_deny")
    authored = {tier: bundle.tier_path(tier).read_text() for tier in tiers}
    harness.dns.resolve_and_cache.return_value = [TEST_IP1]

    assert harness.mode.resolve(force=force) == [TEST_IP1]

    calls = harness.dns.resolve_and_cache.call_args_list
    assert [c.args[1] for c in calls] == [bundle.resolved_cache]
    assert {c.kwargs["force"] for c in calls} == {force}
    # The override, project and deny names resolve one by one, into caches
    # that keep them apart; each keeps a name's addresses when it goes silent.
    named = harness.dns.resolve_names_and_cache.call_args_list
    assert [(c.args[0], c.args[1]) for c in named] == [
        ([TEST_DOMAIN2], bundle.override_resolved),
        ([TEST_DOMAIN], bundle.project_resolved),
        ([CONTAINER_HOSTNAME], bundle.deny_resolved),
    ]
    assert {c.kwargs["force"] for c in named} == {force}
    assert {c.kwargs["source_mtime"] for c in named} == {bundle.policy_mtime()}
    assert [c.kwargs.get("keep_unanswered", False) for c in named] == [True, True, True]
    assert {tier: bundle.tier_path(tier).read_text() for tier in tiers} == authored


def test_resolve_keeps_the_overlays_denied_names_apart_from_the_security_tier(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """Security names and runtime-denied names resolve into separate caches.

    Both still seed t20, but only the security tier's addresses are refused
    to a live allow; the operator's own denies stay theirs to lift.
    """
    harness = make_hook_mode()
    bundle = _authored_bundle(harness.config.state_dir.resolve(), DnsTier.DNSMASQ_LIVE)
    bundle.overlay_set("-", TEST_DOMAIN2)
    bundle.overlay_set("-", TEST_IP3)

    harness.mode.resolve()

    targets = {c.args[1]: c.args[0] for c in harness.dns.resolve_names_and_cache.call_args_list}
    assert targets[bundle.deny_resolved] == [CONTAINER_HOSTNAME]
    assert targets[bundle.live_deny_resolved] == [TEST_DOMAIN2]


def test_resolve_drops_a_stale_overlay_deny_cache(make_hook_mode: HookModeHarnessFactory) -> None:
    """With no denied name left in the overlay, its cache goes — nothing is resolved for it."""
    harness = make_hook_mode()
    bundle = _authored_bundle(harness.config.state_dir.resolve(), DnsTier.DNSMASQ_LIVE)
    bundle.live_deny_resolved.write_text(f"{TEST_IP4}\n")

    harness.mode.resolve()

    assert not bundle.live_deny_resolved.exists()
    assert bundle.live_deny_resolved not in {
        c.args[1] for c in harness.dns.resolve_names_and_cache.call_args_list
    }


def test_resolve_leaves_live_tier_allow_resolution_to_dnsmasq(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """dnsmasq-live resolves allowed domains per query: resolve() drops a stale allow cache."""
    harness = make_hook_mode()
    bundle = _authored_bundle(harness.config.state_dir.resolve(), DnsTier.DNSMASQ_LIVE)
    bundle.resolved_cache.write_text(f"{TEST_IP4}\n")

    assert harness.mode.resolve() == []

    assert not bundle.resolved_cache.exists()
    harness.dns.resolve_and_cache.assert_not_called()
    # Overrides and pinned allows never ride dnsmasq, and dnsmasq never fills
    # a deny: even the live tier resolves all three itself.
    named = harness.dns.resolve_names_and_cache.call_args_list
    assert [c.args[1] for c in named] == [
        bundle.override_resolved,
        bundle.project_resolved,
        bundle.deny_resolved,
    ]


# ── the timed allow-all window ───────────────────────────────────────────


def test_arm_window_adds_the_default_routes_with_the_kernel_timeout(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """arm_window() hands nft the element that expires on its own."""
    harness = make_hook_mode()
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.arm_window("test-ctr", "5m")

    stdin = harness.runner.nft_via_nsenter.call_args.kwargs["stdin"]
    assert f"bypass_window_v4 {{ {ANY_IPV4} timeout 5m }}" in stdin
    assert f"bypass_window_v6 {{ {ANY_IPV6} timeout 5m }}" in stdin
    # A re-arm replaces the countdown even where a plain add would keep the old one.
    assert stdin.startswith("flush set inet terok_shield bypass_window_v4\n")


@pytest.mark.parametrize(
    "posture",
    [
        pytest.param(ShieldState.DOWN, id="down"),
        pytest.param(ShieldState.DISENGAGED, id="disengaged"),
        pytest.param(ShieldState.QUARANTINE, id="quarantine"),
        pytest.param(ShieldState.OFFLINE, id="offline"),
        pytest.param(ShieldState.ERROR, id="error"),
    ],
)
def test_arm_window_refuses_outside_up_and_arms_nothing(
    make_hook_mode: HookModeHarnessFactory, posture: ShieldState
) -> None:
    """Only the UP chain reads the window set, so arming it anywhere else is refused.

    A silent arm would report an open window that grants nothing — in DOWN the
    shield accepts by default already, and quarantine drops every packet.
    """
    harness = make_hook_mode()
    expected = WINDOW_NEEDS_UP.format(container="test-ctr", posture=posture.value)
    with (
        mock.patch.object(HookMode, "shield_state", return_value=posture),
        pytest.raises(RuntimeError) as ctx,
    ):
        harness.mode.arm_window("test-ctr", "5m")
    assert str(ctx.value) == expected
    harness.runner.nft_via_nsenter.assert_not_called()


def test_arm_window_refuses_a_timeout_nft_would_not_take(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A duration that is not an nft timeout never reaches the kernel."""
    harness = make_hook_mode()
    with pytest.raises(ValueError, match="Invalid nft timeout"):
        harness.mode.arm_window("test-ctr", "5m; drop")
    harness.runner.nft_via_nsenter.assert_not_called()


def test_disarm_window_flushes_both_families(make_hook_mode: HookModeHarnessFactory) -> None:
    """disarm_window() closes the window before its timeout runs out."""
    harness = make_hook_mode()
    harness.mode.disarm_window("test-ctr")

    stdin = harness.runner.nft_via_nsenter.call_args.kwargs["stdin"]
    assert stdin.count("flush set") == 2


def _numeric_listing(*, learned: str = "", window: str = "") -> str:
    """A ``nft -T list table`` shape: the t40 set (maybe with a learned element) ahead of the window."""
    t40 = f"\t\telements = {{ {learned} }}\n" if learned else ""
    win = f"\t\telements = {{ {window} }}\n" if window else ""
    return (
        "table inet terok_shield {\n"
        "\tset t40_project_allow_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n"
        f"{t40}\t}}\n\n"
        "\tset bypass_window_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n"
        f"{win}\t}}\n"
        "}\n"
    )


def test_inspect_reads_posture_and_window_from_one_numeric_listing(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """One ``nft -T`` listing answers both, and the countdown is the window's own.

    A learned t40 address prints its countdown first; reading the first
    ``expires`` of the listing would report that instead of the window.
    """
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = _numeric_listing(
        learned=f"{TEST_IP1} expires 1799s", window=f"{ANY_IPV4} timeout 300s expires 299s"
    )
    with mock.patch.object(HookMode, "_classify", return_value=ShieldState.UP):
        reading = harness.mode.inspect("test-ctr")

    assert reading == ShieldReading(state=ShieldState.UP, bypass_remaining=299)
    harness.runner.nft_via_nsenter.assert_called_once_with(
        "test-ctr", "-T", "list", "table", "inet", "terok_shield", check=False
    )


def test_inspect_reports_no_window_when_none_is_open(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """An empty window set means closed — not unknown."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = _numeric_listing(learned=f"{TEST_IP1} expires 9s")
    with mock.patch.object(HookMode, "_classify", return_value=ShieldState.UP):
        assert harness.mode.inspect("test-ctr").bypass_remaining is None


@pytest.mark.parametrize("posture", [ShieldState.DOWN, ShieldState.DISENGAGED, ShieldState.ERROR])
def test_inspect_reports_a_window_for_up_alone(
    make_hook_mode: HookModeHarnessFactory, posture: ShieldState
) -> None:
    """Only the UP chain reads the window set: elsewhere an element grants nothing to count down."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = _numeric_listing(
        window=f"{ANY_IPV4} timeout 300s expires 120s"
    )
    with mock.patch.object(HookMode, "_classify", return_value=posture):
        assert harness.mode.inspect("test-ctr") == ShieldReading(state=posture)


@pytest.mark.parametrize(
    ("window", "expected"),
    [
        pytest.param(
            f"{ANY_IPV4} timeout 300s expires 299s",
            ShieldReading(state=ShieldState.UP, bypass_remaining=299),
            id="timed",
        ),
        pytest.param(ANY_IPV4, ShieldReading(state=ShieldState.ERROR), id="never-expires"),
    ],
)
def test_inspect_never_reads_a_permanent_window_as_the_trusted_up(
    make_hook_mode: HookModeHarnessFactory, window: str, expected: ShieldReading
) -> None:
    """A window element with no timeout has no countdown — and no UP posture holds one.

    The shield never adds such an element, so one found in the kernel was put
    there from outside: the posture reads as an error, never as plain ``up``
    with the window closed.
    """
    builder = RulesetBuilder()
    harness = make_hook_mode(ruleset=builder)
    harness.runner.nft_via_nsenter.return_value = builder.build_up() + _numeric_listing(
        window=window
    )

    assert harness.mode.inspect("test-ctr") == expected


def test_arm_window_refuses_a_window_that_would_never_close(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """``0s`` is nft's *never* — refused before the posture is even read."""
    harness = make_hook_mode()
    with pytest.raises(ValueError, match="never expires"):
        harness.mode.arm_window("test-ctr", "0m")
    harness.runner.nft_via_nsenter.assert_not_called()


def test_inspect_survives_a_container_without_the_table(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """nft failing (no table, container gone) reads as offline with no window, not a crash."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "No such file or directory")
    assert harness.mode.inspect("test-ctr") == ShieldReading(state=ShieldState.OFFLINE)


def test_shield_state_is_the_reading_posture(make_hook_mode: HookModeHarnessFactory) -> None:
    """shield_state() answers from the same one listing inspect() reads."""
    harness = make_hook_mode()
    reading = ShieldReading(state=ShieldState.DOWN)
    with mock.patch.object(HookMode, "inspect", return_value=reading) as inspect:
        assert harness.mode.shield_state("test-ctr") is ShieldState.DOWN
    inspect.assert_called_once_with("test-ctr")


def test_rules_listing_keeps_nfts_own_durations(make_hook_mode: HookModeHarnessFactory) -> None:
    """The ``rules`` verb shows people nft's compound form — no ``-T`` there."""
    harness = make_hook_mode()
    harness.mode.list_rules("test-ctr")
    harness.runner.nft_via_nsenter.assert_called_once_with(
        "test-ctr", "list", "table", "inet", "terok_shield", check=False
    )


def test_container_host_alias_is_podmans_name_for_the_host() -> None:
    """The alias shield pins with ``--add-host`` is podman's own name for the host."""
    assert CONTAINER_HOST_ALIAS == CONTAINER_HOSTNAME


# ── t10 override expiry ──────────────────────────────────────────────────

_SOON = date.today() + timedelta(days=7)
_SOON_ISO = _SOON.isoformat()
"""``_SOON`` as a grant's *expires*, spelled once so a ``pytest.raises`` holds the grant alone."""
_PAST = date.today() - timedelta(days=1)
_REASON = "vendor outage, direct debug #42"
"""A reason as an operator types it — spaces, a comma, a ``#`` — which the tier must keep whole."""


def _launched(state_dir: Path, tier: DnsTier) -> StateBundle:
    """A bundle as pre_start leaves it — enough for refresh() and the live verbs."""
    bundle = StateBundle(state_dir)
    bundle.ensure_dirs()
    bundle.dns_tier.write_text(f"{tier.value}\n")
    bundle.network_mode.write_text("pasta\n")
    bundle.upstream_dns.write_text(f"{PASTA_DNS}\n")
    return bundle


def _deadline(day: date) -> int:
    """The epoch second an override expiring on *day* runs out at."""
    return int(expiry_deadline(day.isoformat()).timestamp())


def _stdins(harness: HookModeHarness) -> list[str]:
    """Every nft stdin the harness's runner was handed, in order."""
    return [c.kwargs.get("stdin") or "" for c in harness.runner.nft_via_nsenter.call_args_list]


def _override_cache_answers(harness: HookModeHarness, cache_text: str) -> None:
    """Make every override-name resolution answer *cache_text* — what DNS answered per name.

    A refresh writes it to the cache.  A grant takes the answers in memory
    (``resolve_names``) and caches them itself, once the tier records it.
    """
    answers = {
        name: addresses
        for name, *addresses in (line.split() for line in cache_text.splitlines() if line.strip())
    }

    def _resolve(names: list[str], cache: Path, **_kwargs: object) -> None:
        cache.write_text(cache_text)

    def _answer(names: list[str], _cache: Path, **_kwargs: object) -> dict[str, list[str]]:
        return {name: answers[name] for name in names if name in answers}

    harness.dns.resolve_names_and_cache.side_effect = _resolve
    harness.dns.resolve_names.side_effect = _answer


def test_live_override_dnsmasq_reload_failure_says_the_address_grant_holds(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A dead dnsmasq cannot open the name — the operator is told, and told what did take."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _override_cache_answers(harness, f"{VAULT_HOST} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
        pytest.raises(RuntimeError, match="holds by address.*dnsmasq dead"),
    ):
        harness.mode.override("test-ctr", VAULT_HOST, _SOON_ISO, reason=_REASON)

    assert bundle.read_effective().override_domains() == [VAULT_HOST]
    # The kernel holds the grant, so the trail does too — reload failure or not.
    harness.audit.log_event.assert_any_call(
        "test-ctr", "override", dest=VAULT_HOST, detail=f"expires={_SOON}; reason={_REASON}"
    )


def test_live_override_says_when_no_dnsmasq_runs_to_open_the_name(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """An override is live only: a dnsmasq that is gone leaves the name sinkholed, and it says so."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _override_cache_answers(harness, f"{VAULT_HOST} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=False),
        pytest.raises(RuntimeError, match="holds by address.*no dnsmasq runs for test-ctr"),
    ):
        harness.mode.override("test-ctr", VAULT_HOST, _SOON_ISO, reason=_REASON)


def test_authoring_drops_an_expired_override_and_says_why(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A break-glass that lapsed while the task was stopped is not authored — and the trail says so."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)

    with caplog.at_level(logging.WARNING):
        harness.mode.refresh("test", [], override=[f"{TEST_IP1} %expires={_PAST}", TEST_IP2])

    assert bundle.tier_path("override").read_text() == f"+{TEST_IP2}\n"
    harness.audit.log_event.assert_any_call(
        "test", "override_expired", dest=TEST_IP1, detail=f"expires={_PAST}"
    )
    assert TEST_IP1 not in bundle.ruleset.read_text()
    assert any(TEST_IP1 in record.message for record in caplog.records)


def test_authoring_refuses_an_expiry_that_names_no_date(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A typo'd expiry fails the launch: it must not quietly keep a door open, nor close one."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(ValueError, match="someday"):
        harness.mode.refresh("test", [], override=[f"{TEST_IP1} %expires=someday"])


def test_an_expiring_override_is_timed_by_the_hook_not_baked_into_the_ruleset(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """ruleset.nft replays verbatim at every start, so only the overrides that never expire live there."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)

    harness.mode.refresh("test", [], override=[f"{TEST_IP1} %expires={_SOON}", TEST_IP2])

    ruleset = bundle.ruleset.read_text()
    assert TEST_IP2 in ruleset
    assert TEST_IP1 not in ruleset
    assert bundle.override_expiry.read_text() == f"{TEST_IP1} {_deadline(_SOON)}\n"


def test_a_rebuild_times_each_override_from_its_deadline(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """``shield up`` re-seeds t10 with the seconds each override has left — none for one that never ends."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("override", f"+{TEST_IP1} %expires={_SOON}\n+{TEST_IP2}\n")
    now = _deadline(_SOON) - 3600

    with mock.patch("terok_shield.hooks.mode.time.time", return_value=float(now)):
        harness.mode.shield_up("test-ctr")

    assert any(
        f"t10_override_v4 {{ {TEST_IP1} timeout 3600s, {TEST_IP2} }}" in stdin
        for stdin in _stdins(harness)
    )


def test_live_override_records_and_times_the_grant_in_one_swap(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The tier records it with its expiry; t10 is flushed and re-seeded in one transaction."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    now = _deadline(_SOON) - 60

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch("terok_shield.hooks.mode.time.time", return_value=float(now)),
    ):
        assert harness.mode.override("test-ctr", TEST_IP1, _SOON.isoformat(), reason=_REASON) == [
            TEST_IP1
        ]

    (entry,) = bundle.read_tier(bundle.tier_path("override"))
    assert (entry.target, entry.meta["expires"]) == (TEST_IP1, _SOON.isoformat())
    assert unquote(entry.meta["reason"]) == _REASON
    (stdin,) = _stdins(harness)
    assert stdin.startswith("flush set inet terok_shield t10_override_v4\n")
    assert f"t10_override_v4 {{ {TEST_IP1} timeout 60s }}" in stdin


def test_live_override_of_a_name_opens_its_sinkhole_on_a_dnsmasq_tier(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A vault host is sinkholed by name; the override punches through so the workload resolves it."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _override_cache_answers(harness, f"{VAULT_HOST} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.DOWN),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        assert harness.mode.override("test-ctr", VAULT_HOST, _SOON.isoformat(), reason=_REASON) == [
            TEST_IP3
        ]

    reload_dnsmasq.assert_called_once()
    assert TEST_IP3 in _stdins(harness)[0]
    assert bundle.read_effective().override_domains() == [VAULT_HOST]


def test_live_override_takes_a_name_in_any_case(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The tier files a name in lowercase, and the grant finds the name's answer under that form."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _override_cache_answers(harness, f"{VAULT_HOST} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.DOWN),
        mock.patch.object(HookMode, "_reload_dnsmasq"),
    ):
        granted = harness.mode.override(
            "test-ctr", VAULT_HOST.upper(), _SOON.isoformat(), reason=_REASON
        )

    assert granted == [TEST_IP3]
    assert bundle.read_effective().override_domains() == [VAULT_HOST]


@pytest.mark.parametrize(
    "target",
    [
        pytest.param(LOCALHOST, id="localhost"),
        pytest.param(CONTAINER_HOSTNAME, id="host-alias"),
        pytest.param(DOCKER_HOSTNAME, id="docker-host-alias"),
        pytest.param(f"*.{TEST_DOMAIN}", id="wildcard"),
        pytest.param("not a target", id="garbage"),
        pytest.param(AWS_IMDS_V4, id="hard-deny"),
        pytest.param(PASTA_HOST_LOOPBACK_MAP, id="pasta-host-map"),
    ],
)
def test_live_override_refuses_what_no_override_can_carry(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, target: str
) -> None:
    """The host itself, a wildcard, the hard-deny floor — refused before anything changes."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ValueError),
    ):
        harness.mode.override("test-ctr", target, _SOON_ISO, reason=_REASON)

    assert not bundle.tier_path("override").exists()
    harness.runner.nft_via_nsenter.assert_not_called()


def test_live_override_refuses_a_name_that_resolves_into_the_hard_deny_floor(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """IMDS sits above t10 — a name pointing there gets no override, by any route."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    _override_cache_answers(harness, f"{TEST_DOMAIN} {TEST_IP1} {AWS_IMDS_V4}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ValueError, match="hard-deny floor"),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)
    assert not bundle.tier_path("override").exists()
    harness.runner.nft_via_nsenter.assert_not_called()


@pytest.mark.parametrize(
    ("expires", "error"),
    [
        pytest.param(_PAST.isoformat(), "already passed", id="past"),
        pytest.param("someday", "Invalid isoformat", id="no-date"),
    ],
)
def test_live_override_needs_an_expiry_still_ahead(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, expires: str, error: str
) -> None:
    """Valid through today at least — a date that passed opens nothing."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.LOOKUP)
    with pytest.raises(ValueError, match=error):
        harness.mode.override("test-ctr", TEST_IP1, expires, reason=_REASON)


@pytest.mark.parametrize(
    "posture", [ShieldState.OFFLINE, ShieldState.QUARANTINE, ShieldState.ERROR]
)
def test_live_override_needs_a_ruleset_with_an_override_set(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, posture: ShieldState
) -> None:
    """Stopped, quarantined or unrecognised: there is no t10 set to add to."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.LOOKUP)
    message = OVERRIDE_NEEDS_RULESET.format(container="test-ctr", posture=posture.value)
    with (
        mock.patch.object(HookMode, "shield_state", return_value=posture),
        pytest.raises(RuntimeError, match=message),
    ):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)


def test_live_override_of_a_name_with_no_address_opens_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A name that resolves to nothing is reported, not recorded."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP2}\n")
    _override_cache_answers(harness, "")
    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(RuntimeError, match="resolves to no address"),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)
    assert bundle.tier_path("override").read_text() == f"+{TEST_IP2}\n"


def test_a_live_override_nft_refused_leaves_no_record(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Nothing took, so nothing may linger for a later rebuild to grant."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP2}\n")
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "interval overlaps")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ExecError),
    ):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)

    assert bundle.tier_path("override").read_text() == f"+{TEST_IP2}\n"


def test_live_override_swaps_in_the_record_plus_the_grant_before_the_tier_records_it(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The swap is computed in memory: while nft takes it, the tier holds only what it held."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP2}\n")
    tier_at_swap: list[str] = []

    def _swap(_container: str, *_args: str, **_kwargs: object) -> str:
        tier_at_swap.append(bundle.tier_path("override").read_text())
        return ""

    harness.runner.nft_via_nsenter.side_effect = _swap
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)

    assert tier_at_swap == [f"+{TEST_IP2}\n"]
    (stdin,) = _stdins(harness)
    assert TEST_IP1 in stdin
    assert TEST_IP2 in stdin
    recorded = [entry.target for entry in bundle.read_tier(bundle.tier_path("override"))]
    assert recorded == [TEST_IP2, TEST_IP1]


def test_a_grant_interrupted_before_the_swap_records_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Interrupted while its name resolves, a grant reached no kernel — and no rebuild may grant it.

    An interrupt is no ``Exception``, so no rollback could be counted on to
    take a record back: nothing is recorded until the kernel holds the grant.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP2}\n")
    harness.dns.resolve_names.side_effect = KeyboardInterrupt

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(KeyboardInterrupt),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)

    assert bundle.tier_path("override").read_text() == f"+{TEST_IP2}\n"
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()


def test_a_grant_the_tier_cannot_record_says_the_kernel_holds_it_until_the_next_rebuild(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The kernel took the grant; the caller hears no rebuild re-seeds it.

    The ``override`` event was handed to the trail, yet the message claims
    nothing of it: audit may be off, or its file on the same full disk.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.LOOKUP)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(StateBundle, "upsert_override", side_effect=OSError("disk full")),
        pytest.raises(
            RuntimeError,
            match="holds in test-ctr's running ruleset.*could not record it.*shield up or down "
            "ends it: disk full",
        ) as unrecorded,
    ):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)

    assert "audited" not in str(unrecorded.value)
    assert len(_stdins(harness)) == 1  # the swap went through
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override", dest=TEST_IP1, detail=f"expires={_SOON}; reason={_REASON}"
    )


def test_a_regrant_the_tier_cannot_record_says_a_rebuild_restores_the_earlier_record(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A shortened grant left unrecorded does not end at the next rebuild: the longer one returns.

    The failed write leaves the tier whole, earlier entry and all, and every
    rebuild re-seeds that entry until its own, later expiry.  Saying the
    rebuild ends the grant would err in the unsafe direction.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    longer = (_SOON + timedelta(days=30)).isoformat()
    bundle.upsert_override(TEST_IP1, longer, reason=_REASON)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(StateBundle, "upsert_override", side_effect=OSError("disk full")),
        pytest.raises(
            RuntimeError,
            match=re.escape(
                "so the next shield up or down restores the earlier record of it in its place "
                f"(expires={longer}): disk full"
            ),
        ),
    ):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason="wind down")

    (stdin,) = _stdins(harness)
    assert f"{TEST_IP1} timeout" in stdin  # the kernel took the shorter grant
    (entry,) = bundle.override_entries(TEST_IP1)
    assert entry.meta["expires"] == longer


def test_a_grant_the_cache_cannot_record_says_a_rebuild_may_leave_it_out(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Tier recorded, answers not cached: the grant holds, but a rebuild may seed it from the old cache."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    _override_cache_answers(harness, f"{TEST_DOMAIN} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch(
            "terok_shield.hooks.mode.write_name_resolution", side_effect=OSError("disk full")
        ),
        pytest.raises(
            RuntimeError,
            match="the t10 tier records it, but the addresses it was seeded from could not be "
            "cached.*may leave it out: disk full",
        ),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)

    assert bundle.read_effective().override_domains() == [TEST_DOMAIN]
    assert not bundle.override_resolved.exists()


@pytest.mark.parametrize(
    ("unrecorded", "message"),
    [
        pytest.param(
            mock.patch.object(StateBundle, "upsert_override", side_effect=OSError("disk full")),
            "could not record it.*name stays sinkholed",
            id="tier",
        ),
        pytest.param(
            mock.patch(
                "terok_shield.hooks.mode.write_name_resolution", side_effect=OSError("disk full")
            ),
            "could not be cached",
            id="cache",
        ),
    ],
)
def test_a_grant_left_unrecorded_still_opens_its_name_in_dnsmasq(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    unrecorded: AbstractContextManager[object],
    message: str,
) -> None:
    """The kernel holds the grant whatever its record says, so dnsmasq follows before the error."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _override_cache_answers(harness, f"{VAULT_HOST} {TEST_IP3}\n")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
        unrecorded,
        pytest.raises(RuntimeError, match=f"{message}.*disk full"),
    ):
        harness.mode.override("test-ctr", VAULT_HOST, _SOON_ISO, reason=_REASON)

    reload_dnsmasq.assert_called_once()
    assert TEST_IP3 in _stdins(harness)[0]


def _resolving(
    make_hook_mode: HookModeHarnessFactory, config: ShieldConfig, answers: dict[str, list[str]]
) -> HookModeHarness:
    """A harness resolving through a real resolver, so the override cache's own rules apply.

    Its lookups answer from *answers* — nothing for a name not in it.
    """
    runner = mock.MagicMock()
    runner.has.return_value = True
    runner.lookup_all.side_effect = lambda name, **_kwargs: list(answers.get(name, []))
    runner.getent_hosts.return_value = []
    resolver = mock.MagicMock(wraps=DnsResolver(runner=runner))
    return make_hook_mode(config=config, runner=runner, dns=resolver)


def _granted_with_a_fresh_cache(state_dir: Path) -> StateBundle:
    """A bundle whose tier grants TEST_DOMAIN, its cache answered after — fresh for that tier."""
    bundle = _launched(state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_DOMAIN, _SOON_ISO, reason=_REASON)
    bundle.override_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP1}\n")
    return bundle


def test_a_grant_resolves_its_name_past_a_cache_that_predates_it(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A cache fresh by the hour knows nothing of the name a grant adds: every name resolves anew.

    The tier records the grant only after the swap, so the cache always
    predates the edit the grant makes — the swap seeds the fresh answers.
    """
    config = make_config()
    harness = _resolving(
        make_hook_mode, config, {TEST_DOMAIN: [TEST_IP4], TEST_DOMAIN2: [TEST_IP3]}
    )
    _granted_with_a_fresh_cache(config.state_dir)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        opened = harness.mode.override("test-ctr", TEST_DOMAIN2, _SOON_ISO, reason=_REASON)

    assert opened == [TEST_IP3]
    (stdin,) = _stdins(harness)
    assert TEST_IP3 in stdin
    assert TEST_IP4 in stdin
    assert TEST_IP1 not in stdin


def _ready_to_rebuild(harness: HookModeHarness) -> HookModeHarness:
    """Let *harness*'s ``shield up``/``down`` rebuilds succeed, every nft call answering nothing."""
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.verify_down.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""
    return harness


def _reseed_on_shield_up(harness: HookModeHarness) -> str:
    """Raise the shield on *harness*'s container and return the t10 reseed it handed nft."""
    _ready_to_rebuild(harness).runner.nft_via_nsenter.reset_mock()
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.shield_up("test-ctr")
    (reseed,) = [stdin for stdin in _stdins(harness) if "t10_override" in stdin]
    return reseed


def test_a_grant_takes_no_answer_from_before_it_for_a_name_that_answers_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Re-granted in a DNS outage, a name is refused: the cache answered for the tier before it.

    The refusal changes nothing on disk either.  Rewritten empty by the
    outage, and newer than the unchanged tier, the cache would pass for
    fresh, and the next rebuild — DNS back or not — would seed the grant
    already in force with nothing.
    """
    config = make_config()
    answers: dict[str, list[str]] = {}
    harness = _resolving(make_hook_mode, config, answers)
    bundle = _granted_with_a_fresh_cache(config.state_dir)
    cached = bundle.override_resolved.stat().st_mtime_ns
    later = (_SOON + timedelta(days=1)).isoformat()

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(RuntimeError, match="resolves to no address"),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN, later, reason=_REASON)

    harness.runner.nft_via_nsenter.assert_not_called()
    (entry,) = bundle.override_entries(TEST_DOMAIN)
    assert entry.meta["expires"] == _SOON_ISO
    assert bundle.override_resolved.read_text() == f"{TEST_DOMAIN} {TEST_IP1}\n"
    assert bundle.override_resolved.stat().st_mtime_ns == cached
    answers[TEST_DOMAIN] = [TEST_IP1]  # DNS is back
    assert TEST_IP1 in _reseed_on_shield_up(harness)


def test_a_refresh_keeps_an_overrides_addresses_when_its_name_alone_times_out(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A rebuild's re-resolve never ends a break-glass: the silent name keeps what it had.

    The other override answers anew and takes its new address, so only the
    timeout is bridged — an address an answering name stops giving still goes.
    """
    config = make_config()
    harness = _resolving(
        make_hook_mode, config, {TEST_DOMAIN2: [TEST_IP4]}
    )  # TEST_DOMAIN times out
    bundle = _granted_with_a_fresh_cache(config.state_dir)
    bundle.upsert_override(TEST_DOMAIN2, _SOON_ISO, reason=_REASON)
    bundle.override_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP1}\n{TEST_DOMAIN2} {TEST_IP3}\n")

    harness.mode._resolve_override(config.state_dir, force=True)

    assert read_name_resolution(bundle.override_resolved) == {
        TEST_DOMAIN: [TEST_IP1],
        TEST_DOMAIN2: [TEST_IP4],
    }


def test_a_grant_keeps_another_overrides_addresses_when_its_lookup_fails(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A lookup timing out during someone else's grant does not end a break-glass in force.

    The grant's own target still needs a fresh answer; the other override
    keeps the addresses its cache held, in the swap and in the cache after.
    """
    config = make_config()
    harness = _resolving(
        make_hook_mode, config, {TEST_DOMAIN2: [TEST_IP3]}
    )  # TEST_DOMAIN times out
    bundle = _granted_with_a_fresh_cache(config.state_dir)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        opened = harness.mode.override("test-ctr", TEST_DOMAIN2, _SOON_ISO, reason=_REASON)

    assert opened == [TEST_IP3]
    (stdin,) = _stdins(harness)
    assert TEST_IP1 in stdin  # the other override, kept
    assert TEST_IP3 in stdin
    assert read_name_resolution(bundle.override_resolved) == {
        TEST_DOMAIN: [TEST_IP1],
        TEST_DOMAIN2: [TEST_IP3],
    }


def test_a_grant_refused_in_an_outage_leaves_the_granted_names_to_the_next_rebuild(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A new name refused for want of an answer writes no answer for the names already granted."""
    config = make_config()
    answers: dict[str, list[str]] = {}
    harness = _resolving(make_hook_mode, config, answers)
    bundle = _granted_with_a_fresh_cache(config.state_dir)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(RuntimeError, match="resolves to no address"),
    ):
        harness.mode.override("test-ctr", TEST_DOMAIN2, _SOON_ISO, reason=_REASON)

    assert bundle.override_resolved.read_text() == f"{TEST_DOMAIN} {TEST_IP1}\n"
    assert bundle.read_effective().override_domains() == [TEST_DOMAIN]
    answers[TEST_DOMAIN] = [TEST_IP1]  # DNS is back
    assert TEST_IP1 in _reseed_on_shield_up(harness)


def test_a_grant_the_tier_already_holds_leaves_a_fresh_cache_standing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The very same grant again edits nothing: the fresh cache answers, and no lookup runs."""
    config = make_config()
    harness = _resolving(make_hook_mode, config, {})
    _granted_with_a_fresh_cache(config.state_dir)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        opened = harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)

    assert opened == [TEST_IP1]
    harness.runner.lookup_all.assert_not_called()


def test_a_grant_leaves_a_cache_the_next_rebuild_trusts(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Cached after the tier records the grant, the answers are fresh: a rebuild looks nothing up.

    A cache older than the tier it answers for is resolved afresh at the next
    ``shield up``, and a granted name that happened not to answer then would
    drop out of t10.
    """
    config = make_config()
    answers = {TEST_DOMAIN: [TEST_IP4], TEST_DOMAIN2: [TEST_IP3]}
    harness = _resolving(make_hook_mode, config, answers)
    _launched(config.state_dir, DnsTier.LOOKUP)
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)
        harness.mode.override("test-ctr", TEST_DOMAIN2, _SOON_ISO, reason=_REASON)
    del answers[TEST_DOMAIN]  # its next lookup would come back empty
    harness.runner.lookup_all.reset_mock()

    reseed = _reseed_on_shield_up(harness)

    harness.runner.lookup_all.assert_not_called()
    assert TEST_IP4 in reseed
    assert TEST_IP3 in reseed


def _flock_held(lock: Path) -> bool:
    """Whether some descriptor holds *lock*'s ``flock`` — probed without waiting for it."""
    try:
        fd = os.open(lock, os.O_RDONLY)
    except FileNotFoundError:
        return False  # never taken
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def _lock_held(bundle: StateBundle) -> bool:
    """Whether a change holds *bundle*'s lock."""
    return _flock_held(bundle.change_lock)


def _authoring(bundle: StateBundle) -> bool:
    """Whether an authoring of *bundle* runs."""
    return _flock_held(bundle.authoring_lock)


def test_a_revoke_that_lands_while_a_grant_resolves_stays_revoked(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The grant swaps from the tier as it stands once its names resolved — never a revoked address.

    The revoke closed the address and said so.  A swap computed from the
    tier as the grant first read it would put the address back above the
    security tier, with no record left to say so or to end it.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP2, _SOON_ISO, reason=_REASON)
    revoked: list[OverrideRevocation] = []

    def _revoke_meanwhile(names: list[str], _cache: Path, **_kwargs: object) -> dict:
        assert not _lock_held(bundle), "a revoke would wait on the grant's resolver"
        revoked.append(harness.mode.revoke_override("test-ctr", TEST_IP2))
        return {name: [TEST_IP3] for name in names}

    harness.dns.resolve_names.side_effect = _revoke_meanwhile
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        opened = harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)

    assert revoked == [OverrideRevocation(target=TEST_IP2, closed=(TEST_IP2,), live=True)]
    assert opened == [TEST_IP3]
    revoke_swap, grant_swap = _stdins(harness)
    assert TEST_IP2 not in revoke_swap
    assert TEST_IP2 not in grant_swap
    assert TEST_IP3 in grant_swap
    assert [e.target for e in bundle.read_tier(bundle.tier_path("override"))] == [TEST_DOMAIN]


def test_a_grant_that_lands_while_another_resolves_keeps_its_element(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Two grants at once: the later swap carries the earlier one's element, as the tier records both."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)

    def _grant_meanwhile(names: list[str], _cache: Path, **_kwargs: object) -> dict:
        assert not _lock_held(bundle), "a grant would wait on another's resolver"
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)
        return {name: [TEST_IP3] for name in names}

    harness.dns.resolve_names.side_effect = _grant_meanwhile
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON_ISO, reason=_REASON)

    first, last = _stdins(harness)
    assert TEST_IP1 in first
    assert TEST_IP1 in last
    assert TEST_IP3 in last
    recorded = {e.target for e in bundle.read_tier(bundle.tier_path("override"))}
    assert recorded == {TEST_IP1, TEST_DOMAIN}


@pytest.mark.parametrize("verb", ["grant", "revoke"])
def test_a_grant_and_a_revoke_each_swap_holding_the_lock(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, verb: str
) -> None:
    """From the read of the tier through the swap, no other grant or revoke gets in — then it is free."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP2, _SOON_ISO, reason=_REASON)
    held_at_swap: list[bool] = []

    def _swap(*_args: object, **_kwargs: object) -> str:
        held_at_swap.append(_lock_held(bundle))
        return ""

    harness.runner.nft_via_nsenter.side_effect = _swap
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        if verb == "grant":
            harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason=_REASON)
        else:
            harness.mode.revoke_override("test-ctr", TEST_IP2)

    assert held_at_swap == [True]
    assert not _lock_held(bundle)


@pytest.mark.parametrize("transition", ["up", "down"])
@pytest.mark.parametrize("mutation", ["revoke", "deny"])
def test_a_policy_change_cannot_finish_inside_a_rebuild_snapshot(
    make_hook_mode: HookModeHarnessFactory,
    monkeypatch: pytest.MonkeyPatch,
    transition: str,
    mutation: str,
) -> None:
    """A revoke or deny waits for publication, then changes the rebuilt table rather than the old one."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP2, _SOON_ISO, reason=_REASON)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.verify_down.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""
    captured, attempting, finished = Event(), Event(), Event()
    rebuilding_thread = get_ident()
    writes: list[str] = []
    read_seeds = StateBundle.read_override_seeds
    take_lock = StateBundle.change

    def _pause_after_snapshot(state: StateBundle, *args: object, **kwargs: object) -> list:
        seeds = read_seeds(state, *args, **kwargs)
        if not captured.is_set():
            assert _lock_held(bundle)
            captured.set()
            assert attempting.wait(timeout=5), "policy mutation never reached the shared lock"
            assert not finished.is_set(), "mutation completed before its snapshot was published"
        return seeds

    @contextmanager
    def _observe_lock(state: StateBundle) -> Iterator[None]:
        if get_ident() != rebuilding_thread:
            attempting.set()
        with take_lock(state):
            yield

    def _write(_container: str, *args: str, stdin: str | None = None, **_kwargs: object) -> str:
        if stdin or (args and args[0] in ("add", "delete")):
            writes.append("rebuild" if get_ident() == rebuilding_thread else mutation)
            assert _lock_held(bundle)
        return ""

    def _mutate() -> None:
        assert captured.wait(timeout=5), "rebuild never captured its seed snapshot"
        if mutation == "revoke":
            harness.mode.revoke_override("test-ctr", TEST_IP2)
        else:
            harness.mode.deny_ip("test-ctr", TEST_IP1)
        finished.set()

    monkeypatch.setattr(StateBundle, "read_override_seeds", _pause_after_snapshot)
    monkeypatch.setattr(StateBundle, "change", _observe_lock)
    harness.runner.nft_via_nsenter.side_effect = _write
    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        ThreadPoolExecutor(max_workers=1) as workers,
    ):
        changed = workers.submit(_mutate)
        getattr(harness.mode, f"shield_{transition}")("test-ctr")
        changed.result(timeout=5)

    assert writes[0] == "rebuild"
    assert writes[-1] == mutation
    assert writes == sorted(writes, key=lambda action: action != "rebuild")
    assert finished.is_set()
    assert not _lock_held(bundle)
    if mutation == "revoke":
        assert bundle.override_entries(TEST_IP2) == []
    else:
        assert TEST_IP1 in bundle.read_denied_ips()


@pytest.mark.parametrize("transition", ["up", "down"])
def test_dns_sync_leaves_the_rebuilt_firewall_available_for_policy_changes(
    make_hook_mode: HookModeHarnessFactory, transition: str
) -> None:
    """A slow DNS sync cannot retain the lock needed to revoke an override or deny an IP."""
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP2, _SOON_ISO, reason=_REASON)
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.ruleset.build_up.return_value = "up ruleset"
    harness.ruleset.build_down.return_value = "down ruleset"
    harness.ruleset.verify_up.return_value = []
    harness.ruleset.verify_down.return_value = []
    harness.ruleset.add_elements_dual.return_value = ""
    harness.runner.nft_via_nsenter.return_value = ""

    def _sync(container: str, state_dir: Path) -> None:
        assert container == "test-ctr"
        assert state_dir == bundle.state_dir
        assert not _lock_held(bundle), "DNS synchronization must not block kernel policy changes"
        restore.assert_called_once()
        assert any(
            "t10_override_v4" in command and TEST_IP2 in command for command in _stdins(harness)
        )
        harness.mode.revoke_override(container, TEST_IP2)
        harness.mode.deny_ip(container, TEST_IP1)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(
            harness.mode, "_restore_allow_sets", wraps=harness.mode._restore_allow_sets
        ) as restore,
        mock.patch.object(HookMode, "_sync_dns_plane", side_effect=_sync) as sync,
    ):
        getattr(harness.mode, f"shield_{transition}")("test-ctr")

    sync.assert_called_once_with("test-ctr", bundle.state_dir)
    assert bundle.override_entries(TEST_IP2) == []
    assert TEST_IP1 in bundle.read_denied_ips()


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda mode: mode.allow_ip("test-ctr", TEST_IP1), id="allow-ip"),
        pytest.param(lambda mode: mode.shield_reset("test-ctr"), id="reset"),
        pytest.param(lambda mode: mode.arm_window("test-ctr", "5m"), id="arm-window"),
        pytest.param(lambda mode: mode.disarm_window("test-ctr"), id="disarm-window"),
    ],
)
def test_a_live_change_holds_the_lock_at_its_kernel_step(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    change: Callable[[HookMode], None],
) -> None:
    """Each verb that moves the ruleset is one change: no rebuild publishes between its steps."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    held: list[bool] = []

    def _nft(*_a: str, **_kw: str) -> str:
        held.append(_lock_held(bundle))
        return RulesetBuilder(set_timeout="30m").build_up()

    harness.runner.nft_via_nsenter.side_effect = _nft

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        change(harness.mode)

    assert held
    assert all(held)
    assert not _lock_held(bundle)


def test_a_window_opens_on_the_posture_read_under_the_lock(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The window opens in UP only: no ``shield down`` lands between that reading and the arming."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    read: list[bool] = []

    def _posture(_container: str) -> ShieldState:
        read.append(_lock_held(bundle))
        return ShieldState.UP

    with mock.patch.object(HookMode, "shield_state", side_effect=_posture):
        harness.mode.arm_window("test-ctr", "5m")

    assert read == [True]


def test_a_lift_reads_the_posture_and_empties_the_deny_set_as_one_change(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No rebuild lands between the lift's posture reading and its kernel step.

    A rebuild in between would seed the deny set from a bundle that the lift
    is still changing.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.overlay_set("-", LAN_HOST)
    read: list[bool] = []
    sent: list[bool] = []

    def _posture(_container: str) -> ShieldState:
        read.append(_lock_held(bundle))
        return ShieldState.UP

    harness.runner.nft_via_nsenter.side_effect = lambda *_a, **_kw: sent.append(_lock_held(bundle))
    with mock.patch.object(HookMode, "shield_state", side_effect=_posture):
        harness.mode.lift_deny("test-ctr", LAN_HOST, [LAN_HOST])

    assert read == [True]
    assert sent == [True]
    assert not _lock_held(bundle)


@pytest.mark.parametrize("transition", ["up", "down"])
def test_a_rebuild_reads_what_it_publishes_and_what_it_replaces_under_the_lock(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, transition: str
) -> None:
    """The ruleset and the listing are read where the table is published: no change lands between.

    The ruleset carries the loopback ports the policy grants, and the
    listing says whether there is a table to delete first.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    read: list[tuple[str, bool]] = []

    def _ruleset(_container: str) -> object:
        read.append(("ruleset", _lock_held(bundle)))
        return harness.ruleset

    def _listing(_container: str) -> str:
        read.append(("listing", _lock_held(bundle)))
        return RulesetBuilder().build_up()

    harness.mode._container_ruleset = _ruleset
    with mock.patch.object(HookMode, "_list_table", side_effect=_listing):
        getattr(harness.mode, f"shield_{transition}")("test-ctr")

    assert read == [("ruleset", True), ("listing", True)]


@pytest.mark.parametrize(("verb", "action"), [("allow_domain", "+"), ("deny_domain", "-")])
def test_a_name_is_recorded_under_the_lock_and_dnsmasq_restarts_outside_it(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, verb: str, action: str
) -> None:
    """The overlay entry is one change.  The restart is slow, so the lock is free by then."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    seen: list[tuple[str, bool]] = []
    record = StateBundle.overlay_set

    def _record(state: StateBundle, *entry: str) -> None:
        seen.append(("overlay", _lock_held(bundle)))
        record(state, *entry)

    def _restart(_container: str, _state_dir: Path) -> bool:
        seen.append(("dnsmasq", _lock_held(bundle)))
        return True

    with (
        mock.patch.object(StateBundle, "overlay_set", autospec=True, side_effect=_record),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=_restart),
    ):
        getattr(harness.mode, verb)("test-ctr", TEST_DOMAIN)

    assert seen == [("overlay", True), ("dnsmasq", False)]
    assert bundle.policy_live.read_text() == f"{action}{TEST_DOMAIN}\n"


def test_an_offline_allow_writes_under_the_lock_and_resolves_outside_it(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """The lookups come first and hold no lock.  The check, the record and the files are one change."""
    harness = make_hook_mode()
    bundle = _security_tier(harness.config.state_dir, tier=DnsTier.LOOKUP)
    seen: list[tuple[str, bool]] = []
    record, write = StateBundle.overlay_set, HookMode._write_ruleset

    def _record(state: StateBundle, *entry: str) -> None:
        seen.append(("overlay", _lock_held(bundle)))
        record(state, *entry)

    def _resolve(_names: list[str], _cache: Path, **_kw: object) -> None:
        seen.append(("lookup", _lock_held(bundle)))

    def _write(mode: HookMode, *args: object) -> None:
        seen.append(("ruleset", _lock_held(bundle)))
        write(mode, *args)

    harness.dns.resolve_names_and_cache.side_effect = _resolve
    with (
        mock.patch.object(StateBundle, "overlay_set", autospec=True, side_effect=_record),
        mock.patch.object(HookMode, "_write_ruleset", autospec=True, side_effect=_write),
    ):
        harness.mode.allow_offline(TEST_DOMAIN)

    assert seen == [("lookup", False), ("overlay", True), ("ruleset", True)]


def test_an_authoring_writes_under_the_lock_and_resolves_outside_it(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The tiers are one change and the artifacts another; the lookups between them hold no lock.

    A live verb then finds the tiers of one caller, never half of each, and
    it never waits on a resolver.  No other authoring runs from the first
    tier to the last artifact.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.profiles.compose_profiles.return_value = []
    seen: list[tuple[str, bool, bool]] = []

    def _noting(step: str, run: Callable[..., object]) -> Callable[..., object]:
        def _run(*args: object, **kwargs: object) -> object:
            seen.append((step, _lock_held(bundle), _authoring(bundle)))
            return run(*args, **kwargs)

        return _run

    harness.dns.resolve_names_and_cache.side_effect = _noting("lookup", lambda *_a, **_kw: None)
    with (
        mock.patch.object(
            StateBundle,
            "write_tier",
            autospec=True,
            side_effect=_noting("tier", StateBundle.write_tier),
        ),
        mock.patch.object(
            HookMode,
            "_write_ruleset",
            autospec=True,
            side_effect=_noting("artifact", HookMode._write_ruleset),
        ),
    ):
        harness.mode.refresh("test-ctr", [], project_allow=[LAN_DOMAIN], security_deny=[VAULT_HOST])

    steps = [step for step, _held, _alone in seen]
    assert steps == sorted(steps, key=["tier", "lookup", "artifact"].index)
    assert set(steps) == {"tier", "lookup", "artifact"}
    assert {(held, alone) for step, held, alone in seen if step != "lookup"} == {(True, True)}
    assert {(held, alone) for step, held, alone in seen if step == "lookup"} == {(False, True)}
    assert not _authoring(bundle)


_AN_HOUR = 3600
"""Seconds a slow resolution is made to take, by a test's clock — far past a one-minute expiry."""


def test_an_expiry_that_runs_out_while_the_names_resolve_grants_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """An instant passed mid-resolution would seed nothing, yet be audited as granted: refused instead."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_DOMAIN}\n")  # a name, so the grant resolves
    clock = [datetime.now().timestamp()]
    expires = (datetime.now() + timedelta(minutes=1)).isoformat(timespec="seconds")

    def _resolve_for_an_hour(names: list[str], _cache: Path, **_kwargs: object) -> dict:
        clock[0] += _AN_HOUR
        return {name: [TEST_IP3] for name in names}

    harness.dns.resolve_names.side_effect = _resolve_for_an_hour
    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch("terok_shield.hooks.mode.time.time", side_effect=lambda: clock[0]),
        pytest.raises(
            ValueError, match=re.escape(f"expires={expires} ran out while the override names")
        ),
    ):
        harness.mode.override("test-ctr", TEST_IP1, expires, reason=_REASON)

    harness.dns.resolve_names.assert_called_once()
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()
    assert bundle.tier_path("override").read_text() == f"+{TEST_DOMAIN}\n"


def test_live_override_needs_a_reason(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A break-glass says why it exists — a blank reason opens nothing and records nothing."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ValueError, match="needs a reason"),
    ):
        harness.mode.override("test-ctr", TEST_IP1, _SOON_ISO, reason="  ")

    assert not bundle.tier_path("override").exists()
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()


@pytest.mark.parametrize(
    "target",
    [
        pytest.param(SLIRP4NETNS_GATEWAY, id="gateway-v4"),
        pytest.param(SLIRP4NETNS_GATEWAY_V6, id="gateway-v6"),
        pytest.param(RFC1918_CIDR_10, id="range-around-it"),
    ],
)
def test_live_override_refuses_the_slirp4netns_host_gateway(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
) -> None:
    """Under slirp4netns the host's loopback is the gateway, inside a private range.

    An override there would open every port the host listens on locally, where
    a ``+localhost:PORT`` grant opens one — so it is refused like pasta's map,
    and so is a range that takes the gateway in.
    """
    monkeypatch.setattr("terok_shield.podman_info.network._SYSTEM_CONF_PATHS", ())
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.network_mode.write_text("slirp4netns\n")
    bundle.record_gateways(SLIRP4NETNS_GATEWAY, SLIRP4NETNS_GATEWAY_V6)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ValueError, match="host's own loopback.*localhost:PORT"),
    ):
        harness.mode.override("test-ctr", target, _SOON_ISO, reason=_REASON)

    assert not bundle.tier_path("override").exists()
    harness.runner.nft_via_nsenter.assert_not_called()


def _launched_on_slirp4netns(state_dir: Path, monkeypatch: pytest.MonkeyPatch) -> StateBundle:
    """A lookup-tier bundle launched under slirp4netns at its default CIDR (containers.conf unread)."""
    monkeypatch.setattr("terok_shield.podman_info.network._SYSTEM_CONF_PATHS", ())
    bundle = _launched(state_dir, DnsTier.LOOKUP)
    bundle.network_mode.write_text("slirp4netns\n")
    bundle.record_gateways(SLIRP4NETNS_GATEWAY, SLIRP4NETNS_GATEWAY_V6)
    bundle.upstream_dns.write_text(f"{SLIRP4NETNS_DNS}\n")
    return bundle


def _floor_notes(harness: HookModeHarness) -> list[str]:
    """The ``note`` lines saying an override's address stayed out of t10."""
    return [note for note in _notes(harness) if "no override opens it" in note]


def test_a_later_grant_never_seeds_a_name_rebound_onto_the_host_gateway(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A grant re-resolves every override name; one rebound onto the gateway stays out of its swap.

    The grant checks its own target's answer, and only that: the earlier
    name's fresh answer meets the bar in the seed, where every path's answer
    does — and the grant says what it left out.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched_on_slirp4netns(config.state_dir, monkeypatch)
    answers = {TEST_DOMAIN: [TEST_IP3]}

    def _answer(names: list[str], _cache: Path, **_kwargs: object) -> dict[str, list[str]]:
        return {n: answers[n] for n in names if n in answers}

    harness.dns.resolve_names.side_effect = _answer
    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.override("test-ctr", TEST_DOMAIN, _SOON.isoformat(), reason=_REASON)
        answers.update({TEST_DOMAIN: [SLIRP4NETNS_GATEWAY], TEST_DOMAIN2: [TEST_IP4]})
        opened = harness.mode.override("test-ctr", TEST_DOMAIN2, _SOON.isoformat(), reason=_REASON)

    assert opened == [TEST_IP4]
    swap = _stdins(harness)[-1]
    assert TEST_IP4 in swap
    assert SLIRP4NETNS_GATEWAY not in swap
    (note,) = _floor_notes(harness)
    assert f"{TEST_DOMAIN} reaches {SLIRP4NETNS_GATEWAY}, the host's own loopback" in note


def test_a_rebuild_never_reseeds_a_name_rebound_onto_the_host_gateway(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``shield up`` re-resolves a stale cache before it reseeds t10 — and the gateway stays out.

    So does a cache a refused grant left behind: whatever the cache holds,
    the reseed admits only what an override may open, and notes the rest.
    """
    harness, _ = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    bundle = _launched_on_slirp4netns(harness.config.state_dir, monkeypatch)
    bundle.upsert_override(TEST_DOMAIN, _SOON.isoformat(), reason=_REASON)
    _override_cache_answers(harness, f"{TEST_DOMAIN} {SLIRP4NETNS_GATEWAY} {TEST_IP3}\n")

    harness.mode.shield_up("test-ctr")

    (reseed,) = [stdin for stdin in _stdins(harness) if "t10_override" in stdin]
    assert TEST_IP3 in reseed
    assert SLIRP4NETNS_GATEWAY not in reseed
    assert len(_floor_notes(harness)) == 1


def test_container_ruleset_takes_the_gateways_from_the_recorded_network_mode(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rebuild guards the gateway the container launched with, whatever podman's default is now."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched_on_slirp4netns(config.state_dir, monkeypatch)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO  # podman's default is pasta today

    rebuilt = harness.mode._container_ruleset("test-ctr").build_up()

    assert f"ip daddr {SLIRP4NETNS_GATEWAY} log" in rebuilt
    harness.runner.run.assert_not_called()  # the bundle answered; podman info was never asked


def _cidr_changed_since_launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point ``containers.conf``'s slirp4netns ``cidr=`` elsewhere, as an operator edit would."""
    conf = tmp_path / "xdg" / "containers" / "containers.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text(f'[engine]\nnetwork_cmd_options = ["cidr={TEST_CUSTOM_CIDR_192}"]\n')
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def test_a_rebuild_keeps_the_gateway_the_container_launched_with(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A ``cidr=`` changed since the launch moves no running container's gateway."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched_on_slirp4netns(config.state_dir, monkeypatch)
    _cidr_changed_since_launch(tmp_path, monkeypatch)

    rebuilt = harness.mode._container_ruleset("test-ctr").build_up()

    assert f"ip daddr {SLIRP4NETNS_GATEWAY} log" in rebuilt
    assert TEST_CUSTOM_GATEWAY_192 not in rebuilt


def test_an_override_of_the_launch_gateway_is_refused_after_a_cidr_change(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The host's loopback is where the container reaches it: the recorded gateway, not the new one."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched_on_slirp4netns(config.state_dir, monkeypatch)
    _cidr_changed_since_launch(tmp_path, monkeypatch)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(ValueError, match="host's own loopback"),
    ):
        harness.mode.override("test-ctr", SLIRP4NETNS_GATEWAY, _SOON_ISO, reason=_REASON)

    assert not bundle.tier_path("override").exists()
    harness.runner.nft_via_nsenter.assert_not_called()


def _expired_override_punched_through(bundle: StateBundle) -> float:
    """Leave *bundle*'s dnsmasq config as a live override of VAULT_HOST did; return a moment after it ran out."""
    bundle.write_tier("security_deny", f"-{VAULT_HOST}\n")
    bundle.write_tier("override", f"+{VAULT_HOST} %expires={_SOON}\n")
    dnsmasq.rewrite_config(
        bundle.state_dir,
        PASTA_DNS,
        [],
        deny_domains=[VAULT_HOST],
        resolve_only_domains=[VAULT_HOST],
    )
    assert f"local=/{VAULT_HOST}/" not in bundle.dnsmasq_conf.read_text()  # punched through
    return float(_deadline(_SOON) + 60)


@pytest.mark.parametrize("posture", ["up", "down"])
def test_a_rebuild_closes_an_expired_overrides_name_in_dnsmasq(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, posture: str
) -> None:
    """The kernel ends the override on time; the next rebuild ends its punch-through.

    A running dnsmasq keeps the config it loaded, so the name would stay
    resolvable past the expiry — and a rotated vault address with it.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    after = _expired_override_punched_through(bundle)

    with (
        mock.patch("terok_shield.hooks.mode.time.time", return_value=after),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        if posture == "up":
            harness.mode.shield_up("test-ctr")
        else:
            harness.mode.shield_down("test-ctr")

    reload_dnsmasq.assert_called_once()
    assert reload_dnsmasq.call_args.args[0] == "test-ctr"


def test_a_rebuild_leaves_a_current_dnsmasq_config_running(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """While the override holds, the config already says what the policy says: no relaunch."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    after = _expired_override_punched_through(bundle)

    with (
        mock.patch("terok_shield.hooks.mode.time.time", return_value=after - 3600),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        harness.mode.shield_up("test-ctr")

    reload_dnsmasq.assert_not_called()


def test_a_dnsmasq_that_cannot_reload_does_not_stop_the_rebuild(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A dnsmasq past reloading leaves no DNS at all, which resolves the lapsed name no better."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    after = _expired_override_punched_through(bundle)

    with (
        caplog.at_level(logging.WARNING),
        mock.patch("terok_shield.hooks.mode.time.time", return_value=after),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
    ):
        harness.mode.shield_up("test-ctr")

    assert any("dnsmasq dead" in record.message for record in caplog.records)


@pytest.mark.parametrize(
    ("target", "message"),
    [
        pytest.param(AWS_IMDS_V4, "inside the hard-deny floor", id="hard-deny"),
        pytest.param(PASTA_HOST_LOOPBACK_MAP, "the host's own loopback", id="host-loopback"),
    ],
)
def test_live_override_judges_an_address_before_it_asks_the_posture(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, target: str, message: str
) -> None:
    """An address needs no resolving, so the floor and the host refuse it even on a stopped container.

    The refusal is the same in every posture — never "the container is
    offline" for something no override could ever carry.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.OFFLINE) as posture,
        pytest.raises(ValueError, match=message),
    ):
        harness.mode.override("test-ctr", target, _SOON_ISO, reason=_REASON)

    posture.assert_not_called()
    assert not bundle.tier_path("override").exists()


# ── revoking a t10 override ──────────────────────────────────────────────

_NO_PROCESS = "0"
"""What ``podman inspect --format {{.State.Pid}}`` prints for a container with no process."""


def _stopped(harness: HookModeHarness) -> HookModeHarness:
    """Make podman report the harness's container stopped — no process, so no netns to enter."""
    harness.runner.podman_inspect.return_value = _NO_PROCESS
    return harness


def _vault_host_punched_through(bundle: StateBundle) -> None:
    """Grant VAULT_HOST an override in force, its name punched through dnsmasq's sinkhole."""
    bundle.write_tier("security_deny", f"-{VAULT_HOST}\n")
    bundle.upsert_override(VAULT_HOST, _SOON.isoformat(), reason=_REASON)
    bundle.override_resolved.write_text(f"{VAULT_HOST} {TEST_IP3}\n")
    dnsmasq.rewrite_config(
        bundle.state_dir,
        PASTA_DNS,
        [],
        deny_domains=[VAULT_HOST],
        resolve_only_domains=[VAULT_HOST],
    )
    assert f"local=/{VAULT_HOST}/" not in bundle.dnsmasq_conf.read_text()  # punched through


@pytest.mark.parametrize(
    "posture",
    [ShieldState.UP, ShieldState.DOWN, ShieldState.DISENGAGED, ShieldState.ERROR],
)
def test_revoke_override_swaps_t10_without_the_target(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, posture: ShieldState
) -> None:
    """One nft transaction: t10 flushed and re-seeded without the target, every other override kept.

    An unrecognised ruleset is tried too — if it holds a t10 set, the
    override must leave it; if it holds none, nft says so and the revoke
    reports it.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP2}\n")
    bundle.upsert_override(TEST_IP1, _SOON.isoformat(), reason=_REASON)

    with mock.patch.object(HookMode, "shield_state", return_value=posture):
        revoked = harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert revoked == OverrideRevocation(target=TEST_IP1, closed=(TEST_IP1,), live=True)
    assert bundle.tier_path("override").read_text() == f"+{TEST_IP2}\n"
    (stdin,) = _stdins(harness)
    assert stdin.startswith("flush set inet terok_shield t10_override_v4\n")
    assert f"t10_override_v4 {{ {TEST_IP2} }}" in stdin
    assert TEST_IP1 not in stdin
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override_revoked", dest=TEST_IP1, detail=f"expires={_SOON}; reason={_REASON}"
    )


def test_revoke_override_keeps_every_other_element_timed_to_its_own_deadline(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The re-seed is no grant: what stays keeps only the seconds its own override has left."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_IP1}\n+{TEST_IP2} %expires={_SOON}\n")
    now = _deadline(_SOON) - 120

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch("terok_shield.hooks.mode.time.time", return_value=float(now)),
    ):
        harness.mode.revoke_override("test-ctr", TEST_IP1)

    (stdin,) = _stdins(harness)
    assert f"t10_override_v4 {{ {TEST_IP2} timeout 120s }}" in stdin


def test_revoke_override_closes_a_names_sinkhole_punch_through(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The name stops resolving again: dnsmasq reloads, since its config still opens the name."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        revoked = harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert revoked == OverrideRevocation(target=VAULT_HOST, closed=(TEST_IP3,), live=True)
    reload_dnsmasq.assert_called_once()
    assert reload_dnsmasq.call_args.args[0] == "test-ctr"
    assert bundle.read_effective().override_domains() == []


def test_revoke_override_says_when_dnsmasq_cannot_close_the_name(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The kernel let go, so the trail says revoked — and the caller hears the name may still resolve."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
        pytest.raises(
            RuntimeError, match="revoked by address.*sinkhole the name again.*dnsmasq dead"
        ),
    ):
        harness.mode.revoke_override("test-ctr", VAULT_HOST)

    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override_revoked", dest=VAULT_HOST, detail=f"expires={_SOON}; reason={_REASON}"
    )
    assert bundle.override_entries(VAULT_HOST) == []


def test_revoke_override_of_an_address_leaves_dnsmasq_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """An address was never punched through any sinkhole, so there is no name to close."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.upsert_override(TEST_IP1, _SOON.isoformat(), reason=_REASON)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane") as sync,
    ):
        harness.mode.revoke_override("test-ctr", TEST_IP1)

    sync.assert_not_called()


@pytest.mark.parametrize(
    ("tier_text", "message"),
    [
        pytest.param(
            f"+{TEST_IP2}\n",
            f"test-ctr has no override of {TEST_IP1} to revoke (overrides in force: {TEST_IP2})",
            id="never-granted",
        ),
        pytest.param(
            f"+{TEST_IP1} %expires={_PAST}\n",
            f"the override of {TEST_IP1} on test-ctr is no longer in force (expires={_PAST})",
            id="ran-out",
        ),
        pytest.param("", "(overrides in force: none)", id="no-overrides-at-all"),
    ],
)
def test_revoke_override_with_nothing_in_force_is_an_error(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    tier_text: str,
    message: str,
) -> None:
    """Nothing to revoke is said, never passed off as a success — and nothing is touched."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", tier_text)

    with pytest.raises(RuntimeError, match=re.escape(message)):
        harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert bundle.tier_path("override").read_text() == tier_text
    harness.runner.nft_via_nsenter.assert_not_called()  # not even to read the posture
    harness.audit.log_event.assert_not_called()


def test_revoke_override_refuses_text_that_is_no_target(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Garbage is a bad argument, not an override that happens to be missing."""
    config = make_config()
    harness = make_hook_mode(config=config)
    _launched(config.state_dir, DnsTier.LOOKUP)
    with pytest.raises(ValueError, match="invalid target"):
        harness.mode.revoke_override("test-ctr", "not a target")


def test_revoke_override_refuses_a_host_service_grant(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """``+localhost:PORT`` opens a preamble port, not a t10 element — no swap could take it back."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{LOCALHOST_GRANT}\n")

    with pytest.raises(ValueError, match=r"host service, not an override"):
        harness.mode.revoke_override("test-ctr", LOCALHOST)

    assert bundle.tier_path("override").read_text() == f"+{LOCALHOST_GRANT}\n"
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_not_called()


def test_revoke_override_that_nft_cannot_drop_stays_out_of_the_bundle_and_is_reported(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Fail closed: no rebuild or start may re-open it, and no audit line may claim it closed."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP1, _SOON.isoformat(), reason=_REASON)
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "netns gone")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(
            RuntimeError,
            match="no rebuild re-opens it.*admits it until the next shield up or down.*netns gone",
        ),
    ):
        harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert bundle.override_entries(TEST_IP1) == []
    assert TEST_IP1 not in bundle.override_expiry.read_text()
    harness.audit.log_event.assert_not_called()


def test_revoke_override_whose_replay_cannot_be_rewritten_still_leaves_the_kernel(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A failed rewrite strands nothing live: the swap, the audit and the reload still run.

    Its error comes last and says a plain start would re-open the override —
    a retry would find no override left to revoke, so the kernel step cannot wait for one.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_write_ruleset", side_effect=OSError("disk full")),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
        pytest.raises(RuntimeError, match="plain podman start.*re-opens it.*disk full"),
    ):
        harness.mode.revoke_override("test-ctr", VAULT_HOST)

    (stdin,) = _stdins(harness)
    assert "flush set" in stdin
    assert bundle.override_entries(VAULT_HOST) == []
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override_revoked", dest=VAULT_HOST, detail=f"expires={_SOON}; reason={_REASON}"
    )
    reload_dnsmasq.assert_called_once()


def test_revoke_override_that_neither_nft_nor_the_rewrite_can_take_says_both(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Both failures are named: the running ruleset still admits it, and a plain start would too."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP1, _SOON.isoformat(), reason=_REASON)
    harness.runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "netns gone")

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_write_ruleset", side_effect=OSError("disk full")),
        pytest.raises(RuntimeError, match="netns gone; and .*plain podman start.*disk full"),
    ):
        harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert bundle.override_entries(TEST_IP1) == []
    harness.audit.log_event.assert_not_called()


def test_revoke_override_on_a_stopped_container_rewrites_what_its_next_start_replays(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A plain podman start replays ruleset.nft and override.expiry — neither may re-open it."""
    config = make_config()
    harness = _stopped(make_hook_mode(config=config))
    harness.profiles.compose_profiles.return_value = []
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    harness.mode.refresh("test-ctr", [], override=[f"{TEST_IP1} %expires={_SOON}", TEST_IP2])
    assert TEST_IP2 in bundle.ruleset.read_text()  # an override that never expires is baked in
    harness.audit.log_event.reset_mock()

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.OFFLINE):
        revoked = harness.mode.revoke_override("test-ctr", TEST_IP2)

    assert revoked == OverrideRevocation(target=TEST_IP2, closed=(TEST_IP2,), live=False)
    assert TEST_IP2 not in bundle.ruleset.read_text()
    assert bundle.override_expiry.read_text() == f"{TEST_IP1} {_deadline(_SOON)}\n"
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override_revoked", dest=TEST_IP2, detail="at next start"
    )


def test_revoke_override_on_a_stopped_container_closes_the_name_in_its_dnsmasq_config(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The hook starts dnsmasq from the config on disk, so that is where the sinkhole comes back."""
    config = make_config()
    harness = _stopped(make_hook_mode(config=config))
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.OFFLINE),
        mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq,
    ):
        harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert f"local=/{VAULT_HOST}/" in bundle.dnsmasq_conf.read_text()
    reload_dnsmasq.assert_not_called()


def test_revoke_override_in_a_bundle_no_launch_prepared_writes_no_ruleset(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """With no recorded tier there is no ruleset to replay: the record goes, nothing is invented."""
    config = make_config()
    harness = _stopped(make_hook_mode(config=config))
    bundle = StateBundle(config.state_dir)
    bundle.ensure_dirs()
    bundle.write_tier("override", f"+{TEST_IP1}\n")

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.OFFLINE):
        revoked = harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert revoked == OverrideRevocation(target=TEST_IP1, closed=(TEST_IP1,), live=False)
    assert bundle.override_entries(TEST_IP1) == []
    assert not bundle.ruleset.exists()


def test_revoke_override_in_quarantine_has_no_set_to_touch(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Quarantine holds no t10 set: the record goes, so the next rebuild leaves the override out."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_IP1, _SOON.isoformat(), reason=_REASON)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.QUARANTINE):
        revoked = harness.mode.revoke_override("test-ctr", TEST_IP1)

    assert revoked.live
    assert bundle.override_entries(TEST_IP1) == []
    harness.runner.nft_via_nsenter.assert_not_called()
    harness.audit.log_event.assert_called_once()


def test_revoke_override_says_which_addresses_another_override_still_opens(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A name inside a range override stays reachable through the range, and the revoke says so."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_NET1}\n+{TEST_DOMAIN} %expires={_SOON}\n")
    bundle.override_resolved.write_text(f"{TEST_DOMAIN} {TEST_NET1_HOST} {TEST_IP3}\n")

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        revoked = harness.mode.revoke_override("test-ctr", TEST_DOMAIN)

    assert (revoked.closed, revoked.kept) == ((TEST_IP3,), (TEST_NET1_HOST,))


def test_revoking_a_range_reseeds_the_host_it_covered(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A host the range covered had no element of its own; with the range gone it takes one."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.write_tier("override", f"+{TEST_NET1}\n+{TEST_DOMAIN} %expires={_SOON}\n")
    bundle.override_resolved.write_text(f"{TEST_DOMAIN} {TEST_NET1_HOST}\n")

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        revoked = harness.mode.revoke_override("test-ctr", TEST_NET1)

    assert (revoked.closed, revoked.kept) == ((TEST_NET1,), ())
    (stdin,) = _stdins(harness)
    assert f"{TEST_NET1_HOST} timeout" in stdin
    assert TEST_NET1 not in stdin


_RUNNING_PID = "4242"
"""What ``podman inspect --format {{.State.Pid}}`` prints for a running container."""


def _listings_fail(harness: HookModeHarness, error: ExecError) -> None:
    """Make every ruleset listing raise *error* — a podman or nsenter hiccup; other nft calls pass."""

    def _nft(_container: str, *args: str, **_kwargs: object) -> str:
        if "list" in args:
            raise error
        return ""

    harness.runner.nft_via_nsenter.side_effect = _nft


_PODMAN_KNOWS_IT = 0
"""``podman container exists``'s exit status for a container podman has."""

_PODMAN_KNOWS_NO_SUCH_CONTAINER = 1
"""``podman container exists``'s exit status for a container podman has no record of."""

_PODMAN_CANNOT_LOOK = 125
"""``podman container exists``'s exit status when podman itself failed."""

_NO_SUCH_CONTAINER = ExecError(["podman", "inspect"], 125, 'Error: no such object: "test-ctr"')
"""``podman inspect`` on a removed container: the same exit status as any failure to look."""


def _podman_container_exists_exits(harness: HookModeHarness, status: int) -> None:
    """Make ``podman container exists`` exit with *status*; every other command runs as before."""

    def _run(cmd: list[str], **_kwargs: object) -> object:
        if cmd[:3] == ["podman", "container", "exists"] and status:
            raise ExecError(cmd, status, "")
        return mock.DEFAULT

    harness.runner.run.side_effect = _run


def _removed(harness: HookModeHarness) -> HookModeHarness:
    """Make podman report the harness's container gone — inspected, listed or looked up."""
    _listings_fail(harness, _NO_SUCH_CONTAINER)
    harness.runner.podman_inspect.side_effect = _NO_SUCH_CONTAINER
    _podman_container_exists_exits(harness, _PODMAN_KNOWS_NO_SUCH_CONTAINER)
    return harness


@pytest.mark.parametrize(
    ("pid", "expected"),
    [
        pytest.param(_NO_PROCESS, ShieldState.OFFLINE, id="no-process"),
        pytest.param("", ShieldState.OFFLINE, id="no-pid"),
        pytest.param(_RUNNING_PID, ShieldState.ERROR, id="running"),
    ],
)
def test_confirmed_posture_asks_podman_before_calling_an_unreadable_ruleset_offline(
    make_hook_mode: HookModeHarnessFactory, pid: str, expected: ShieldState
) -> None:
    """A failed listing is OFFLINE only when podman says no process runs; otherwise it is ERROR."""
    harness = make_hook_mode()
    _listings_fail(harness, ExecError(["nsenter"], 1, "transient"))
    harness.runner.podman_inspect.return_value = pid

    assert harness.mode.confirmed_posture("test-ctr") is expected
    harness.runner.podman_inspect.assert_called_once_with("test-ctr", "{{.State.Pid}}")


def test_confirmed_posture_takes_a_read_ruleset_at_its_word(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A posture the listing showed needs no second opinion: podman is never asked."""
    harness = make_hook_mode()

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.DOWN):
        assert harness.mode.confirmed_posture("test-ctr") is ShieldState.DOWN

    harness.runner.podman_inspect.assert_not_called()


def test_confirmed_posture_reads_a_running_container_with_no_ruleset_as_error(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """An unshielded container runs: a change takes the live path and reports its failure there."""
    harness = make_hook_mode()
    harness.runner.nft_via_nsenter.return_value = ""
    harness.runner.podman_inspect.return_value = _RUNNING_PID

    assert harness.mode.shield_state("test-ctr") is ShieldState.OFFLINE
    assert harness.mode.confirmed_posture("test-ctr") is ShieldState.ERROR


def test_confirmed_posture_reads_a_container_podman_has_no_record_of_as_offline(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """A removed container runs no process: no inspect error is taken for podman failing to look."""
    harness = _removed(make_hook_mode())

    assert harness.mode.confirmed_posture("test-ctr") is ShieldState.OFFLINE
    harness.runner.run.assert_called_once_with(["podman", "container", "exists", "test-ctr"])


@pytest.mark.parametrize(
    "exists_status",
    [
        pytest.param(_PODMAN_KNOWS_IT, id="podman-has-it"),
        pytest.param(_PODMAN_CANNOT_LOOK, id="podman-cannot-look"),
    ],
)
def test_confirmed_posture_refuses_to_guess_when_podman_cannot_say_either(
    make_hook_mode: HookModeHarnessFactory, exists_status: int
) -> None:
    """No listing and no podman answer: the caller is told so before it changes anything."""
    harness = make_hook_mode()
    locked = ExecError(["podman", "inspect"], 125, "database is locked")
    _listings_fail(harness, locked)
    harness.runner.podman_inspect.side_effect = locked
    _podman_container_exists_exits(harness, exists_status)

    with pytest.raises(RuntimeError, match="nothing was changed, so try again") as ctx:
        harness.mode.confirmed_posture("test-ctr")

    assert ctx.value.__cause__ is locked


def test_confirmed_posture_refuses_to_guess_when_podman_cannot_even_be_executed(
    make_hook_mode: HookModeHarnessFactory,
) -> None:
    """With podman not executable, ``container exists`` cannot say the container is gone either."""
    harness = make_hook_mode()
    locked = ExecError(["podman", "inspect"], 125, "database is locked")
    _listings_fail(harness, locked)
    harness.runner.podman_inspect.side_effect = locked
    harness.runner.run.side_effect = PermissionError("podman")

    with pytest.raises(RuntimeError, match="nothing was changed, so try again") as ctx:
        harness.mode.confirmed_posture("test-ctr")

    assert ctx.value.__cause__ is locked
    harness.runner.run.assert_called_once_with(["podman", "container", "exists", "test-ctr"])


def test_revoke_override_on_a_running_container_whose_ruleset_cannot_be_read_still_swaps(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A failed listing reads as OFFLINE — podman says the container runs, so it is no stopped one.

    Taken for stopped, the revoke would report "at next start" over a kernel
    still holding the override, and rewrite the dnsmasq config on disk where
    the running dnsmasq never reads it — and no later reconcile would find a
    difference left to reload.  It swaps t10 and relaunches dnsmasq instead.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.podman_inspect.return_value = _RUNNING_PID
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)
    _listings_fail(harness, ExecError(["nsenter"], 1, "transient"))

    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True) as reload_dnsmasq:
        revoked = harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert revoked == OverrideRevocation(target=VAULT_HOST, closed=(TEST_IP3,), live=True)
    assert any(
        stdin.startswith("flush set inet terok_shield t10_override_v4")
        for stdin in _stdins(harness)
    )
    harness.audit.log_event.assert_called_once_with(
        "test-ctr", "override_revoked", dest=VAULT_HOST, detail=f"expires={_SOON}; reason={_REASON}"
    )
    reload_dnsmasq.assert_called_once()


def test_revoke_override_changes_nothing_when_nothing_says_whether_the_container_runs(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No listing and no podman answer: the revoke refuses to guess, so it can simply be retried."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)
    tier, conf = bundle.tier_path("override").read_text(), bundle.dnsmasq_conf.read_text()
    locked = ExecError(["podman", "inspect"], 125, "database is locked")
    _listings_fail(harness, locked)
    harness.runner.podman_inspect.side_effect = locked
    _podman_container_exists_exits(harness, _PODMAN_CANNOT_LOOK)

    with pytest.raises(
        RuntimeError, match="podman cannot say whether it is running.*database is locked"
    ):
        harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert bundle.tier_path("override").read_text() == tier
    assert bundle.dnsmasq_conf.read_text() == conf
    assert _stdins(harness) == [""]  # the one listing, and no swap
    harness.audit.log_event.assert_not_called()


def test_revoke_override_on_a_removed_container_rewrites_its_bundle_for_a_recreate(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Podman has no such container: nothing runs, so the bundle a recreate starts from takes the revoke."""
    config = make_config()
    harness = _removed(make_hook_mode(config=config))
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)

    with mock.patch.object(HookMode, "_reload_dnsmasq") as reload_dnsmasq:
        revoked = harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert revoked == OverrideRevocation(target=VAULT_HOST, closed=(TEST_IP3,), live=False)
    assert bundle.override_entries(VAULT_HOST) == []
    assert f"local=/{VAULT_HOST}/" in bundle.dnsmasq_conf.read_text()
    assert _stdins(harness) == [""]  # the one listing, and no swap
    reload_dnsmasq.assert_not_called()
    harness.audit.log_event.assert_called_once_with(
        "test-ctr",
        "override_revoked",
        dest=VAULT_HOST,
        detail=f"expires={_SOON}; reason={_REASON}; at next start",
    )


def test_revoke_override_says_when_no_dnsmasq_runs_to_sinkhole_the_name(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No PID file: nothing to relaunch — the revoke says so, and the config on disk sinkholes the name.

    A quiet return would report the name closed while the config the next
    start reads still punched it through, and an orphaned dnsmasq that lost
    its PID file would keep serving it.
    """
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    _vault_host_punched_through(bundle)
    assert not bundle.dnsmasq_pid.exists()

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        pytest.raises(RuntimeError, match="sinkhole the name again: no dnsmasq runs for test-ctr"),
    ):
        harness.mode.revoke_override("test-ctr", VAULT_HOST)

    assert f"local=/{VAULT_HOST}/" in bundle.dnsmasq_conf.read_text()
    harness.audit.log_event.assert_called_once_with(  # the kernel let go: that much is revoked
        "test-ctr", "override_revoked", dest=VAULT_HOST, detail=f"expires={_SOON}; reason={_REASON}"
    )


def test_a_rebuild_with_no_dnsmasq_running_still_closes_the_name_on_disk(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A posture change is best-effort: it warns, and leaves a config the next start can trust."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    after = _expired_override_punched_through(bundle)

    with (
        caplog.at_level(logging.WARNING),
        mock.patch("terok_shield.hooks.mode.time.time", return_value=after),
    ):
        harness.mode.shield_up("test-ctr")

    assert f"local=/{VAULT_HOST}/" in bundle.dnsmasq_conf.read_text()
    assert any("no dnsmasq runs for test-ctr" in record.message for record in caplog.records)


def test_revoke_override_finds_the_target_however_its_case_is_typed(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Names compare case-insensitively, so an operator's capitals end the recorded override."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_DOMAIN, _SOON.isoformat(), reason=_REASON)
    bundle.override_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP3}\n")

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        revoked = harness.mode.revoke_override("test-ctr", TEST_DOMAIN.upper())

    assert revoked == OverrideRevocation(target=TEST_DOMAIN, closed=(TEST_IP3,), live=True)
    assert bundle.override_entries(TEST_DOMAIN) == []


def test_revoke_override_takes_no_trailing_dot_as_no_grant_does(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The target grammar takes no trailing dot — a revoke spells a name the way a grant must."""
    config = make_config()
    harness = make_hook_mode(config=config)
    bundle = _launched(config.state_dir, DnsTier.LOOKUP)
    bundle.upsert_override(TEST_DOMAIN, _SOON.isoformat(), reason=_REASON)

    with pytest.raises(ValueError, match="invalid target"):
        harness.mode.revoke_override("test-ctr", f"{TEST_DOMAIN}.")

    assert [entry.target for entry in bundle.override_entries(TEST_DOMAIN)] == [TEST_DOMAIN]


# ── rotation risk: notes and the stale-cache refresh ─────────────────────


def _transition_harness(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> tuple[HookModeHarness, StateBundle]:
    """A harness whose up/down rebuilds succeed against a launched bundle on *tier*."""
    config = make_config()
    harness = _ready_to_rebuild(make_hook_mode(config=config))
    return harness, _launched(config.state_dir, tier)


def _notes(harness: HookModeHarness) -> list[str]:
    """The ``note`` details the harness's audit logger received, in order."""
    return [
        c.kwargs["detail"]
        for c in harness.audit.log_event.call_args_list
        if c.args[1:2] == ("note",)
    ]


def _pinned_policy(bundle: StateBundle) -> None:
    """One allowlisted name and one security-tier name — both pinned on the lookup tier."""
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")
    bundle.write_tier("security_deny", f"-{VAULT_HOST}\n")


def test_authoring_notes_what_the_tier_pins(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Launch and restart share the note: the allow line and the deny line, launch-worded."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    _launched(config.state_dir, DnsTier.LOOKUP)

    harness.mode.refresh("test", [], security_deny=[VAULT_HOST], project_allow=[TEST_DOMAIN])

    allow, deny = _notes(harness)
    assert TEST_DOMAIN in allow
    assert VAULT_HOST in deny
    assert "whenever the shield is down" in deny


def test_shield_up_notes_every_pinned_kind(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Raised, allowlisted names can break and the deny can leak — both are noted."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    _pinned_policy(bundle)
    harness.mode.shield_up("test-ctr")
    allow, deny = _notes(harness)
    assert TEST_DOMAIN in allow
    assert "a bypass window is open" in deny


def test_shield_down_notes_the_deny_alone_and_disengaged_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Down, only the security tier still means to hold; disengaged, nothing does."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    _pinned_policy(bundle)
    harness.mode.shield_down("test-ctr")
    (deny,) = _notes(harness)
    assert "the shield is down" in deny

    harness.audit.log_event.reset_mock()
    harness.mode.shield_down("test-ctr", disengaged=True)
    assert _notes(harness) == []


@pytest.mark.parametrize("transition", ["up", "down"])
def test_a_posture_change_re_resolves_pinned_names_before_it_rebuilds(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, transition: str
) -> None:
    """A container raised after hours down must not come up seeded with its launch-time addresses."""
    harness, _ = _transition_harness(make_hook_mode, make_config, DnsTier.GETENT)
    order = mock.Mock()

    def _nft(*_args: object, **_kwargs: object) -> str:
        order.nft()
        return ""

    harness.runner.nft_via_nsenter.side_effect = _nft
    with mock.patch.object(HookMode, "_resolve_policy", side_effect=lambda *_a: order.resolve()):
        getattr(harness.mode, f"shield_{transition}")("test-ctr")

    assert order.mock_calls[0] == mock.call.resolve()
    assert mock.call.nft() in order.mock_calls


def test_the_live_tier_follows_dns_and_skips_the_refresh(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """dnsmasq-live tracks every answer itself — nothing to re-resolve on a posture change."""
    harness, _ = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    with mock.patch.object(HookMode, "_resolve_policy") as resolve:
        harness.mode.shield_up("test-ctr")
    resolve.assert_not_called()


def test_a_failed_refresh_never_blocks_the_posture_change(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Best-effort: the caches stand as they were, and the shield still goes up."""
    harness, _ = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    with (
        mock.patch.object(HookMode, "_resolve_policy", side_effect=OSError("disk full")),
        caplog.at_level(logging.WARNING),
    ):
        harness.mode.shield_up("test-ctr")
    harness.ruleset.verify_up.assert_called_once()
    assert any("disk full" in record.message for record in caplog.records)


# ── the pinned allow: project allows held to exact addresses ─────────────


def _authoring_harness(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> tuple[HookModeHarness, StateBundle]:
    """A harness that re-authors a launched bundle on *tier*, with no profile entries of its own."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    return harness, _launched(config.state_dir, tier)


def _host_answers(harness: HookModeHarness, bundle: StateBundle, answers: dict[str, str]) -> None:
    """Make the host answer each project name *answers* knows with the address it gives."""

    def _resolve(names: list[str], cache_path: Path, **_kw: object) -> None:
        if cache_path == bundle.project_resolved:
            write_lines(cache_path, [f"{n} {answers[n]}" for n in names if n in answers])

    harness.dns.resolve_names_and_cache.side_effect = _resolve


def _pinned_seed(set_name: str, *elements: str) -> str:
    """The nft command that seeds *set_name* with *elements*."""
    return f"add element {NFT_TABLE} {set_name} {{ {', '.join(elements)} }}\n"


_LAN_HOST_SEED = _pinned_seed("pinned_allow_v4", LAN_HOST)
_PORT_SEED = _pinned_seed("pinned_port_allow_v4", f"{TEST_IP1} . {PINNED_PORT}")

_LIFT_WITH_ITS_PIN = _deny_swap() + flush_pinned_sets() + _LAN_HOST_SEED
"""The transaction that lifts the only deny there is, and pins the LAN host again."""


@pytest.mark.parametrize("tier", [DnsTier.DNSMASQ_LIVE, DnsTier.LOOKUP])
def test_authoring_pins_a_lan_host_and_a_port_into_the_ruleset(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> None:
    """A project allow that answers with a LAN address, or carries a port, is seeded as a pin.

    The host resolves the names on every DNS tier.  On the live tier dnsmasq
    would add the answer to the t40 set, below the private-range reject, and
    it knows no port — so a pin cannot wait for the workload's own query.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, tier)
    _host_answers(harness, bundle, {LAN_DOMAIN: LAN_HOST, TEST_DOMAIN: TEST_IP1})

    harness.mode.refresh("test", [], project_allow=[LAN_DOMAIN, f"{TEST_DOMAIN}:{PINNED_PORT}"])

    ruleset = bundle.ruleset.read_text()
    assert _LAN_HOST_SEED in ruleset
    assert _PORT_SEED in ruleset


@mock.patch("terok_shield.hooks.mode.HooksInstaller.check_setup", return_value=())
def test_pre_start_pins_the_project_allow_at_launch(
    _has_hooks: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
) -> None:
    """The first launch pins too: the OCI hook applies ``ruleset.nft`` with the seeds in it."""
    _set_euid(monkeypatch, 0)
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.run.return_value = _MODERN_PODMAN_INFO
    harness.profiles.compose_profiles.return_value = []
    bundle = StateBundle(config.state_dir)
    _host_answers(harness, bundle, {LAN_DOMAIN: LAN_HOST})

    harness.mode.pre_start("test", ["dev-standard"], project_allow=[LAN_DOMAIN])

    assert _LAN_HOST_SEED in bundle.ruleset.read_text()


def test_a_port_entry_opens_its_port_and_not_its_host(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """``host:port`` reaches no address set, no static resolution and no dnsmasq line.

    Each of those would open every port of the host, which is more than the
    entry asks for.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {TEST_DOMAIN: TEST_IP1})

    harness.mode.refresh("test", [], project_allow=[f"{TEST_DOMAIN}:{PINNED_PORT}"])

    ruleset = bundle.ruleset.read_text()
    assert _PORT_SEED in ruleset
    assert "t40_project_" not in ruleset.split("\n}\n", 1)[1]
    assert TEST_DOMAIN not in bundle.dnsmasq_conf.read_text()


def test_a_port_entry_under_a_denied_domain_keeps_resolving(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """dnsmasq sinkholes a denied domain with every name under it, the port entry excepted.

    The pinned allow holds the entry's address.  A name that answers
    NXDOMAIN would never reach it.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {VAULT_SUBDOMAIN: TEST_IP1})

    harness.mode.refresh(
        "test", [], security_deny=[VAULT_HOST], project_allow=[f"{VAULT_SUBDOMAIN}:{PINNED_PORT}"]
    )

    conf = bundle.dnsmasq_conf.read_text()
    assert f"local=/{VAULT_HOST}/" in conf
    assert f"server=/{VAULT_SUBDOMAIN}/{PASTA_DNS}" in conf
    assert f"nftset=/{VAULT_SUBDOMAIN}/" not in conf


def test_a_port_entry_for_a_denied_name_spelled_another_way_stays_sinkholed(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A deny in capitals refuses the same name: its port entry must not take the sinkhole off.

    Without the sinkhole the name resolves, and an address it moves to is in
    no deny set.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {VAULT_HOST: TEST_IP1})

    harness.mode.refresh(
        "test",
        [],
        security_deny=[VAULT_HOST.upper()],
        project_allow=[f"{VAULT_HOST}:{PINNED_PORT}"],
    )

    conf = bundle.dnsmasq_conf.read_text()
    assert f"local=/{VAULT_HOST}/" in conf
    assert f"server=/{VAULT_HOST}/" not in conf


def test_a_host_allow_for_a_denied_name_spelled_another_way_stays_sinkholed(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A deny in capitals refuses the same name: dnsmasq sinkholes it and learns no address for it."""
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    harness.mode.refresh(
        "test", [], security_deny=[VAULT_HOST.upper()], provider_allow=[VAULT_HOST, TEST_DOMAIN]
    )

    conf = bundle.dnsmasq_conf.read_text()
    assert f"local=/{VAULT_HOST}/" in conf
    assert f"nftset=/{VAULT_HOST}/" not in conf


def test_only_the_project_tiers_own_names_are_resolved_for_a_pin(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A provider name is never pinned, so no name outside the project tier can open the LAN."""
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {LAN_DOMAIN: LAN_HOST, TEST_DOMAIN2: LAN_HOST})

    harness.mode.refresh("test", [], provider_allow=[TEST_DOMAIN2], project_allow=[LAN_DOMAIN])

    (call,) = [
        c
        for c in harness.dns.resolve_names_and_cache.call_args_list
        if c.args[1] == bundle.project_resolved
    ]
    assert call.args[0] == [LAN_DOMAIN]
    assert call.kwargs["keep_unanswered"] is True
    assert read_name_resolution(bundle.project_resolved) == {LAN_DOMAIN: [LAN_HOST]}


def test_authoring_drops_the_project_cache_when_no_name_is_left(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A name taken off the project allow stops pinning: its cached address must not stay open."""
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.project_resolved.write_text(f"{LAN_DOMAIN} {LAN_HOST}\n")  # left by the launch

    harness.mode.refresh("test", [], project_allow=[TEST_IP1])

    assert not bundle.project_resolved.exists()
    assert "pinned_allow_v4 {" not in bundle.ruleset.read_text().split("\n}\n", 1)[1]


def test_authoring_logs_and_audits_each_pin(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A pin lands in the log and the audit trail with the addresses its entry got.

    A name can be pointed at the LAN by whoever answers for it, so what it
    opened is on record each time the policy is written.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {LAN_DOMAIN: LAN_HOST, TEST_DOMAIN: TEST_IP1})
    port_entry = f"{TEST_DOMAIN}:{PINNED_PORT}"

    with caplog.at_level(logging.INFO):
        harness.mode.refresh("test", [], project_allow=[LAN_DOMAIN, port_entry, TEST_DOMAIN2])

    pins = [c for c in harness.audit.log_event.call_args_list if c.args[1:2] == ("pinned",)]
    assert pins == [
        mock.call("test", "pinned", dest=LAN_DOMAIN, detail=LAN_HOST),
        mock.call("test", "pinned", dest=port_entry, detail=TEST_IP1),
    ]
    assert any(LAN_DOMAIN in r.message and LAN_HOST in r.message for r in caplog.records)


@pytest.mark.parametrize(
    ("tiers", "refused"),
    [
        pytest.param(
            {"project_allow": [f"*.{TEST_DOMAIN}:{PINNED_PORT}"]},
            f"*.{TEST_DOMAIN}:{PINNED_PORT}: a port is enforced on one host, and a wildcard",
            id="project-wildcard",
        ),
        pytest.param(
            {"project_allow": [f"{RFC1918_CIDR_192}:{PINNED_PORT}"]},
            f"{RFC1918_CIDR_192}:{PINNED_PORT}: a port is enforced on one host, not on a subnet",
            id="project-subnet",
        ),
        pytest.param(
            {"provider_allow": [f"{TEST_DOMAIN}:{PINNED_PORT}"]},
            f"{TEST_DOMAIN}:{PINNED_PORT}: a port is enforced on a project allow only",
            id="provider-allow",
        ),
        pytest.param(
            {"security_deny": [f"{TEST_DOMAIN}:{PINNED_PORT}"]},
            f"{TEST_DOMAIN}:{PINNED_PORT}: a port is enforced on a project allow only",
            id="security-deny",
        ),
        pytest.param(
            {"override": [f"{LAN_HOST}:{PINNED_PORT}"]},
            f"{LAN_HOST}:{PINNED_PORT}: a port is enforced on a project allow only",
            id="override",
        ),
    ],
)
def test_authoring_refuses_a_port_the_ruleset_would_not_enforce(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    tiers: dict[str, list[str]],
    refused: str,
) -> None:
    """A port that cannot hold fails the authoring, and the bundle stays as the launch left it.

    Applied without its port, the entry would open — or deny — the whole
    host.  So nothing of the refused policy is written: not a tier, not the
    ruleset the next start would replay.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.mode.refresh("test", [], project_allow=[TEST_DOMAIN])
    before = {path: path.read_text() for path in (bundle.ruleset, *bundle.policy_dir.iterdir())}

    with pytest.raises(ValueError, match=re.escape(refused)):
        harness.mode.refresh("test", [], **tiers)

    assert {path: path.read_text() for path in before} == before
    assert sorted(bundle.policy_dir.iterdir()) == sorted(set(before) - {bundle.ruleset})


def test_a_profile_entry_is_held_to_the_same_port_rule(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Profiles compose into the project tier, so a profile's wildcard takes no port either."""
    harness, _ = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.profiles.compose_profiles.return_value = [f"*.{TEST_DOMAIN}:{PINNED_PORT}"]

    with pytest.raises(ValueError, match="a wildcard names none"):
        harness.mode.refresh("test", ["custom"])
    with pytest.raises(ValueError, match="a wildcard names none"):
        harness.mode.preview(profiles=["custom"])


def test_a_localhost_grant_keeps_its_port_in_every_tier(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """``localhost:PORT`` is a preamble port, not a pin: no tier refuses it."""
    harness, bundle = _authoring_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    harness.mode.refresh(
        "test", [], provider_allow=[LOCALHOST_GRANT], project_allow=[LOCALHOST_GRANT]
    )

    assert set(bundle.read_effective().localhost_ports()) == {LOCALHOST_GRANT_PORT}
    assert bundle.read_pinned_allows() == []


@pytest.mark.parametrize(
    ("transition", "kwargs"),
    [
        pytest.param("up", {}, id="up"),
        pytest.param("down", {}, id="down"),
        pytest.param("down", {"disengaged": True}, id="disengaged"),
    ],
)
def test_a_posture_change_seeds_the_pins_with_the_table_and_notes_them(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    transition: str,
    kwargs: dict[str, bool],
) -> None:
    """The pinned sets hold no learned state: every rebuild seeds them from the bundle.

    They arrive in the transaction that publishes the table, so a LAN host
    the project allows is never refused between the two — and each posture
    change puts on record what the table now opens.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{LAN_DOMAIN}\n+{TEST_IP1}:{PINNED_PORT}\n")
    bundle.project_resolved.write_text(f"{LAN_DOMAIN} {LAN_HOST}\n")

    getattr(harness.mode, f"shield_{transition}")("test-ctr", **kwargs)

    (publication,) = [stdin for stdin in _stdins(harness) if f"{transition} ruleset" in stdin]
    assert _LAN_HOST_SEED in publication
    assert _PORT_SEED in publication
    harness.audit.log_event.assert_any_call("test-ctr", "pinned", dest=LAN_DOMAIN, detail=LAN_HOST)


@pytest.mark.parametrize("transition", ["up", "down"])
def test_a_posture_change_publishes_the_deny_set_with_the_pins(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, transition: str
) -> None:
    """The deny sits above the pinned allow, so both arrive with the table.

    A name the project pins resolves to an address the security tier denies.
    No deny names the name, so its pin stays.  A table that held the pins
    first would accept the address until the denies arrived, and the
    connection would outlive them.  The deny is seeded once: a second add of
    the same element aborts its transaction.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}:{PINNED_PORT}\n")
    bundle.project_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP1}\n")
    bundle.write_tier("security_deny", f"-{TEST_IP1}\n")

    getattr(harness.mode, f"shield_{transition}")("test-ctr")

    (publication,) = [stdin for stdin in _stdins(harness) if f"{transition} ruleset" in stdin]
    assert _PORT_SEED in publication
    assert _pinned_seed("t20_security_deny_v4", TEST_IP1) in publication
    assert sum("t20_security_deny_v4" in stdin for stdin in _stdins(harness)) == 1


def _pinning_a_name(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    tier: DnsTier = DnsTier.DNSMASQ_LIVE,
) -> tuple[HookModeHarness, StateBundle]:
    """A running container whose project pins a LAN name, and an address to a port."""
    config = make_config()
    harness = make_hook_mode(config=config)
    harness.runner.nft_via_nsenter.return_value = ""
    harness.runner.podman_inspect.return_value = _RUNNING_PID
    bundle = _launched(config.state_dir, tier)
    bundle.write_tier("project_allow", f"+{LAN_DOMAIN}\n+{TEST_IP1}:{PINNED_PORT}\n")
    bundle.project_resolved.write_text(f"{LAN_DOMAIN} {LAN_HOST}\n")
    return harness, bundle


_NFT_REFUSED = ExecError(["nft", "-f", "-"], 1, "Error: Operation not permitted")
"""An nft failure that says nothing about a set that is not there."""

_NO_TARGET_PID = ExecError(["nsenter", "-t", _NO_PROCESS], 1, "nsenter: no target PID specified")
"""What nsenter answers for the pid of a container with no process: nft never runs."""


def test_a_deny_of_a_pinned_name_takes_its_pin_out_of_the_running_sets(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A deny wins by name at once: the name's pin leaves the running sets, and the others stay.

    One transaction flushes the pinned sets and seeds what the bundle pins
    now, so an address that stays pinned never leaves its set.  It runs
    under the lock, with the overlay entry.  dnsmasq restarts after it.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    order: list[tuple[str, bool]] = []
    harness.runner.nft_via_nsenter.side_effect = lambda *_a, **_kw: order.append(
        ("swap", _lock_held(bundle))
    )

    def _restart(_container: str, _state_dir: Path) -> bool:
        order.append(("dnsmasq", _lock_held(bundle)))
        return True

    with mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=_restart):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    assert _stdins(harness) == [_deny_swap(), flush_pinned_sets() + _PORT_SEED]
    assert order == [("swap", True), ("swap", True), ("dnsmasq", False)]
    assert bundle.policy_live.read_text() == f"-{LAN_DOMAIN}\n"


def test_an_allow_that_flips_the_deny_of_a_pinned_name_puts_its_pin_back(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The deny is gone from the overlay, so the name pins again, in the running sets too."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    bundle.overlay_set("-", LAN_DOMAIN)

    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True):
        harness.mode.allow_domain("test-ctr", LAN_DOMAIN)

    assert _stdins(harness) == [
        _deny_swap(),
        flush_pinned_sets() + _LAN_HOST_SEED + _PORT_SEED,
    ]


@pytest.mark.parametrize("tier", [DnsTier.DNSMASQ_LIVE, DnsTier.LOOKUP, DnsTier.GETENT])
@pytest.mark.parametrize(
    ("verb", "denied", "seeds"),
    [
        pytest.param("deny_domain", [TEST_IP3], _PORT_SEED, id="deny"),
        pytest.param("allow_domain", [], _LAN_HOST_SEED + _PORT_SEED, id="allow"),
    ],
)
@pytest.mark.parametrize("failing", ["deny", "pinned"])
def test_a_repeated_name_verb_sends_again_the_swap_that_failed(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    tier: DnsTier,
    verb: str,
    denied: list[str],
    seeds: str,
    failing: str,
) -> None:
    """The bundle holds the change from the first call and says nothing of the running sets.

    So the verb that is repeated cannot read from the bundle that a swap is
    still owed.  It sends the swap of the deny set every time, and the swap
    of the pinned sets whenever the name has pins to move.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, tier)
    if verb == "allow_domain":
        bundle.overlay_set("-", LAN_DOMAIN)
        bundle.live_deny_resolved.write_text(f"{LAN_DOMAIN} {TEST_IP3}\n")
    swaps = [_deny_swap(*denied), flush_pinned_sets() + seeds]
    refused = swaps[failing == "pinned"]

    def _nft(*_args: str, stdin: str | None = None, **_kwargs: object) -> str:
        if stdin == refused and _stdins(harness).count(refused) == 1:
            raise _NFT_REFUSED
        return ""

    def _repeat() -> None:
        getattr(harness.mode, verb)("test-ctr", LAN_DOMAIN, *([denied] if denied else []))

    harness.runner.nft_via_nsenter.side_effect = _nft
    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True):
        with pytest.raises(
            RuntimeError,
            match=f"of {LAN_DOMAIN} is on record.*next shield up or down applies it.*"
            f"could not swap the {failing} set",
        ):
            _repeat()
        _repeat()

    sent = list(filter(None, _stdins(harness)))
    assert sent == [*swaps[: swaps.index(refused) + 1], *swaps]


def test_a_name_verb_brings_the_ruleset_that_a_plain_start_replays_in_line(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The OCI hook replays ``ruleset.nft`` as it stands, so a deny takes the pin out of it too.

    The allow that flips the deny writes the pin back.  The file is written
    under the lock, with the overlay entry.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.mode._rewrite_replayed_artifacts(bundle.state_dir, dnsmasq_conf=False)
    assert _LAN_HOST_SEED in bundle.ruleset.read_text()
    written: list[bool] = []
    rewrite = HookMode._rewrite_replayed_artifacts

    def _noting(mode: HookMode, sd: Path, *, dnsmasq_conf: bool) -> None:
        written.append(_lock_held(bundle))
        rewrite(mode, sd, dnsmasq_conf=dnsmasq_conf)

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True),
        mock.patch.object(
            HookMode, "_rewrite_replayed_artifacts", autospec=True, side_effect=_noting
        ),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)
        denied = bundle.ruleset.read_text()
        harness.mode.allow_domain("test-ctr", LAN_DOMAIN)

    assert _LAN_HOST_SEED not in denied
    assert _PORT_SEED in denied
    assert _LAN_HOST_SEED in bundle.ruleset.read_text()
    assert written == [True, True]


@pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT])
def test_a_deny_retires_a_pin_even_after_the_name_resolves_to_a_public_address(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> None:
    """A resolve changes the cache, not the running pins or the ruleset a start replays."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, tier)
    harness.mode._rewrite_replayed_artifacts(bundle.state_dir, dnsmasq_conf=False)
    _host_answers(harness, bundle, {LAN_DOMAIN: TEST_IP3})
    harness.mode.resolve(force=True)
    assert _LAN_HOST_SEED in bundle.ruleset.read_text()
    assert bundle.pins_of(LAN_DOMAIN) == []

    harness.mode.deny_domain("test-ctr", LAN_DOMAIN.upper())

    assert _stdins(harness) == [_deny_swap(), flush_pinned_sets() + _PORT_SEED]
    assert _LAN_HOST_SEED not in bundle.ruleset.read_text()


@pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT])
def test_allow_releases_only_addresses_held_by_the_name_alone(
    make_hook_mode: HookModeHarnessFactory, tier: DnsTier
) -> None:
    """A reload denied an extra answer that today's lookup no longer returns.

    Drop it from the running deny set and the ruleset a plain start replays,
    even for a name with no project pins. Other denies keep their addresses.
    """
    harness = make_hook_mode()
    bundle = _launched(harness.config.state_dir, tier)
    bundle.write_tier("security_deny", f"-{TEST_IP2}\n-{RFC1918_CIDR_192}\n")
    bundle.overlay_set("-", TEST_DOMAIN)
    bundle.overlay_set("-", TEST_DOMAIN2)
    bundle.overlay_set("-", TEST_IP4)
    bundle.live_deny_resolved.write_text(
        f"{TEST_DOMAIN} {TEST_IP1} {TEST_IP2} {TEST_IP3} {TEST_IP4} {LAN_HOST}\n"
        f"{TEST_DOMAIN2} {TEST_IP3}\n"
    )
    harness.mode._rewrite_replayed_artifacts(bundle.state_dir, dnsmasq_conf=False)
    assert TEST_IP1 in bundle.ruleset.read_text()

    harness.mode.allow_domain("test-ctr", TEST_DOMAIN)

    assert _stdins(harness) == [_deny_swap(TEST_IP2, TEST_IP3, TEST_IP4, RFC1918_CIDR_192)]
    assert TEST_IP1 not in bundle.ruleset.read_text()
    assert bundle.read_denied_ips() == {TEST_IP2, TEST_IP3, TEST_IP4, RFC1918_CIDR_192}


def test_a_deny_of_a_name_takes_all_its_addresses_in_one_swap(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The running set never holds a part of a deny, and the audit names each address."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
        pytest.raises(RuntimeError, match="dnsmasq dead"),
    ):
        harness.mode.deny_domain("test-ctr", TEST_DOMAIN, [TEST_IP1, TEST_IP2])

    assert _deny_swaps(harness) == [_deny_swap(TEST_IP1, TEST_IP2)]
    assert bundle.policy_live.read_text() == f"-{TEST_IP1}\n-{TEST_IP2}\n-{TEST_DOMAIN}\n"
    assert harness.audit.log_event.call_args_list == [
        mock.call("test-ctr", "denied", dest=ip, detail=f"target={TEST_DOMAIN}")
        for ip in (TEST_IP1, TEST_IP2)
    ]


@pytest.mark.parametrize("verb", ["allow_domain", "deny_domain"])
def test_a_name_outside_the_project_tier_leaves_the_pinned_sets_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, verb: str
) -> None:
    """Only project entries can have pins to move."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)

    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True) as restart:
        getattr(harness.mode, verb)("test-ctr", TEST_DOMAIN)

    assert _stdins(harness) == [_deny_swap()]
    assert _LAN_HOST_SEED in bundle.ruleset.read_text()
    restart.assert_called_once()


def test_a_deny_finds_no_pinned_sets_on_a_ruleset_that_declares_none(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A table from before the pinned allow holds no pin: nothing to swap."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = ["", _NO_SUCH_SET]

    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True) as restart:
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    restart.assert_called_once()
    assert bundle.policy_live.read_text() == f"-{LAN_DOMAIN}\n"


def test_a_deny_of_a_name_holds_in_a_quarantine_without_any_set(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A quarantine declares no set and lets nothing out: the deny is on record, not an error."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = _NO_SUCH_SET

    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.QUARANTINE),
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True) as restart,
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    restart.assert_called_once()
    assert bundle.policy_live.read_text() == f"-{LAN_DOMAIN}\n"


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(_NFT_REFUSED, id="nft-fails"),
        pytest.param(OSError("No such file or directory: nsenter"), id="nft-does-not-run"),
    ],
)
def test_a_deny_says_when_nft_cannot_swap_the_pinned_sets(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, failure: Exception
) -> None:
    """The deny is on record and dnsmasq sinkholes the name; the error says what still holds.

    Only nft's own answer says that a set is not there: a command that did
    not run says nothing about the ruleset, whatever its error reads.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = ["", failure, ""]

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True) as restart,
        pytest.raises(
            RuntimeError,
            match=f"^the deny of {LAN_DOMAIN} is on record.*next shield up or down applies it"
            ".*could not swap the pinned sets of test-ctr's running ruleset",
        ),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    restart.assert_called_once()
    assert bundle.policy_live.read_text() == f"-{LAN_DOMAIN}\n"
    assert _LAN_HOST_SEED not in bundle.ruleset.read_text()
    assert not _lock_held(bundle)


def test_a_deny_of_a_pinned_name_finds_no_pinned_sets_on_a_stopped_container(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No process, no ruleset: the deny is on record, and the next start seeds the pins without it.

    nsenter fails before nft can say that a set is not there, so podman's
    record decides.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = _NO_TARGET_PID
    harness.runner.podman_inspect.return_value = _NO_PROCESS

    with mock.patch.object(HookMode, "_reload_dnsmasq", return_value=False) as restart:
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    restart.assert_called_once()
    assert bundle.policy_live.read_text() == f"-{LAN_DOMAIN}\n"
    assert LAN_DOMAIN not in [pin.entry for pin in bundle.read_pinned_allows()]


def test_a_failed_swap_stands_when_podman_cannot_say_whether_the_container_runs(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Without podman's word the container may run on the earlier pins: the caller hears of it."""
    harness, _bundle = _pinning_a_name(make_hook_mode, make_config)
    locked = ExecError(["podman", "inspect"], 125, "database is locked")
    harness.runner.nft_via_nsenter.side_effect = ["", _NFT_REFUSED, ""]
    harness.runner.podman_inspect.side_effect = locked
    _podman_container_exists_exits(harness, _PODMAN_CANNOT_LOOK)

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True),
        pytest.raises(RuntimeError, match="could not swap the pinned sets of test-ctr's running"),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)


def test_a_deny_reports_a_failed_swap_and_a_failed_restart_together(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Neither failure hides the other: the caller hears both in one message."""
    harness, _bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = ["", _NFT_REFUSED, ""]

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
        pytest.raises(
            RuntimeError,
            match="could not swap the pinned sets.*and dnsmasq could not reload: dnsmasq dead",
        ),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)


def test_a_failed_restart_alone_says_that_the_deny_is_on_record(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """With the running sets in line, a dnsmasq that does not come back is all that failed."""
    harness, _bundle = _pinning_a_name(make_hook_mode, make_config)

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=RuntimeError("dnsmasq dead")),
        pytest.raises(RuntimeError) as raised,
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)

    assert str(raised.value) == (
        f"the deny of {LAN_DOMAIN} is on record, but dnsmasq could not reload: dnsmasq dead"
    )


@pytest.mark.parametrize(
    ("verb", "action"),
    [pytest.param("allow_domain", "+", id="allow"), pytest.param("deny_domain", "-", id="deny")],
)
def test_a_name_verb_fails_on_a_running_container_whose_dnsmasq_is_gone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, verb: str, action: str
) -> None:
    """The entry is on record, but no resolver serves it: the verb does not pass for a success."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=False),
        pytest.raises(RuntimeError, match="no dnsmasq runs for test-ctr"),
    ):
        getattr(harness.mode, verb)("test-ctr", TEST_DOMAIN)

    assert bundle.policy_live.read_text() == f"{action}{TEST_DOMAIN}\n"


def test_a_deny_reports_a_failed_swap_and_a_dnsmasq_that_is_gone_together(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A dnsmasq that is gone is a failed restart like any other: it joins the failed swap."""
    harness, _bundle = _pinning_a_name(make_hook_mode, make_config)
    harness.runner.nft_via_nsenter.side_effect = ["", _NFT_REFUSED, "", ""]

    with (
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=False),
        pytest.raises(
            RuntimeError,
            match="could not swap the pinned sets.*and dnsmasq could not reload: no dnsmasq runs",
        ),
    ):
        harness.mode.deny_domain("test-ctr", LAN_DOMAIN)


@pytest.mark.parametrize("tier", [DnsTier.DNSMASQ_LIVE, DnsTier.LOOKUP, DnsTier.GETENT])
def test_lift_deny_puts_the_pin_of_the_name_back_into_the_running_sets(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> None:
    """The deny took the pin by name, so the transaction that lifts it returns the pin."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config, tier)
    bundle.overlay_set("-", LAN_HOST)
    bundle.overlay_set("-", LAN_DOMAIN)
    assert [pin.entry for pin in bundle.read_pinned_allows()] == [f"{TEST_IP1}:{PINNED_PORT}"]

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane"),
    ):
        harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [LAN_HOST])

    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [_LIFT_WITH_ITS_PIN + _PORT_SEED]


def test_lift_deny_by_a_name_puts_back_the_pin_of_an_address_that_it_dropped(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A lift drops the deny of each address the name has now, and a project allow may pin one.

    The project tier does not name the lifted name at all, so only the
    entries that were dropped say that a pin is back.
    """
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    bundle.overlay_set("-", TEST_IP1)
    assert [pin.entry for pin in bundle.read_pinned_allows()] == [LAN_DOMAIN]

    with (
        mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "_sync_dns_plane"),
    ):
        harness.mode.lift_deny("test-ctr", TEST_DOMAIN, [TEST_IP1])

    assert _stdins(harness) == [_LIFT_WITH_ITS_PIN + _PORT_SEED]


def test_lift_deny_of_a_target_without_a_pin_leaves_the_pinned_sets_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """No pin moved, so nothing is swapped, and no failed swap can be reported for the target."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    bundle.overlay_set("-", RFC1918_HOST)

    with mock.patch.object(HookMode, "shield_state", return_value=ShieldState.UP):
        harness.mode.lift_deny("test-ctr", RFC1918_HOST, [RFC1918_HOST])

    assert bundle.policy_live.read_text() == ""
    assert _stdins(harness) == [_deny_swap()]


def test_lift_deny_on_a_stopped_container_swaps_nothing(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Nothing runs: the next start seeds the pin from the bundle, which holds it again."""
    harness, bundle = _pinning_a_name(make_hook_mode, make_config)
    bundle.overlay_set("-", LAN_DOMAIN)

    with mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.OFFLINE):
        posture = harness.mode.lift_deny("test-ctr", LAN_DOMAIN, [])

    assert posture is ShieldState.OFFLINE
    harness.runner.nft_via_nsenter.assert_not_called()
    assert LAN_DOMAIN in [pin.entry for pin in bundle.read_pinned_allows()]


@pytest.mark.parametrize("down", [False, True], ids=["up", "down"])
def test_preview_pins_the_literals_and_leaves_the_names_out(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, down: bool
) -> None:
    """A preview resolves nothing, so it pins what needs no answer: the literals.

    A literal with a port joins the pair set and stays out of the t40 seed,
    which would open the rest of its host.
    """
    harness = make_hook_mode(config=make_config(), ruleset=RulesetBuilder())
    harness.profiles.compose_profiles.return_value = [
        LAN_HOST,
        f"{TEST_IP1}:{PINNED_PORT}",
        f"{LAN_DOMAIN}:{PINNED_PORT}",
        TEST_IP2,
    ]

    ruleset = harness.mode.preview(down=down, profiles=["custom"])

    assert _LAN_HOST_SEED in ruleset
    assert _PORT_SEED in ruleset
    assert _pinned_seed("t40_project_seed_v4", LAN_HOST, TEST_IP2) in ruleset
    assert LAN_DOMAIN not in ruleset
    harness.dns.resolve_names_and_cache.assert_not_called()


# ── reload: a restart's policy on a container that keeps running ─────────

_DNSMASQ_RELAUNCH = "dnsmasq relaunch"
"""The step a reload's dnsmasq relaunch leaves in the order ``_reload`` records."""

_WINDOW_ARMED = f"add element {NFT_TABLE} bypass_window_v4"
"""What a transaction that opens the timed window carries."""

_QUARANTINE_GUARD = f"flush set {NFT_TABLE} bypass_window_v4\n"
"""How a reload's rebuild opens: nft fails the line, and the rebuild with it, on a quarantined table."""


def _reload(
    harness: HookModeHarness,
    posture: ShieldState,
    *,
    window: int | None = None,
    dnsmasq_runs: bool = True,
    dnsmasq_fault: Exception | None = None,
    resolved: ShieldState | None = None,
    locked: ShieldState | None = None,
    **tiers: tuple[str, ...],
) -> tuple[ShieldState, list[str]]:
    """Reload *harness*'s container while it holds *posture*; the result, and what ran in order.

    A step is ``_DNSMASQ_RELAUNCH``, or the stdin of one nft transaction.
    *dnsmasq_fault* is what the relaunch raises, for a dnsmasq that does not
    come back.  *resolved* is the posture the container holds once the names are
    resolved, for a posture that changed in that time.  *locked* is the
    posture it holds when the reload takes the lock for its rebuild, for one
    that changed while dnsmasq restarted.
    """
    steps: list[str] = []

    def _nft(_container: str, *_args: str, **kwargs: str) -> str:
        if stdin := kwargs.get("stdin"):
            steps.append(stdin)
        return ""

    def _relaunch(_container: str, _state_dir: Path) -> bool:
        steps.append(_DNSMASQ_RELAUNCH)
        if dnsmasq_fault is not None:
            raise dnsmasq_fault
        return dnsmasq_runs

    harness.runner.nft_via_nsenter.side_effect = _nft
    harness.profiles.compose_profiles.return_value = []
    held = resolved or posture
    reading = ShieldReading(state=locked or held, bypass_remaining=window)
    with (
        mock.patch.object(
            HookMode, "confirmed_posture", side_effect=[posture, held, locked or held]
        ),
        mock.patch.object(HookMode, "inspect", return_value=reading),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=_relaunch),
    ):
        return harness.mode.reload("test-ctr", [], **tiers), steps


@pytest.mark.parametrize(
    ("posture", "publication", "disengaged"),
    [
        pytest.param(ShieldState.UP, "up ruleset", None, id="up"),
        pytest.param(ShieldState.DOWN, "down ruleset", False, id="down"),
        pytest.param(ShieldState.DISENGAGED, "down ruleset", True, id="disengaged"),
    ],
)
def test_reload_rebuilds_a_running_container_in_the_posture_it_holds(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    publication: str,
    disengaged: bool | None,
) -> None:
    """A reload never changes the posture: the table is rebuilt as what it was.

    dnsmasq takes the new config first, so nothing it learns into the new
    allow sets comes from the old one.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, steps = _reload(harness, posture, project_allow=(TEST_DOMAIN,))

    assert held is posture
    (rebuild,) = [i for i, step in enumerate(steps) if publication in step]
    assert steps.index(_DNSMASQ_RELAUNCH) < rebuild
    assert not any(
        other in step for step in steps for other in {"up ruleset", "down ruleset"} - {publication}
    )
    if disengaged is not None:
        harness.ruleset.build_down.assert_called_once_with(disengaged=disengaged)


def test_reload_authors_the_bundle_again_and_resolves_every_name_afresh(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The caller's tiers replace the bundle's, and no cache is trusted for being fresh.

    A restart within the hour keeps a fresh cache; a reload is the operator
    asking for the policy as it stands now, DNS included.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")
    bundle.write_tier("override", f"+{TEST_DOMAIN2}\n")

    _reload(harness, ShieldState.UP, project_allow=(LAN_DOMAIN,), security_deny=(VAULT_HOST,))

    effective = bundle.read_effective()
    assert [e.target for e in effective.project_allow] == [LAN_DOMAIN]
    assert [e.target for e in effective.security_deny] == [VAULT_HOST]
    assert effective.override == []
    resolutions = harness.dns.resolve_names_and_cache.call_args_list
    assert resolutions
    assert all(call.kwargs["force"] for call in resolutions)


def test_reload_opens_a_lan_host_the_project_now_allows(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The case a reload exists for: an allow added to the project reaches the running task."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    _host_answers(harness, bundle, {LAN_DOMAIN: LAN_HOST})

    _held, steps = _reload(harness, ShieldState.UP, project_allow=(LAN_DOMAIN,))

    (publication,) = [step for step in steps if "up ruleset" in step]
    assert _LAN_HOST_SEED in publication


@pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT])
def test_reload_keeps_a_rotated_name_unpinned_until_an_allow_flips_its_deny(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> None:
    """The flipped name leaves the deny cache too, or a plain start would still deny it."""
    config = make_config()
    answers = {TEST_DOMAIN: [TEST_IP1], TEST_DOMAIN2: [TEST_IP2]}
    harness = _ready_to_rebuild(_resolving(make_hook_mode, config, answers))
    bundle = _launched(config.state_dir, tier)
    entry = f"{TEST_DOMAIN}:{PINNED_PORT}"
    bundle.write_tier("project_allow", f"+{entry}\n")
    bundle.project_resolved.write_text(f"{TEST_DOMAIN} {TEST_IP3}\n")
    bundle.overlay_set("-", TEST_DOMAIN2)
    harness.mode.deny_ip("test-ctr", TEST_IP3)
    harness.mode.deny_domain("test-ctr", TEST_DOMAIN)

    _held, steps = _reload(harness, ShieldState.UP, project_allow=(entry,))

    assert read_name_resolution(bundle.live_deny_resolved) == answers
    assert _PORT_SEED not in "".join(steps)
    assert _PORT_SEED not in bundle.ruleset.read_text()

    harness.mode.allow_ip("test-ctr", TEST_IP1)
    harness.mode.allow_domain("test-ctr", TEST_DOMAIN.upper())

    assert read_name_resolution(bundle.live_deny_resolved) == {TEST_DOMAIN2: [TEST_IP2]}
    assert _stdins(harness)[-1] == flush_pinned_sets() + _PORT_SEED
    replay = bundle.ruleset.read_text()
    assert _PORT_SEED in replay
    assert TEST_IP1 not in bundle.read_denied_ips()
    assert TEST_IP2 in bundle.read_denied_ips()


@pytest.mark.parametrize(
    "posture", [ShieldState.UP, ShieldState.DOWN, ShieldState.DISENGAGED], ids=lambda p: p.value
)
def test_reload_carries_nothing_that_the_container_learned_under_the_old_policy(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, posture: ShieldState
) -> None:
    """An address learned through an allow the policy dropped never enters the new table.

    Every other rebuild copies the allow sets from the table it replaces.
    A reload must not: the address would be accepted again until a later
    step took it out, and for good when that step failed.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.ruleset.build_up.return_value = RulesetBuilder(set_timeout="30m").build_up()
    harness.ruleset.build_down.return_value = RulesetBuilder(set_timeout="30m").build_down()
    with mock.patch.object(HookMode, "_list_table", return_value=_snapshot_output(TEST_IP99)):
        _held, steps = _reload(harness, posture)

    assert not any(TEST_IP99 in step for step in steps)


@pytest.mark.parametrize(
    ("posture", "publication"),
    [
        pytest.param(ShieldState.DOWN, "down ruleset", id="down"),
        pytest.param(ShieldState.DISENGAGED, "down ruleset", id="disengaged"),
    ],
)
def test_reload_seeds_the_allow_sets_of_a_lowered_shield_with_its_table(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    publication: str,
) -> None:
    """A lowered shield tags by the allow sets what a raised one would accept.

    The reload seeds them from the new policy in the transaction
    that publishes the table: no connection to an allowed
    address is recorded as accepted only because the shield is down.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.ruleset.add_elements_dual.side_effect = RulesetBuilder(
        set_timeout="30m"
    ).add_elements_dual

    _held, steps = _reload(harness, posture, project_allow=(TEST_IP1,))

    (seeded,) = [step for step in steps if f"t40_project_seed_v4 {{ {TEST_IP1} }}" in step]
    assert publication in seeded


def test_reload_seeds_the_allow_sets_of_a_raised_shield_once(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A raised shield gets the seeds of the new policy from its rebuild, and from no step after."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    harness.ruleset.add_elements_dual.side_effect = RulesetBuilder(
        set_timeout="30m"
    ).add_elements_dual

    _held, steps = _reload(harness, ShieldState.UP, project_allow=(TEST_IP1,))

    assert sum(f"t40_project_seed_v4 {{ {TEST_IP1} }}" in step for step in steps) == 1


def test_reload_leaves_a_quarantined_ruleset_as_it_is(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Quarantine reads no policy: the bundle and dnsmasq take the new one, the table stays."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, steps = _reload(harness, ShieldState.QUARANTINE, project_allow=(TEST_DOMAIN,))

    assert held is ShieldState.QUARANTINE
    assert steps == [_DNSMASQ_RELAUNCH]
    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]


def test_reload_of_a_stopped_container_authors_the_bundle_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Nothing runs to rebuild: the bundle waits for the next start, as after a refresh."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, steps = _reload(harness, ShieldState.OFFLINE, project_allow=(TEST_DOMAIN,))

    assert held is ShieldState.OFFLINE
    assert steps == []
    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]


@pytest.mark.parametrize(
    ("posture", "resolved", "publication"),
    [
        pytest.param(ShieldState.DOWN, ShieldState.UP, "up ruleset", id="raised"),
        pytest.param(ShieldState.UP, ShieldState.DOWN, "down ruleset", id="lowered"),
        pytest.param(ShieldState.UP, ShieldState.QUARANTINE, None, id="quarantined"),
    ],
)
def test_reload_keeps_the_posture_the_container_holds_once_the_names_are_resolved(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    resolved: ShieldState,
    publication: str | None,
) -> None:
    """The names take seconds to resolve: a posture changed in that time is the one kept.

    The posture the reload started under must not come back.  That would
    lower a shield the operator raised, or lift a quarantine.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, steps = _reload(harness, posture, resolved=resolved)

    assert held is resolved
    rebuilds = [step for step in steps if "up ruleset" in step or "down ruleset" in step]
    assert [publication in step for step in rebuilds] == [True] * (publication is not None)


@pytest.mark.parametrize(
    ("posture", "locked", "publication"),
    [
        pytest.param(ShieldState.DOWN, ShieldState.UP, "up ruleset", id="raised"),
        pytest.param(ShieldState.UP, ShieldState.DOWN, "down ruleset", id="lowered"),
        pytest.param(ShieldState.UP, ShieldState.DISENGAGED, "down ruleset", id="disengaged"),
        pytest.param(ShieldState.UP, ShieldState.QUARANTINE, None, id="quarantined"),
        pytest.param(ShieldState.UP, ShieldState.OFFLINE, None, id="stopped"),
    ],
)
def test_reload_rebuilds_in_the_posture_it_finds_under_the_lock(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    locked: ShieldState,
    publication: str | None,
) -> None:
    """dnsmasq takes a moment to restart: a posture verb that got in before the rebuild is kept.

    The rebuild reads the posture under the lock that every posture verb
    takes.  So nothing but a quarantine lands between that reading and the
    publication, and the rebuild fails on a quarantine.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with mock.patch.object(HookMode, "_sync_dns_plane") as sync:
        held, steps = _reload(harness, posture, locked=locked)

    assert held is locked
    rebuilds = [step for step in steps if "up ruleset" in step or "down ruleset" in step]
    assert [publication in step for step in rebuilds] == [True] * (publication is not None)
    assert (steps == [_DNSMASQ_RELAUNCH]) is (publication is None)
    assert sync.call_count == (publication is not None)  # dnsmasq follows a rebuild, and no other


@pytest.mark.parametrize(
    ("posture", "window"),
    [
        pytest.param(ShieldState.UP, 120, id="raised"),
        pytest.param(ShieldState.DOWN, None, id="lowered"),
    ],
)
@pytest.mark.parametrize(
    ("tier", "restarts"),
    [
        pytest.param(DnsTier.DNSMASQ_LIVE, 1, id="dnsmasq"),
        pytest.param(DnsTier.LOOKUP, 0, id="lookup"),
    ],
)
def test_reload_is_one_authoring_that_rebuilds_as_one_change(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    tier: DnsTier,
    restarts: int,
    posture: ShieldState,
    window: int | None,
) -> None:
    """A second reload waits for all of it; a live verb waits for the rebuild alone.

    The lookups, the dnsmasq restart and the DNS sync are slow, and the lock
    is free for all three.  A tier that pins names resolves nothing again
    inside the rebuild, of a raised shield or of a lowered one.  The posture
    and the window are read under the lock, and every nft step from the
    rebuild to the window runs under that one holding.
    """
    harness, bundle = _transition_harness(make_hook_mode, make_config, tier)
    harness.profiles.compose_profiles.return_value = []
    seen: list[tuple[str, bool, bool]] = []

    def _noting(step: str, answer: object) -> Callable[..., object]:
        def _run(*_args: object, **_kwargs: object) -> object:
            seen.append((step, _lock_held(bundle), _authoring(bundle)))
            return answer

        return _run

    reading = ShieldReading(state=posture, bypass_remaining=window)
    harness.dns.resolve_names_and_cache.side_effect = _noting("lookup", None)
    harness.dns.resolve_and_cache.side_effect = _noting("lookup", [])
    harness.runner.nft_via_nsenter.side_effect = _noting("nft", "")
    with (
        mock.patch.object(HookMode, "confirmed_posture", side_effect=_noting("posture", posture)),
        mock.patch.object(HookMode, "inspect", side_effect=_noting("window", reading)),
        mock.patch.object(HookMode, "_reload_dnsmasq", side_effect=_noting("dnsmasq", True)),
        mock.patch.object(HookMode, "_sync_dns_plane", side_effect=_noting("sync", None)),
    ):
        harness.mode.reload("test-ctr", [], project_allow=(LAN_DOMAIN,))

    def _locks(step: str) -> list[tuple[bool, bool]]:
        return [(held, alone) for name, held, alone in seen if name == step]

    assert set(_locks("lookup")) == {(False, True)}
    assert _locks("dnsmasq") == [(False, True)] * restarts
    assert _locks("sync") == [(False, True)]
    assert _locks("posture") == [(False, True), (False, True), (True, True)]
    assert set(_locks("window")) == ({(True, True)} if posture is ShieldState.UP else set())
    assert len(_locks("nft")) >= 2 + (window is not None)  # the rebuild, its check, the window
    assert set(_locks("nft")) == {(True, True)}
    assert not _lock_held(bundle)
    assert not _authoring(bundle)


def test_reload_of_a_container_that_stopped_meanwhile_leaves_it_the_bundle(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Nothing runs any more when the names are resolved: no dnsmasq to relaunch, no table."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, steps = _reload(
        harness, ShieldState.UP, resolved=ShieldState.OFFLINE, project_allow=(TEST_DOMAIN,)
    )

    assert held is ShieldState.OFFLINE
    assert steps == []
    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]


def test_reload_says_when_the_ruleset_became_unreadable_after_the_bundle_was_written(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The refusal no longer claims that nothing changed: the bundle holds the new policy."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(RuntimeError, match=f"the ruleset stays as it is; {_RESTART_APPLIES}"):
        _reload(harness, ShieldState.UP, resolved=ShieldState.ERROR, project_allow=(TEST_DOMAIN,))

    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]
    assert _stdins(harness) == []


@pytest.mark.parametrize(
    ("posture", "publication"),
    [
        pytest.param(ShieldState.UP, "up ruleset", id="up"),
        pytest.param(ShieldState.DOWN, "down ruleset", id="down"),
        pytest.param(ShieldState.DISENGAGED, "down ruleset", id="disengaged"),
    ],
)
def test_reload_rebuilds_in_a_transaction_that_fails_on_a_quarantine(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    publication: str,
) -> None:
    """A quarantine can land after the posture was read, and it takes no lock.

    So the rebuild is made to fail on it: nft applies a transaction whole or
    not at all, and the first line names a set a quarantined table lacks.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    _held, steps = _reload(harness, posture)

    (rebuild,) = [step for step in steps if publication in step]
    assert rebuild.startswith(_QUARANTINE_GUARD)


@pytest.mark.parametrize(
    ("transition", "kwargs"),
    [
        pytest.param("up", {}, id="up"),
        pytest.param("down", {}, id="down"),
        pytest.param("down", {"disengaged": True}, id="disengaged"),
    ],
)
def test_an_operators_posture_change_replaces_a_quarantine(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    transition: str,
    kwargs: dict[str, bool],
) -> None:
    """``shield up`` and ``down`` are how a quarantine is lifted: their rebuild carries no guard."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with mock.patch.object(HookMode, "_list_table", return_value=RulesetBuilder.build_quarantine()):
        getattr(harness.mode, f"shield_{transition}")("test-ctr", **kwargs)

    (publication,) = [stdin for stdin in _stdins(harness) if f"{transition} ruleset" in stdin]
    assert publication.startswith(f"delete table {NFT_TABLE}\n")


def _reload_with_a_failing_step(
    harness: HookModeHarness,
    step: str,
    error: Exception,
    *,
    quarantined: bool,
    dnsmasq_runs: bool = True,
    unreadable: bool = False,
) -> ShieldState:
    """Reload an UP container with an open window while ``HookMode.<step>`` raises *error*.

    With *quarantined* the table reads QUARANTINE from the failure on, as it
    does when a quarantine is what made the step fail.  With *unreadable*
    reading the table raises *error* from the failure on, as it does when
    the host is out of what both need.
    """
    failed = False

    def _fail(*_args: object, **_kwargs: object) -> None:
        nonlocal failed
        failed = True
        raise error

    def _read(_container: str) -> ShieldReading:
        if failed and unreadable:
            raise error
        if failed and quarantined:
            return ShieldReading(state=ShieldState.QUARANTINE, bypass_remaining=None)
        return ShieldReading(state=ShieldState.UP, bypass_remaining=120)

    harness.profiles.compose_profiles.return_value = []
    with (
        mock.patch.object(HookMode, "confirmed_posture", return_value=ShieldState.UP),
        mock.patch.object(HookMode, "inspect", side_effect=_read),
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=dnsmasq_runs),
        mock.patch.object(HookMode, step, side_effect=_fail),
    ):
        return harness.mode.reload("test-ctr", [])


_NO_SUCH_SET = ExecError(["nft", "-f", "-"], 1, "Error: No such file or directory")
"""What nft answers a transaction that names a set, on a table that declares none."""

_OVERLAPS = ExecError(["nft", "-f", "-"], 1, "Error: interval overlaps with an existing one")
"""What nft answers an add of a range over an element of the set, or of an address inside one."""

_RESTART_APPLIES = "the bundle holds the new policy, and a restart of the container applies it"
"""How every failure of a reload after its authoring ends: what it leaves, and the way out."""


@pytest.mark.parametrize(
    ("step", "error"),
    [
        pytest.param("shield_up", _NO_SUCH_SET, id="rebuild"),
        pytest.param("arm_window", RuntimeError("the window opens only in UP"), id="window"),
    ],
)
def test_reload_returns_a_quarantine_that_landed_while_it_worked(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    step: str,
    error: Exception,
) -> None:
    """From the rebuild on, every step fails on a quarantined table, and the quarantine holds.

    It is then the posture the container holds, and the reload returns it,
    as it does for a quarantine it found.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held = _reload_with_a_failing_step(harness, step, error, quarantined=True)

    assert held is ShieldState.QUARANTINE


def test_reload_reports_a_rebuild_that_failed_on_no_quarantine(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Only a quarantine explains a failed rebuild away: any other failure reaches the caller.

    It says the way out.  It does not say that the old ruleset stands: a
    step can fail after the new table is in place.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(RuntimeError, match=_RESTART_APPLIES) as raised:
        _reload_with_a_failing_step(harness, "shield_up", _NO_SUCH_SET, quarantined=False)

    assert raised.value.__cause__ is _NO_SUCH_SET
    assert "stays as it is" not in str(raised.value)


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(_NO_SUCH_SET, id="nft"),
        pytest.param(PermissionError(errno.EACCES, "Permission denied"), id="os"),
    ],
)
def test_reload_reports_a_failed_rebuild_and_a_dnsmasq_that_is_gone_together(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, error: Exception
) -> None:
    """Neither failure hides the other: the caller hears both in one message, whatever failed."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(
        RuntimeError,
        match=f"the rebuild of test-ctr's ruleset failed.*{_RESTART_APPLIES}; and no dnsmasq runs",
    ) as raised:
        _reload_with_a_failing_step(
            harness, "shield_up", error, quarantined=False, dnsmasq_runs=False
        )

    assert raised.value.__cause__.__cause__ is error


def test_reload_reports_a_failed_rebuild_whose_posture_cannot_be_read(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A posture that cannot be read after the failure explains nothing away.

    Out of file descriptors, the quarantine check fails as the rebuild did.
    The rebuild's error stands, with the way out and the dnsmasq fault.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    error = OSError(errno.EMFILE, "Too many open files")

    with pytest.raises(
        RuntimeError,
        match=f"the rebuild of test-ctr's ruleset failed.*{_RESTART_APPLIES}; and no dnsmasq runs",
    ) as raised:
        _reload_with_a_failing_step(
            harness, "shield_up", error, quarantined=False, dnsmasq_runs=False, unreadable=True
        )

    assert raised.value.__cause__.__cause__ is error


@pytest.mark.parametrize(
    ("dnsmasq_runs", "said"),
    [
        pytest.param(True, "dnsmasq dead", id="the-second-restart-alone"),
        pytest.param(False, "no dnsmasq runs for test-ctr", id="the-first-fault-is-kept"),
    ],
)
def test_reload_fails_when_the_restart_after_the_rebuild_fails(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    dnsmasq_runs: bool,
    said: str,
) -> None:
    """A config that changed while the reload worked needs a second restart: its failure is no warning.

    The reload would return with a dnsmasq that the restart left dead.  An
    earlier fault of dnsmasq stays the one that the caller hears.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    dead = RuntimeError("dnsmasq dead")

    with (
        mock.patch.object(HookMode, "_sync_dns_plane", side_effect=dead) as sync,
        pytest.raises(RuntimeError, match=f"{said}.*; the reload did the rest: {_RESTART_APPLIES}"),
    ):
        _reload(harness, ShieldState.UP, dnsmasq_runs=dnsmasq_runs)

    assert sync.call_args.kwargs == {"strict": True}
    assert any("up ruleset" in step for step in _stdins(harness))


def test_reload_refuses_a_ruleset_it_does_not_recognise_before_anything_changes(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A posture that cannot be read cannot be kept, so neither the bundle nor the table moves."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")

    with pytest.raises(RuntimeError, match="nothing was changed"):
        _reload(harness, ShieldState.ERROR, project_allow=(TEST_DOMAIN2,))

    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]
    assert _stdins(harness) == []
    harness.dns.resolve_names_and_cache.assert_not_called()


def _reload_where_podman_cannot_say(
    harness: HookModeHarness, *, readings_before: int
) -> RuntimeError:
    """Reload *harness*'s container, with podman unable to say whether it runs at one reading.

    *readings_before* postures are read from the ruleset first; the next one
    comes back empty, and podman's own record cannot be read either.  The error
    the reload raises is returned.
    """
    locked = ExecError(["podman", "inspect"], 125, "database is locked")
    harness.runner.podman_inspect.side_effect = locked
    _podman_container_exists_exits(harness, _PODMAN_CANNOT_LOOK)
    harness.runner.nft_via_nsenter.return_value = ""
    harness.profiles.compose_profiles.return_value = []
    readings = [ShieldState.DOWN] * readings_before + [ShieldState.OFFLINE]
    with (
        mock.patch.object(HookMode, "shield_state", side_effect=readings),
        mock.patch.object(HookMode, "_reload_dnsmasq", return_value=True),
        pytest.raises(RuntimeError, match="podman cannot say whether it is running") as ctx,
    ):
        harness.mode.reload("test-ctr", [])
    return ctx.value


def test_reload_says_nothing_was_changed_when_podman_cannot_say_at_its_first_reading(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Before the bundle is written the reload can simply be tried again, and the error says so."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")

    error = _reload_where_podman_cannot_say(harness, readings_before=0)

    assert str(error).endswith("nothing was changed, so try again")
    assert [e.target for e in bundle.read_effective().project_allow] == [TEST_DOMAIN]


@pytest.mark.parametrize(
    "readings_before",
    [
        pytest.param(1, id="the-reading-after-the-refresh"),
        pytest.param(2, id="the-reading-in-the-rebuild-step"),
    ],
)
def test_reload_says_the_bundle_was_written_when_podman_cannot_say_at_a_later_reading(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, readings_before: int
) -> None:
    """After the bundle is written the error ends with what the reload had changed by then."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    error = _reload_where_podman_cannot_say(harness, readings_before=readings_before)

    assert str(error).endswith(_BUNDLE_ALONE_CHANGED)
    assert "nothing was changed" not in str(error)


def test_reload_refuses_a_port_it_would_not_enforce_and_leaves_the_table_alone(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The authoring refusal holds for a reload: no tier is written and nothing is rebuilt."""
    harness, bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(ValueError, match="not on a subnet"):
        _reload(harness, ShieldState.UP, project_allow=(f"{TEST_NET1}:{PINNED_PORT}",))

    assert bundle.read_effective().project_allow == []
    assert _stdins(harness) == []


def test_reload_keeps_an_open_window_for_the_time_it_had_left(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The rebuild closes the timed window; the reload opens it again, never for longer."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    _held, steps = _reload(harness, ShieldState.UP, window=120)

    armed = re.search(rf"bypass_window_v4 {{ {re.escape(ANY_IPV4)} timeout (\d+)s }}", steps[-1])
    assert armed is not None
    assert 1 <= int(armed.group(1)) <= 120
    assert "up ruleset" in steps[-2]


@pytest.mark.parametrize("window", [None, 0], ids=["none-open", "last-second"])
def test_reload_arms_no_window_that_was_not_open(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, window: int | None
) -> None:
    """No window before, none after — and one in its last second is left to close."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    _held, steps = _reload(harness, ShieldState.UP, window=window)

    assert not any(_WINDOW_ARMED in step for step in steps)


def test_reload_leaves_a_window_closed_that_ran_out_while_it_worked(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """Under a second left after the rebuild is no window: ``timeout 0s`` is no timeout at all."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)
    clock = itertools.chain([100.0], itertools.repeat(100.5))

    with mock.patch("terok_shield.hooks.mode.time.monotonic", side_effect=clock):
        _held, steps = _reload(harness, ShieldState.UP, window=1)

    assert not any(_WINDOW_ARMED in step for step in steps)


@pytest.mark.parametrize(
    ("posture", "publication"),
    [
        pytest.param(ShieldState.UP, "up ruleset", id="up"),
        pytest.param(ShieldState.DOWN, "down ruleset", id="down"),
        pytest.param(ShieldState.QUARANTINE, None, id="quarantine"),
    ],
)
@pytest.mark.parametrize(
    ("dnsmasq", "said"),
    [
        pytest.param({"dnsmasq_runs": False}, "no dnsmasq runs for test-ctr", id="none-runs"),
        pytest.param({"dnsmasq_fault": RuntimeError("dnsmasq dead")}, "dnsmasq dead", id="dead"),
        pytest.param(
            {"dnsmasq_fault": ExecError(["dnsmasq"], 2, "bad option")}, "bad option", id="no-start"
        ),
        pytest.param(
            {"dnsmasq_fault": OSError("No space left on device")}, "No space left", id="no-config"
        ),
    ],
)
def test_reload_rebuilds_and_then_fails_when_dnsmasq_does_not_take_the_new_config(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    posture: ShieldState,
    publication: str | None,
    dnsmasq: dict[str, Any],
    said: str,
) -> None:
    """A dnsmasq that is gone, or does not come back, does not stop the rebuild.

    The firewall follows the policy either way.  But a reload that returned
    would report as live a policy that no resolver serves, and a retry after
    a failed restart finds no PID file: it must not pass for a recovery.  So
    the reload fails after the rebuild, and says the way out.
    """
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    with pytest.raises(
        RuntimeError, match=f"{said}.*; the reload did the rest: {_RESTART_APPLIES}"
    ):
        _reload(harness, posture, **dnsmasq)

    rebuilds = [s for s in _stdins(harness) if "up ruleset" in s or "down ruleset" in s]
    assert [publication in step for step in rebuilds] == [True] * (publication is not None)


def test_reload_of_a_container_that_stopped_before_the_rebuild_asks_for_no_dnsmasq(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """A stopped container runs no dnsmasq, and its next start launches one: nothing failed."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.DNSMASQ_LIVE)

    held, _steps = _reload(harness, ShieldState.UP, locked=ShieldState.OFFLINE, dnsmasq_runs=False)

    assert held is ShieldState.OFFLINE


def test_reload_relaunches_no_dnsmasq_on_a_tier_that_runs_none(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory
) -> None:
    """The lookup tier resolves on the host: the rebuild is all a reload has to apply."""
    harness, _bundle = _transition_harness(make_hook_mode, make_config, DnsTier.LOOKUP)
    harness.dns.resolve_and_cache.return_value = []

    _held, steps = _reload(harness, ShieldState.UP, project_allow=(TEST_DOMAIN,))

    assert _DNSMASQ_RELAUNCH not in steps
    assert any("up ruleset" in step for step in steps)


@pytest.mark.parametrize(
    ("launched_on", "callers_runtime"),
    [
        pytest.param(DNSMASQ_BIND_KRUN, ShieldRuntime.DEFAULT, id="krun-guest"),
        pytest.param(DNSMASQ_BIND_DEFAULT, ShieldRuntime.KRUN, id="default-runtime"),
    ],
)
def test_authoring_again_keeps_the_listen_address_that_the_container_launched_with(
    make_hook_mode: HookModeHarnessFactory,
    make_config: ConfigFactory,
    launched_on: str,
    callers_runtime: ShieldRuntime,
) -> None:
    """A refresh or a reload does not take the dnsmasq listen address from its caller's runtime.

    The container keeps the address of its launch.  A krun guest cannot
    reach the loopback of the netns, and a netns that was launched on
    the loopback carries no link-local address for dnsmasq to bind.  So
    a caller whose config names another runtime must not move it: the
    relaunched dnsmasq and ``resolv.conf`` stay where the container
    looks.
    """
    config = make_config(runtime=callers_runtime)
    harness = make_hook_mode(config=config)
    harness.profiles.compose_profiles.return_value = []
    bundle = _launched(config.state_dir, DnsTier.DNSMASQ_LIVE)
    bundle.dnsmasq_conf.write_text(f"listen-address={launched_on}\n")

    harness.mode.refresh("test-ctr", [], project_allow=(TEST_DOMAIN,))

    assert dnsmasq.listen_address(bundle.state_dir) == launched_on
    assert bundle.resolv_conf.read_text().startswith(f"nameserver {launched_on}\n")


@pytest.mark.parametrize("tier", [DnsTier.DNSMASQ_LIVE, DnsTier.LOOKUP])
def test_authoring_again_leaves_an_unchanged_resolv_conf_untouched(
    make_hook_mode: HookModeHarnessFactory, make_config: ConfigFactory, tier: DnsTier
) -> None:
    """A running container has its ``resolv.conf`` bind-mounted: a reload must not blank it.

    The file keeps its inode and is not rewritten when it already says the
    same, so a lookup in the container never reads it half-written.
    """
    harness, bundle = _authoring_harness(make_hook_mode, make_config, tier)
    harness.dns.resolve_and_cache.return_value = []
    harness.mode.refresh("test-ctr", [], project_allow=(TEST_DOMAIN,))
    before = bundle.resolv_conf.stat()

    harness.mode.refresh("test-ctr", [], project_allow=(TEST_DOMAIN, TEST_DOMAIN2))

    after = bundle.resolv_conf.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
