# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Assembly tests: real class interactions without external dependencies.

These tests exercise real constructor signatures, collaborator wiring,
and cross-module data flow — catching API contract regressions that
integration tests would find only with podman/nft. No subprocess calls,
no mocks (unless strictly needed for the runner layer).
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

import pytest

from terok_shield import DnsTier, Shield, ShieldConfig
from terok_shield.audit import AuditLogger
from terok_shield.dns.resolver import DnsResolver
from terok_shield.hooks.mode import HookMode
from terok_shield.nft.rules import RulesetBuilder
from terok_shield.profiles import ProfileLoader

from ..testfs import FAKE_RESOLVED_DIR, NFT_BINARY
from ..testnet import TEST_DOMAIN, TEST_DOMAIN2, TEST_IP1, TEST_IP2


@dataclass
class HookModeHarness:
    """A real ``HookMode`` with exposed mock runner/ruleset collaborators."""

    mode: HookMode
    state_dir: Path
    runner: mock.MagicMock
    ruleset: mock.MagicMock


@pytest.fixture
def make_hook_mode(tmp_path: Path) -> Callable[..., HookModeHarness]:
    """Create a HookMode harness with real config and selected mock collaborators."""

    def _make_hook_mode(
        *,
        state_dir: Path | None = None,
        runner: mock.MagicMock | None = None,
        ruleset: mock.MagicMock | None = None,
    ) -> HookModeHarness:
        effective_state_dir = state_dir or tmp_path
        StateBundle(effective_state_dir).ensure_dirs()
        runner = runner or mock.MagicMock()
        ruleset = ruleset or mock.MagicMock()
        return HookModeHarness(
            mode=HookMode(
                config=ShieldConfig(state_dir=effective_state_dir),
                runner=runner,
                audit=mock.MagicMock(),
                dns=mock.MagicMock(),
                profiles=mock.MagicMock(),
                ruleset=ruleset,
            ),
            state_dir=effective_state_dir,
            runner=runner,
            ruleset=ruleset,
        )

    return _make_hook_mode


def test_shield_config_requires_state_dir() -> None:
    """ShieldConfig() without state_dir raises TypeError."""
    with pytest.raises(TypeError):
        ShieldConfig()  # type: ignore[call-arg]


def test_shield_config_accepts_state_dir(tmp_path: Path) -> None:
    """ShieldConfig(state_dir=...) constructs successfully."""
    assert ShieldConfig(state_dir=tmp_path).state_dir == tmp_path


def test_dns_resolver_stateless_constructor() -> None:
    """DnsResolver takes only runner=, not resolved_dir."""
    runner = mock.MagicMock()
    assert DnsResolver(runner=runner)._runner is runner


def test_dns_resolver_rejects_resolved_dir() -> None:
    """DnsResolver does not accept resolved_dir kwarg."""
    with pytest.raises(TypeError):
        DnsResolver(resolved_dir=FAKE_RESOLVED_DIR, runner=mock.MagicMock())  # type: ignore[call-arg]


def test_audit_logger_accepts_audit_path(tmp_path: Path) -> None:
    """AuditLogger takes audit_path=, not log_dir."""
    assert isinstance(AuditLogger(audit_path=StateBundle(tmp_path).audit), AuditLogger)


def test_ruleset_builder_constructor() -> None:
    """RulesetBuilder accepts loopback_ports."""
    assert isinstance(RulesetBuilder(loopback_ports=(8080, 9090)), RulesetBuilder)


def test_profile_loader_constructor(tmp_path: Path) -> None:
    """ProfileLoader accepts user_dir."""
    assert isinstance(ProfileLoader(user_dir=tmp_path), ProfileLoader)


def test_resolve_and_cache_accepts_cache_path(tmp_path: Path) -> None:
    """resolve_and_cache(entries, cache_path) writes to the given path."""
    runner = mock.MagicMock()
    runner.lookup_all.return_value = [TEST_IP1]
    resolver = DnsResolver(runner=runner)

    cache_path = StateBundle(tmp_path).resolved_cache
    ips = resolver.resolve_and_cache([TEST_DOMAIN], cache_path)
    assert TEST_IP1 in ips
    assert cache_path.is_file()
    assert TEST_IP1 in cache_path.read_text()


def test_resolve_and_cache_reuses_fresh_cache(tmp_path: Path) -> None:
    """A fresh cache suppresses a second DNS lookup."""
    runner = mock.MagicMock()
    runner.lookup_all.return_value = [TEST_IP1]
    resolver = DnsResolver(runner=runner)
    cache_path = StateBundle(tmp_path).resolved_cache

    resolver.resolve_and_cache([TEST_DOMAIN], cache_path)
    runner.lookup_all.reset_mock()
    assert resolver.resolve_and_cache([TEST_DOMAIN], cache_path) == [TEST_IP1]
    runner.lookup_all.assert_not_called()


def test_allow_ip_records_in_overlay(
    make_hook_mode: Callable[..., HookModeHarness], tmp_path: Path
) -> None:
    """allow_ip() records ``+ip`` in the runtime overlay (policy/live)."""
    harness = make_hook_mode(state_dir=tmp_path)
    StateBundle(tmp_path).dns_tier.write_text(DnsTier.GETENT.value)
    harness.runner.nft_via_nsenter.return_value = ""

    harness.mode.allow_ip("test-ctr", TEST_IP1)
    assert f"+{TEST_IP1}" in StateBundle(tmp_path).policy_live.read_text()


def test_deny_ip_flips_overlay_to_deny(
    make_hook_mode: Callable[..., HookModeHarness], tmp_path: Path
) -> None:
    """deny_ip() flips a prior allow to a deny in the overlay, keeping others."""
    bundle = StateBundle(tmp_path)
    bundle.overlay_set("+", TEST_IP1)
    bundle.overlay_set("+", TEST_IP2)
    harness = make_hook_mode(state_dir=tmp_path)
    harness.runner.nft_via_nsenter.return_value = ""

    harness.mode.deny_ip("test-ctr", TEST_IP1)
    assert TEST_IP1 in bundle.read_denied_ips()
    assert TEST_IP2 in bundle.read_effective_ips()


def test_shield_up_reads_runtime_allows(
    make_hook_mode: Callable[..., HookModeHarness], tmp_path: Path
) -> None:
    """shield_up() re-adds the runtime-allowed IPs from the overlay."""
    bundle = StateBundle(tmp_path)
    bundle.overlay_set("+", TEST_IP1)
    bundle.overlay_set("+", TEST_IP2)
    harness = make_hook_mode(state_dir=tmp_path)
    # Mock DNS reading so _container_ruleset returns the mock ruleset
    harness.mode._container_ruleset = lambda _c: harness.ruleset
    harness.runner.nft_via_nsenter.return_value = ""
    harness.ruleset.build_up.return_value = "table inet terok_shield {}"
    harness.ruleset.add_elements_dual.return_value = "add element ..."
    harness.ruleset.verify_up.return_value = []

    harness.mode.shield_up("test-ctr")
    harness.ruleset.add_elements_dual.assert_called_once_with([TEST_IP1, TEST_IP2])


@mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY)
def test_shield_constructs_real_collaborators(_find: mock.Mock, tmp_path: Path) -> None:
    """Shield(ShieldConfig(...)) wires the default real collaborators."""
    shield = Shield(ShieldConfig(state_dir=tmp_path))
    assert isinstance(shield.audit, AuditLogger)
    assert isinstance(shield.dns, DnsResolver)
    assert isinstance(shield.profiles, ProfileLoader)
    assert isinstance(shield.ruleset, RulesetBuilder)


@mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY)
def test_shield_audit_path_derived_from_state_dir(_find: mock.Mock, tmp_path: Path) -> None:
    """Shield's AuditLogger writes to state_dir/audit.jsonl."""
    shield = Shield(ShieldConfig(state_dir=tmp_path))
    assert shield.audit._audit_path == StateBundle(tmp_path).audit


@mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY)
def test_shield_resolve_refreshes_the_cache_without_rewriting_the_policy(
    _find: mock.Mock, tmp_path: Path
) -> None:
    """Shield.resolve() re-resolves the authored policy into resolved.ips and leaves t40 as written."""
    dns = mock.MagicMock()
    dns.resolve_and_cache.return_value = [TEST_IP1]
    bundle = StateBundle(tmp_path.resolve())
    bundle.ensure_dirs()
    bundle.dns_tier.write_text(f"{DnsTier.GETENT.value}\n")
    authored = f"+{TEST_DOMAIN}\n+{TEST_DOMAIN2}\n"
    bundle.write_tier("project_allow", authored)

    assert Shield(ShieldConfig(state_dir=tmp_path), dns=dns).resolve() == [TEST_IP1]

    assert bundle.tier_path("project_allow").read_text() == authored
    args = dns.resolve_and_cache.call_args.args
    assert args[0] == [TEST_DOMAIN, TEST_DOMAIN2]
    assert args[1] == bundle.resolved_cache


from terok_shield.state import StateBundle
