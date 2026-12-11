# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Integration test: shield persistence across container stop/start.

Verifies that the OCI hook fires on both ``podman run`` and
``podman start`` (restart), keeping the shield active across the
full container lifecycle.  Requires global hooks installed via
``terok-shield setup`` (per-container ``--hooks-dir`` does not
persist across stop/start — see #121, #122).
"""

import os
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from terok_shield import DnsTier, Shield, ShieldConfig, ShieldState
from terok_shield.nft.constants import NFT_TABLE_NAME, SET_PINNED_PORT_ALLOW
from terok_shield.state import StateBundle
from tests.testnet import LAN_DOMAIN, LAN_HOST, PINNED_PORT, RFC1918_HOST

from ..conftest import CTR_PREFIX, IMAGE, _podman_rm, hooks_unavailable, nft_missing, podman_missing
from ..helpers import start_shielded_container


def _container_running(name: str) -> bool:
    """Return True if a container is running."""
    r = subprocess.run(
        ["podman", "inspect", "--format", "{{.State.Running}}", name],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return r.returncode == 0 and r.stdout.strip() == "true"


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@podman_missing
@nft_missing
@hooks_unavailable
@pytest.mark.usefixtures("nft_in_netns")
class TestRestartPersistence:
    """Shield must survive a container stop + start cycle.

    The OCI ``createRuntime`` hook must fire on every container start,
    including ``podman start`` of a previously-stopped container.
    This requires global hooks — per-container ``--hooks-dir`` is lost
    on restart (#121, #122).
    """

    def test_shield_lifecycle_with_restart(self, shield_env: Path, _pull_image: None) -> None:
        """Start → verify shield → stop → restart → verify shield again."""
        name = f"{CTR_PREFIX}-restart-{os.getpid()}-{os.urandom(4).hex()}"
        sd = shield_env / "containers" / name
        cfg = ShieldConfig(state_dir=sd)
        shield = Shield(cfg)

        _podman_rm(name)

        try:
            # ── Phase 1: initial start ─────────────────────────
            extra_args = shield.pre_start(name)
            start_shielded_container(name, extra_args, IMAGE)

            assert _container_running(name), "Container should be running after initial start"

            assert shield.state(name) == ShieldState.UP, "Shield should be UP after initial start"

            rules = shield.rules(name)
            assert "terok_shield" in rules, "Expected terok_shield table in ruleset"
            assert "policy drop" in rules, "Expected deny-all policy in output chain"
            assert "t40_project_allow_v4" in rules, "Expected t40_project_allow_v4 set in ruleset"

            # ── Phase 2: stop ──────────────────────────────────
            subprocess.run(
                ["podman", "stop", "-t", "3", name],
                check=True,
                capture_output=True,
                timeout=30,
            )

            assert not _container_running(name), "Container should be stopped"

            # ── Phase 3: restart ───────────────────────────────
            subprocess.run(
                ["podman", "start", name],
                check=True,
                capture_output=True,
                timeout=30,
            )

            assert _container_running(name), "Container should be running after restart"

            # Shield must still be active — the global hook fired on restart
            assert shield.state(name) == ShieldState.UP, (
                "Shield should be UP after restart (fail-close guarantee). "
                "If OFFLINE, the OCI hook did not fire on podman start — "
                "the container is running without firewall protection."
            )

            rules_after = shield.rules(name)
            assert "terok_shield" in rules_after, (
                "Expected terok_shield table in ruleset after restart"
            )
            assert "policy drop" in rules_after, "Expected deny-all policy after restart"

        finally:
            _podman_rm(name)

    @pytest.mark.parametrize("tier", [DnsTier.LOOKUP, DnsTier.GETENT])
    def test_denied_name_stays_unpinned_across_restart_and_rotation(
        self, shield_env: Path, monkeypatch: pytest.MonkeyPatch, tier: DnsTier
    ) -> None:
        """Without dnsmasq, the deny takes the pin out of both the running and replayed rulesets.

        A reload sees the name at a new address. Only lifting the deny returns its port pin.
        """
        name = f"{CTR_PREFIX}-{tier.value}-{os.getpid()}"
        sd = shield_env / "containers" / name
        shield = Shield(ShieldConfig(state_dir=sd))
        project = (f"{LAN_DOMAIN}:{PINNED_PORT}",)
        lookup = tier is DnsTier.LOOKUP
        answer = mock.Mock(return_value=[LAN_HOST])
        monkeypatch.setattr(shield.runner, "has", lambda tool: lookup and tool == "dig")
        monkeypatch.setattr(shield.runner, "lookup_all" if lookup else "getent_hosts", answer)

        def pinned_ports() -> str:
            """The running pinned port set, even after a restart changes the container's PID."""
            return shield.runner.nft_via_nsenter(
                name, "list", "set", "inet", NFT_TABLE_NAME, f"{SET_PINNED_PORT_ALLOW}_v4"
            )

        _podman_rm(name)
        try:
            args = shield.pre_start(name, project_allow=project)
            assert StateBundle(sd).read_dns_tier() is tier
            start_shielded_container(name, args, IMAGE)
            assert LAN_HOST in pinned_ports()

            assert shield.deny(name, LAN_DOMAIN) == [LAN_HOST]
            assert LAN_HOST not in pinned_ports()
            subprocess.run(
                ["podman", "restart", "-t", "0", name], check=True, capture_output=True, timeout=30
            )
            assert LAN_HOST not in pinned_ports()

            answer.return_value = [RFC1918_HOST]
            assert shield.reload(name, project_allow=project) is ShieldState.UP
            assert RFC1918_HOST not in pinned_ports()
            assert shield.allow(name, LAN_DOMAIN).lifted
            assert RFC1918_HOST in pinned_ports()
        finally:
            _podman_rm(name)
