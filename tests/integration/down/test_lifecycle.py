# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Integration tests: full down/up lifecycle and edge cases.

Exercises every combination of state transitions a user might attempt,
verifying that the shield behaves predictably and safely at all times.
Each test checks both actual network behavior and state correctness.
"""

import os
from pathlib import Path

import pytest

from terok_shield import Shield, ShieldConfig, ShieldState
from tests.testnet import (
    ALLOWED_TARGET_HTTPS_PORT,
    ALLOWED_TARGET_IPS,
    BLOCKED_TARGET_DNS_PORT,
    BLOCKED_TARGET_HTTP,
    BLOCKED_TARGET_HTTPS_PORT,
    BLOCKED_TARGET_IP,
)

from ..conftest import (
    CTR_PREFIX,
    IMAGE,
    _podman_rm,
    hooks_unavailable,
    nft_missing,
    podman_missing,
)
from ..helpers import (
    assert_blocked,
    assert_connectable,
    assert_not_connectable,
    start_shielded_container,
)


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownBasicLifecycle:
    """Basic down/up cycle with traffic verification."""

    def test_up_down_up_cycle(self, shielded_container: str) -> None:
        """Full cycle: UP -> DOWN -> UP with traffic checks at each step."""
        shield = shielded_container.shield
        # Initial state: UP, traffic blocked
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

        # Shield down: traffic allowed
        shield.down(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.DOWN
        assert_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

        # Shield up: traffic blocked again
        shield.up(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

    def test_up_disengaged_up_cycle(self, shielded_container: str) -> None:
        """Full cycle with disengaged: UP -> DISENGAGED -> UP."""
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id, disengaged=True)
        assert shield.state(shielded_container) == ShieldState.DISENGAGED

        rules = shield.rules(shielded_container)
        assert "policy accept" in rules
        assert_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_DNS_PORT)

        shield.up(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownIdempotency:
    """Verify repeated operations are safe and idempotent."""

    def test_down_twice_stays_down(self, shielded_container: str) -> None:
        """Calling shield.down() twice does not break anything."""
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.DOWN

        shield.down(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.DOWN
        assert_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

    def test_up_twice_stays_up(self, shielded_container: str) -> None:
        """Calling shield.up() on an already-UP container is safe."""
        shield = shielded_container.shield
        assert shield.state(shielded_container) == ShieldState.UP

        shield.up(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

    def test_up_without_prior_down(self, shielded_container: str) -> None:
        """shield.up() on a freshly shielded container is a no-op."""
        shield = shielded_container.shield
        shield.up(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownPostureSwitch:
    """Verify switching between the accept postures (DOWN <-> DISENGAGED)."""

    def test_down_to_disengaged(self, shielded_container: str) -> None:
        """Switch from DOWN to DISENGAGED."""
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.DOWN

        shield.down(shielded_container, shielded_container.id, disengaged=True)
        assert shield.state(shielded_container) == ShieldState.DISENGAGED

        # Private-range rules should be gone
        rules = shield.rules(shielded_container)
        assert "TEROK_SHIELD_PRIVATE" not in rules

    def test_disengaged_to_down(self, shielded_container: str) -> None:
        """Switch from DISENGAGED back to DOWN."""
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id, disengaged=True)
        assert shield.state(shielded_container) == ShieldState.DISENGAGED

        shield.down(shielded_container, shielded_container.id)
        assert shield.state(shielded_container) == ShieldState.DOWN

        # Private-range rules should be restored
        rules = shield.rules(shielded_container)
        assert "TEROK_SHIELD_PRIVATE" in rules


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownWithAllowDeny:
    """Verify allow/deny interactions while the shield is down."""

    def test_allow_while_down_persists_via_overlay(self, shielded_container: str) -> None:
        """IPs added via allow while down survive shield.up() via the runtime overlay.

        allow_ip() records +ip in policy/live, and shield.up() reads
        it back via state.read_effective_ips(). The IP survives the
        transition even though the nft ruleset is atomically replaced.
        """
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id)

        # Add IP to allow set while down — persists to live.allowed
        shield.allow(shielded_container, BLOCKED_TARGET_IP)

        # Restore shield — the IP is re-added from live.allowed
        shield.up(shielded_container, shielded_container.id)

        # Verify the IP is still allowed
        assert_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

    def test_deny_while_down_blocks_traffic(self, shielded_container: str) -> None:
        """Deny is enforced even in the down posture — deny sets shadow the accept policy.

        The down ruleset retains the ``t20_security_deny_v4``/``t20_security_deny_v6`` sets so an
        operator-driven deny still drops matching traffic.  See PR #230.
        """
        shield = shielded_container.shield
        shield.down(shielded_container, shielded_container.id)

        shield.deny(shielded_container, BLOCKED_TARGET_IP)
        assert_not_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)


@pytest.mark.needs_podman
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@hooks_unavailable
@pytest.mark.needs_hooks
@pytest.mark.usefixtures("nft_in_netns")
class TestDownIPRestoration:
    """Verify cached IPs are restored when going back up."""

    def test_cached_ips_restored_on_shield_up(self, shield_env: Path, _pull_image: None) -> None:
        """Pre-resolved IPs from allowlist files are re-added on shield.up().

        Full lifecycle: pre_start (populates cache) -> run ->
        allow -> verify reachable -> down -> up -> verify still reachable.
        """
        name = f"{CTR_PREFIX}-down-cache-{os.getpid()}-{os.urandom(4).hex()}"
        sd = shield_env / "containers" / name
        shield = Shield(ShieldConfig(state_dir=sd))

        _podman_rm(name)

        try:
            extra_args = shield.pre_start(name)
            cid = start_shielded_container(name, extra_args, IMAGE)

            # Allow Cloudflare IPs and verify reachability
            for ip in ALLOWED_TARGET_IPS:
                shield.allow(name, ip)
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)

            # Seed these IPs into resolved.ips (simulating DNS resolution)
            StateBundle(sd).resolved_cache.write_text("\n".join(ALLOWED_TARGET_IPS) + "\n")

            # Go down (all traffic allowed regardless)
            shield.down(name, cid)
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)

            # Come back up — cached IPs should be restored
            shield.up(name, cid)
            assert shield.state(name) == ShieldState.UP
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)

        finally:
            _podman_rm(name)


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownAuditTrail:
    """Verify audit log events for down/up operations."""

    def test_down_up_audit_events(self, shielded_container: str, shield_env: Path) -> None:
        """shield.down and shield.up produce audit log entries."""
        sd = shield_env / "containers" / shielded_container
        shield = Shield(ShieldConfig(state_dir=sd))
        shield.down(shielded_container, shielded_container.id)
        shield.up(shielded_container, shielded_container.id)

        events = list(shield.tail_log())
        actions = [e["action"] for e in events]
        assert "shield_down" in actions
        assert "shield_up" in actions

        # shield_down must precede shield_up
        down_idx = actions.index("shield_down")
        up_idx = actions.index("shield_up")
        assert down_idx < up_idx

    def test_disengaged_logs_detail(self, shielded_container: str, shield_env: Path) -> None:
        """shield.down(disengaged=True) logs the disengaged detail."""
        sd = shield_env / "containers" / shielded_container
        shield = Shield(ShieldConfig(state_dir=sd))
        shield.down(shielded_container, shielded_container.id, disengaged=True)

        events = list(shield.tail_log())
        down_events = [e for e in events if e["action"] == "shield_down"]
        assert any(e.get("detail") == "disengaged=True" for e in down_events)


@pytest.mark.needs_podman
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@hooks_unavailable
@pytest.mark.needs_hooks
@pytest.mark.usefixtures("nft_in_netns")
class TestDownFullE2E:
    """End-to-end test exercising the full user journey.

    Simulates a realistic workflow: user starts a shielded container,
    discovers they need to find which domains to allowlist, drops the
    shield to discover traffic, then re-enables it.
    """

    def test_discovery_workflow(self, shield_env: Path, _pull_image: None) -> None:
        """Complete traffic-discovery workflow as the user would execute it.

        1. Start shielded container
        2. Allow known-good IPs, verify traffic works
        3. Down for discovery — all traffic flows
        4. Up — original IPs still work (from cache)
        5. Verify blocked target is blocked again
        6. Audit trail has the complete story
        """
        name = f"{CTR_PREFIX}-down-e2e-{os.getpid()}-{os.urandom(4).hex()}"
        sd = shield_env / "containers" / name
        shield = Shield(ShieldConfig(state_dir=sd))

        _podman_rm(name)

        try:
            extra_args = shield.pre_start(name)
            cid = start_shielded_container(name, extra_args, IMAGE)

            # Step 1: Default deny is in effect
            assert shield.state(name) == ShieldState.UP
            assert_blocked(name, BLOCKED_TARGET_HTTP)
            assert_not_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)

            # Step 2: Allow Cloudflare, write cache
            for ip in ALLOWED_TARGET_IPS:
                shield.allow(name, ip)
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)
            assert_blocked(name, BLOCKED_TARGET_HTTP)

            # Persist to profile.allowed for restoration
            StateBundle(sd).resolved_cache.write_text("\n".join(ALLOWED_TARGET_IPS) + "\n")

            # Step 3: Down for discovery
            shield.down(name, cid)
            assert shield.state(name) == ShieldState.DOWN
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)
            assert_connectable(name, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

            # Step 4: Disengage to also check RFC1918 destinations
            shield.down(name, cid, disengaged=True)
            assert shield.state(name) == ShieldState.DISENGAGED
            assert_connectable(name, BLOCKED_TARGET_IP, BLOCKED_TARGET_DNS_PORT)

            # Step 5: Back to the protected DOWN posture
            shield.down(name, cid)
            assert shield.state(name) == ShieldState.DOWN
            assert_connectable(name, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

            # Step 6: Restore the shield
            shield.up(name, cid)
            assert shield.state(name) == ShieldState.UP

            # Cached IPs should be restored
            assert_connectable(name, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)
            # Blocked target should be blocked again
            assert_blocked(name, BLOCKED_TARGET_HTTP)

            # Step 7: Verify audit trail tells the whole story
            events = list(shield.tail_log())
            actions = [e["action"] for e in events]
            assert "setup" in actions
            assert "allowed" in actions
            assert "shield_down" in actions
            assert "shield_up" in actions

            # shield_down events come after allow, shield_up is last
            first_allowed = actions.index("allowed")
            first_down = actions.index("shield_down")
            last_up = len(actions) - 1 - actions[::-1].index("shield_up")
            assert first_allowed < first_down < last_up

        finally:
            _podman_rm(name)

    def test_rapid_toggle(self, shielded_container: str) -> None:
        """Rapidly toggling down/up doesn't break the container.

        Users might accidentally run down twice, or script rapid toggles.
        The shield must remain consistent throughout.
        """
        shield = shielded_container.shield
        # Rapid toggles
        shield.down(shielded_container, shielded_container.id)
        shield.up(shielded_container, shielded_container.id)
        shield.down(shielded_container, shielded_container.id)
        shield.down(shielded_container, shielded_container.id, disengaged=True)
        shield.up(shielded_container, shielded_container.id)
        shield.up(shielded_container, shielded_container.id)

        # Final state must be UP and enforcing
        assert shield.state(shielded_container) == ShieldState.UP
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

        # Ruleset must be valid
        rules = shield.rules(shielded_container)
        assert "policy drop" in rules
        assert "terok_shield" in rules

    def test_allow_before_and_after_down(self, shielded_container: str) -> None:
        """IPs allowed before going down survive the down/up cycle via the runtime overlay.

        allow_ip() records +ip in policy/live, and shield_up() reads
        it back via state.read_effective_ips(), so they survive the
        down/up cycle without needing to re-allow.
        """
        shield = shielded_container.shield
        # Allow before going down — persists to live.allowed
        for ip in ALLOWED_TARGET_IPS:
            shield.allow(shielded_container, ip)
        assert_connectable(
            shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
        )

        # Down/up cycle
        shield.down(shielded_container, shielded_container.id)
        shield.up(shielded_container, shielded_container.id)

        # IPs survive because live.allowed is read back by shield_up()
        assert_connectable(
            shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
        )


from terok_shield.state import StateBundle
