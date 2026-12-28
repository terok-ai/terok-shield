# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Integration tests: allow/deny traffic behavior."""

import subprocess
import tempfile
from pathlib import Path

import pytest

from terok_shield import PrivateRangeRefusal, Shield, ShieldConfig
from terok_shield.nft.rules import RulesetBuilder, add_elements, add_pinned_elements_dual
from tests.testnet import (
    ALLOWED_TARGET_DNS_PORT,
    ALLOWED_TARGET_HTTP,
    ALLOWED_TARGET_HTTPS,
    ALLOWED_TARGET_HTTPS_PORT,
    ALLOWED_TARGET_IPS,
    BLOCKED_TARGET_HTTP,
    RFC1918_CIDR_10,
    RFC1918_HOST,
)

from ..conftest import nft_missing, nsenter_nft, podman_missing
from ..helpers import (
    assert_connectable,
    assert_not_connectable,
    is_reachable,
    wget as _wget,
)


def _deny_set_v4(container: str) -> str:
    """The IPv4 deny set as *container*'s running ruleset lists it."""
    pid = subprocess.run(
        ["podman", "inspect", "--format", "{{.State.Pid}}", container],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout.strip()
    listed = nsenter_nft(pid, "list", "set", "inet", "terok_shield", "t20_security_deny_v4")
    assert listed.returncode == 0, f"listing the deny set failed: {listed.stderr}"
    return listed.stdout


# -- Low-level nft allow behavior -----------------------------


@pytest.mark.needs_podman
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestFirewallAllowing:
    """Verify that IPs added to the allow set can be reached."""

    def test_allowed_ip_reachable_http(self, container: str, container_pid: str) -> None:
        """HTTP traffic to an allowed IP is permitted."""
        r = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert r.returncode == 0, f"Ruleset apply failed: {r.stderr}"
        r = nsenter_nft(
            container_pid, stdin=add_elements("t40_project_allow_v4", ALLOWED_TARGET_IPS)
        )
        assert r.returncode == 0, f"Add elements failed: {r.stderr}"

        post = _wget(container, ALLOWED_TARGET_HTTP, timeout=10)
        assert is_reachable(post), f"Allowed IP should be reachable via HTTP: {post.stderr}"

    def test_allowed_ip_reachable_https(self, container: str, container_pid: str) -> None:
        """HTTPS traffic to an allowed IP is permitted."""
        r = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert r.returncode == 0, f"Ruleset apply failed: {r.stderr}"
        r = nsenter_nft(
            container_pid, stdin=add_elements("t40_project_allow_v4", ALLOWED_TARGET_IPS)
        )
        assert r.returncode == 0, f"Add elements failed: {r.stderr}"

        post = _wget(container, ALLOWED_TARGET_HTTPS, timeout=10)
        assert is_reachable(post), f"Allowed IP should be reachable via HTTPS: {post.stderr}"

    def test_non_allowed_ip_still_blocked(self, container: str, container_pid: str) -> None:
        """IPs not in the allow set remain blocked after adding others."""
        r = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert r.returncode == 0, f"Ruleset apply failed: {r.stderr}"
        r = nsenter_nft(
            container_pid, stdin=add_elements("t40_project_allow_v4", ALLOWED_TARGET_IPS)
        )
        assert r.returncode == 0, f"Add elements failed: {r.stderr}"

        blocked = _wget(container, BLOCKED_TARGET_HTTP, timeout=10)
        assert blocked.returncode != 0, "Non-allowed IP should be blocked"

    def test_allow_then_block_different_targets(self, container: str, container_pid: str) -> None:
        """One IP allowed, another blocked — in the same container."""
        r = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert r.returncode == 0, f"Ruleset apply failed: {r.stderr}"
        r = nsenter_nft(
            container_pid, stdin=add_elements("t40_project_allow_v4", ALLOWED_TARGET_IPS)
        )
        assert r.returncode == 0, f"Add elements failed: {r.stderr}"

        assert_connectable(container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT)
        blocked = _wget(container, BLOCKED_TARGET_HTTP, timeout=10)
        assert blocked.returncode != 0, "Non-allowed IP should be rejected"


# -- RFC1918 whitelist behavior -------------------------------


@pytest.mark.needs_podman
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestRFC1918Allow:
    """Verify the two ways an RFC1918 host is carved out of the private-range reject.

    The private-range (RFC1918) reject lives at t20, *above* the t40
    project-allow set — so an element of that set never opens a private
    host: the t20 reject fires first.  The t10 override tier sits above
    t20, and the pinned allow sits between the deny set and the
    private-range reject: both reach one.
    """

    def test_rfc1918_reachable_via_override(self, container: str, container_pid: str) -> None:
        """An RFC1918 host in the override set precedes (and so bypasses) the RFC1918 reject."""
        from terok_shield.nft.constants import PRIVATE_RANGES

        applied = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert applied.returncode == 0, f"Ruleset apply failed: {applied.stderr}"
        added = nsenter_nft(container_pid, stdin=add_elements("t10_override_v4", [RFC1918_HOST]))
        assert added.returncode == 0, f"Add elements failed: {added.stderr}"

        # Structural: the override set evaluates before the RFC1918 reject
        listed = nsenter_nft(container_pid, "list", "ruleset")
        assert listed.returncode == 0, listed.stderr
        output = listed.stdout
        override_pos = output.find("@t10_override_v4")
        rfc_pos = output.find(PRIVATE_RANGES[0])
        assert override_pos != -1, "t10_override_v4 set must be present"
        assert rfc_pos != -1, "RFC1918 reject rules must be present"
        assert override_pos < rfc_pos, "Override set must precede RFC1918 reject rules"

    def test_rfc1918_host_is_pinned_above_the_private_reject(
        self, container: str, container_pid: str
    ) -> None:
        """A pinned RFC1918 host follows the deny set and precedes the RFC1918 reject."""
        from terok_shield.nft.constants import PRIVATE_RANGES

        applied = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert applied.returncode == 0, f"Ruleset apply failed: {applied.stderr}"
        added = nsenter_nft(container_pid, stdin=add_pinned_elements_dual([(RFC1918_HOST, None)]))
        assert added.returncode == 0, f"Add elements failed: {added.stderr}"

        # Structural: deny set, then the pinned allow, then the RFC1918 reject
        listed = nsenter_nft(container_pid, "list", "ruleset")
        assert listed.returncode == 0, listed.stderr
        output = listed.stdout
        deny_pos = output.find("@t20_security_deny_v4")
        pinned_pos = output.find("@pinned_allow_v4")
        rfc_pos = output.find(PRIVATE_RANGES[0])
        assert deny_pos != -1, "t20_security_deny_v4 set must be referenced"
        assert pinned_pos != -1, "pinned_allow_v4 set must be referenced"
        assert rfc_pos != -1, "RFC1918 reject rules must be present"
        assert deny_pos < pinned_pos < rfc_pos, (
            "Pinned allow must sit between the deny set and the RFC1918 reject rules"
        )
        assert RFC1918_HOST in output, "The pinned host must be an element of its set"


# -- Pinned host:port behavior --------------------------------


@pytest.mark.needs_podman
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestPinnedPort:
    """Verify a pinned ``host:port`` opens that port and leaves the rest of the host closed."""

    def test_port_pin_opens_its_port_and_not_its_host(
        self, container: str, container_pid: str
    ) -> None:
        """One port of a host is reachable; another port of the same host is refused."""
        ip = ALLOWED_TARGET_IPS[0]
        # Pre-firewall: both ports answer, so the refusal below is the shield's.
        assert_connectable(container, ip, port=ALLOWED_TARGET_HTTPS_PORT)
        assert_connectable(container, ip, port=ALLOWED_TARGET_DNS_PORT)

        applied = nsenter_nft(container_pid, stdin=RulesetBuilder().build_up())
        assert applied.returncode == 0, f"Ruleset apply failed: {applied.stderr}"
        added = nsenter_nft(
            container_pid, stdin=add_pinned_elements_dual([(ip, ALLOWED_TARGET_HTTPS_PORT)])
        )
        assert added.returncode == 0, f"Add elements failed: {added.stderr}"

        assert_connectable(container, ip, port=ALLOWED_TARGET_HTTPS_PORT)
        assert_not_connectable(container, ip, port=ALLOWED_TARGET_DNS_PORT)


# -- Public API allow/deny ------------------------------------


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestAllowDenyAPI:
    """Verify Shield.allow/Shield.deny via the public API."""

    def test_shield_allow_ip(self, shielded_container: str) -> None:
        """``Shield.allow()`` with an IP makes it reachable."""
        with tempfile.TemporaryDirectory() as tmp:
            shield = Shield(ShieldConfig(state_dir=Path(tmp)))
            allowed = shield.allow(shielded_container, ALLOWED_TARGET_IPS[0])
            assert allowed.live
            assert ALLOWED_TARGET_IPS[0] in allowed.ips

            assert_connectable(
                shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
            )

    def test_shield_allow_deny_cycle(self, shielded_container: str) -> None:
        """``Shield.allow()`` then ``Shield.deny()`` blocks IP again."""
        with tempfile.TemporaryDirectory() as tmp:
            shield = Shield(ShieldConfig(state_dir=Path(tmp)))
            for ip in ALLOWED_TARGET_IPS:
                shield.allow(shielded_container, ip)
            assert_connectable(
                shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
            )

            for ip in ALLOWED_TARGET_IPS:
                shield.deny(shielded_container, ip)
            assert_not_connectable(
                shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
            )

    def test_shield_allow_lifts_the_operators_deny_of_a_private_host(
        self, shielded_container: str, shield_env: Path
    ) -> None:
        """``Shield.allow()`` takes back the operator's own deny of a private host, and grants nothing.

        On the bundle the container was launched from, so the lift writes the
        files that a start replays as it does in service.
        """
        shield = Shield(ShieldConfig(state_dir=shield_env / "containers" / shielded_container))
        shield.deny(shielded_container, RFC1918_HOST)
        assert RFC1918_HOST in _deny_set_v4(shielded_container)

        lifted = shield.allow(shielded_container, RFC1918_HOST)

        assert (lifted.lifted, lifted.live, lifted.ips) == (True, True, ())
        assert RFC1918_HOST not in _deny_set_v4(shielded_container)
        with pytest.raises(PrivateRangeRefusal):
            shield.allow(shielded_container, RFC1918_HOST)

    def test_shield_deny_of_a_range_takes_in_an_address_denied_before(
        self, shielded_container: str, shield_env: Path
    ) -> None:
        """nft holds no overlapping elements: the running set and a rebuild take the range alone."""
        shield = Shield(ShieldConfig(state_dir=shield_env / "containers" / shielded_container))
        shield.deny(shielded_container, RFC1918_HOST)
        shield.deny(shielded_container, RFC1918_CIDR_10)
        assert RFC1918_CIDR_10 in _deny_set_v4(shielded_container)

        shield.up(shielded_container, shielded_container.id)
        assert RFC1918_CIDR_10 in _deny_set_v4(shielded_container)

        shield.allow(shielded_container, RFC1918_CIDR_10)
        denied = _deny_set_v4(shielded_container)
        assert RFC1918_HOST in denied
        assert RFC1918_CIDR_10 not in denied

    def test_shield_allow_of_a_range_takes_in_an_address_allowed_before(
        self, shielded_container: str, shield_env: Path
    ) -> None:
        """nft takes no range over an address its set holds: the allow seeds the whole set again."""
        shield = Shield(ShieldConfig(state_dir=shield_env / "containers" / shielded_container))
        shield.allow(shielded_container, ALLOWED_TARGET_IPS[0])
        shield.deny(shielded_container, ALLOWED_TARGET_IPS[0])

        shield.allow(shielded_container, f"{ALLOWED_TARGET_IPS[0]}/24")
        assert ALLOWED_TARGET_IPS[0] in _deny_set_v4(shielded_container)

        shield.allow(shielded_container, ALLOWED_TARGET_IPS[0])
        assert ALLOWED_TARGET_IPS[0] not in _deny_set_v4(shielded_container)
        assert_connectable(
            shielded_container, ALLOWED_TARGET_IPS[0], port=ALLOWED_TARGET_HTTPS_PORT
        )
