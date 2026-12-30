# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Integration tests: CLI down/up/rules/preview commands with real containers."""

import pytest

from terok_shield import ShieldState
from terok_shield.cli.main import main
from terok_shield.nft.constants import DOWN_LOG_PREFIX
from tests.testnet import BLOCKED_TARGET_HTTP, BLOCKED_TARGET_HTTPS_PORT, BLOCKED_TARGET_IP

from ..conftest import nft_missing, podman_missing
from ..helpers import assert_blocked, assert_connectable


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestDownCLI:
    """End-to-end CLI down/up tests with a real shielded container."""

    def test_cli_down(self, shielded_container: str, capsys: pytest.CaptureFixture) -> None:
        """``main(["down", container])`` switches to the DOWN posture."""
        main(["down", shielded_container, "--container-id", shielded_container.id])
        captured = capsys.readouterr()
        assert "Shield down" in captured.out
        assert shielded_container.shield.state(shielded_container) == ShieldState.DOWN

    def test_cli_disengaged(self, shielded_container: str, capsys: pytest.CaptureFixture) -> None:
        """``main(["down", container, "--disengage"])`` switches to DISENGAGED."""
        main(["down", shielded_container, "--disengage", "--container-id", shielded_container.id])
        captured = capsys.readouterr()
        assert "disengaged" in captured.out
        assert shielded_container.shield.state(shielded_container) == ShieldState.DISENGAGED

    def test_cli_up(self, shielded_container: str, capsys: pytest.CaptureFixture) -> None:
        """``main(["up", container])`` restores deny-all mode."""
        main(["down", shielded_container, "--container-id", shielded_container.id])
        assert shielded_container.shield.state(shielded_container) == ShieldState.DOWN

        main(["up", shielded_container, "--container-id", shielded_container.id])
        captured = capsys.readouterr()
        assert "Shield up" in captured.out
        assert shielded_container.shield.state(shielded_container) == ShieldState.UP

    def test_cli_down_then_traffic(self, shielded_container: str) -> None:
        """CLI down enables traffic; CLI up blocks it again."""
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

        main(["down", shielded_container, "--container-id", shielded_container.id])
        assert_connectable(shielded_container, BLOCKED_TARGET_IP, BLOCKED_TARGET_HTTPS_PORT)

        main(["up", shielded_container, "--container-id", shielded_container.id])
        assert_blocked(shielded_container, BLOCKED_TARGET_HTTP)

    def test_cli_rules_shows_state(
        self, shielded_container: str, capsys: pytest.CaptureFixture
    ) -> None:
        """``main(["rules", container])`` shows state in output."""
        main(["rules", shielded_container])
        captured = capsys.readouterr()
        assert "State: up" in captured.out

        main(["down", shielded_container, "--container-id", shielded_container.id])
        capsys.readouterr()  # Clear buffer

        main(["rules", shielded_container])
        captured = capsys.readouterr()
        assert "State: down" in captured.out


@pytest.mark.needs_host_features
@pytest.mark.usefixtures("shield_env")
class TestDownPreviewCLI:
    """Verify ``terok-shield preview --down`` without a running container."""

    def test_preview_down(self, capsys: pytest.CaptureFixture) -> None:
        """``preview --down`` shows the down ruleset with accept policy."""
        main(["preview", "--down"])
        captured = capsys.readouterr()
        assert "policy accept" in captured.out
        assert DOWN_LOG_PREFIX in captured.out

    def test_preview_disengaged(self, capsys: pytest.CaptureFixture) -> None:
        """``preview --down --disengage`` omits private-range rules."""
        main(["preview", "--down", "--disengage"])
        captured = capsys.readouterr()
        assert "policy accept" in captured.out
        assert "TEROK_SHIELD_PRIVATE" not in captured.out

    def test_preview_disengage_without_down_fails(self, capsys: pytest.CaptureFixture) -> None:
        """``preview --disengage`` without ``--down`` exits with error."""
        with pytest.raises(SystemExit) as exc_info:
            main(["preview", "--disengage"])
        assert exc_info.value.code == 1
