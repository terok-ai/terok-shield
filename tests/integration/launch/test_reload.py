# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Integration test: a policy reloaded into a container that keeps running.

``Shield.reload`` gives a running container the policy its next restart
would give it, in the posture it holds.
"""

from pathlib import Path
from unittest import mock

import pytest

from terok_shield import Shield, ShieldConfig, ShieldState
from terok_shield.hooks.mode import HookMode
from tests.testnet import ALLOWED_TARGET_DNS_PORT, ALLOWED_TARGET_HTTPS_PORT, ALLOWED_TARGET_IPS

from ..conftest import ShieldedContainer, nft_missing, podman_missing
from ..helpers import assert_connectable, assert_not_connectable


def _shield_of(container: str, state_root: Path) -> Shield:
    """The shield over the bundle the ``shielded_container`` fixture launched *container* from."""
    return Shield(ShieldConfig(state_dir=state_root / "containers" / container))


@pytest.mark.needs_podman
@pytest.mark.needs_hooks
@pytest.mark.needs_internet
@podman_missing
@nft_missing
@pytest.mark.usefixtures("nft_in_netns")
class TestReload:
    """A reload applies the caller's current policy without a restart."""

    def test_reload_opens_a_port_pin_and_a_second_reload_closes_it(
        self, shielded_container: ShieldedContainer, shield_env: Path
    ) -> None:
        """An allow added to the policy reaches the running container; a removed one leaves it."""
        shield = _shield_of(shielded_container, shield_env)
        ip = ALLOWED_TARGET_IPS[0]
        assert_not_connectable(shielded_container, ip, port=ALLOWED_TARGET_HTTPS_PORT)

        held = shield.reload(
            shielded_container, project_allow=(f"{ip}:{ALLOWED_TARGET_HTTPS_PORT}",)
        )

        assert held is ShieldState.UP
        assert_connectable(shielded_container, ip, port=ALLOWED_TARGET_HTTPS_PORT)
        assert_not_connectable(shielded_container, ip, port=ALLOWED_TARGET_DNS_PORT)

        assert shield.reload(shielded_container) is ShieldState.UP
        assert_not_connectable(shielded_container, ip, port=ALLOWED_TARGET_HTTPS_PORT)

    def test_reload_keeps_the_down_posture(
        self, shielded_container: ShieldedContainer, shield_env: Path
    ) -> None:
        """A container that was down stays down: the reload rebuilds the table it had."""
        shield = _shield_of(shielded_container, shield_env)
        shield.down(shielded_container, shielded_container.id)

        held = shield.reload(shielded_container, project_allow=(ALLOWED_TARGET_IPS[0],))

        assert held is ShieldState.DOWN
        assert shield.state(shielded_container) is ShieldState.DOWN

    def test_a_quarantine_that_lands_during_a_reload_holds(
        self, shielded_container: ShieldedContainer, shield_env: Path
    ) -> None:
        """A quarantine takes no lock, so it can land after the reload read the posture.

        Here it lands right before the rebuild.  nft must refuse the rebuild
        as a whole on the quarantined table, and the reload must return the
        quarantine it left in place.
        """
        shield = _shield_of(shielded_container, shield_env)
        ip = ALLOWED_TARGET_IPS[0]
        rebuild = HookMode.shield_up

        def _quarantined_first(mode: HookMode, container: str, **kwargs: bool) -> None:
            mode.shield_quarantine(container)
            rebuild(mode, container, **kwargs)

        with mock.patch.object(HookMode, "shield_up", _quarantined_first):
            held = shield.reload(
                shielded_container, project_allow=(f"{ip}:{ALLOWED_TARGET_HTTPS_PORT}",)
            )

        assert held is ShieldState.QUARANTINE
        assert shield.state(shielded_container) is ShieldState.QUARANTINE
        assert_not_connectable(shielded_container, ip, port=ALLOWED_TARGET_HTTPS_PORT)
