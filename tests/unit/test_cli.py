# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the CLI entry point."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from terok_shield import (
    AllowResult,
    ExecError,
    OverrideRevocation,
    PrivateRangeRefusal,
    SecurityTierRefusal,
    ShieldReading,
    ShieldState,
)
from terok_shield.cli.main import (
    _auto_detect_mode,
    _build_config,
    _build_parser,
    _find_podman,
    _load_config_file,
    _resolve_config_root,
    _resolve_state_root,
    main,
)
from terok_shield.config import DnsTier, ShieldMode
from terok_shield.config_file import ShieldFileConfig
from terok_shield.run import NftNotFoundError
from terok_shield.state import StateBundle

from ..testfs import (
    AUDIT_FILENAME,
    BIN_DIR_NAME,
    CONTAINERS_DIR_NAME,
    FAKE_CONFIG_DIR,
    FAKE_STATE_DIR,
    FAKE_STATE_DIR_STR,
    FAKE_XDG_CONFIG_HOME,
    FAKE_XDG_STATE_HOME,
    FORBIDDEN_TRAVERSAL,
    NFT_BINARY,
    NONEXISTENT_DIR,
    PODMAN_BINARY,
    STATE_DIR_WITH_SPACES,
    VOLUME_MOUNT_DATA,
    VOLUME_MOUNT_HOST,
)
from ..testnet import (
    IPV6_CLOUDFLARE,
    LAN_HOST,
    TEST_DOMAIN,
    TEST_IP1,
    TEST_NET1,
    TEST_NET1_HOST,
    VAULT_HOST,
)
from .helpers import write_jsonl

_CONTAINER = "test"
_CONTAINER_ID = "deadbeefcafe1234"
_RUNNING_PID = "4242"
_IMAGE = "alpine:latest"

_CLEARANCE_STDERR_CAP = 512
"""How many bytes of this CLI's stderr the clearance verdict helper forwards to a popup."""


@dataclass
class CliDispatchHarness:
    """Patched CLI collaborators for commands that construct a Shield."""

    build_config: mock.MagicMock
    shield_cls: mock.MagicMock

    @property
    def shield(self) -> mock.MagicMock:
        """Return the Shield instance that main() will use."""
        return self.shield_cls.return_value


@dataclass
class CliRunHarness(CliDispatchHarness):
    """Patched CLI collaborators for the ``run`` subcommand."""

    execv: mock.MagicMock


@pytest.fixture
def parser() -> argparse.ArgumentParser:
    """Return a fresh CLI parser."""
    return _build_parser()


@pytest.fixture
def cli_dispatch() -> Iterator[CliDispatchHarness]:
    """Patch CLI config construction and Shield wiring."""
    with (
        mock.patch("terok_shield.cli.main._build_config") as build_config,
        mock.patch("terok_shield.cli.main.Shield") as shield_cls,
    ):
        shield_cls.return_value.inspect.return_value = ShieldReading(state=ShieldState.UP)
        yield CliDispatchHarness(build_config=build_config, shield_cls=shield_cls)


@pytest.fixture
def cli_run() -> Iterator[CliRunHarness]:
    """Patch CLI collaborators plus ``os.execv`` for ``run`` tests."""
    with (
        mock.patch("terok_shield.cli.main._build_config") as build_config,
        mock.patch("terok_shield.cli.main.Shield") as shield_cls,
        mock.patch("terok_shield.cli.main._find_podman", return_value=PODMAN_BINARY),
        mock.patch("os.execv") as execv,
    ):
        yield CliRunHarness(build_config=build_config, shield_cls=shield_cls, execv=execv)


def _write_audit_entries(state_root: Path, container: str, entries: list[dict[str, str]]) -> Path:
    """Write JSONL audit entries for a specific container."""
    return write_jsonl(state_root / CONTAINERS_DIR_NAME / container / AUDIT_FILENAME, entries)


def _set_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cleared_keys: tuple[str, ...],
    env: dict[str, str],
) -> None:
    """Clear selected environment keys, then apply test overrides."""
    for key in cleared_keys:
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def force_hook_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force CLI config building to use hook mode without autodetection."""
    monkeypatch.setattr("terok_shield.cli.main._auto_detect_mode", lambda: ShieldMode.HOOK)


@pytest.mark.parametrize(
    ("args", "command"),
    [
        pytest.param(["status"], "status", id="status"),
        pytest.param(["rules", _CONTAINER], "rules", id="rules"),
        pytest.param(["logs"], "logs", id="logs"),
        pytest.param(["down", _CONTAINER, "--container-id", _CONTAINER_ID], "down", id="down"),
        pytest.param(["up", _CONTAINER, "--container-id", _CONTAINER_ID], "up", id="up"),
        pytest.param(["preview"], "preview", id="preview"),
        pytest.param(["profiles"], "profiles", id="profiles"),
    ],
)
def test_parser_recognizes_subcommands(
    parser: argparse.ArgumentParser,
    args: list[str],
    command: str,
) -> None:
    """The parser accepts each registered subcommand."""
    assert parser.parse_args(args).command == command


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("prepare", id="prepare"),
        pytest.param("run", id="run"),
        pytest.param("resolve", id="resolve"),
        pytest.param("down", id="down"),
        pytest.param("up", id="up"),
    ],
)
def test_parser_requires_container(parser: argparse.ArgumentParser, command: str) -> None:
    """Container-oriented subcommands reject missing container arguments."""
    with pytest.raises(SystemExit):
        parser.parse_args([command])


@pytest.mark.parametrize(
    "command", [pytest.param("allow", id="allow"), pytest.param("deny", id="deny")]
)
def test_parser_requires_container_and_target(
    parser: argparse.ArgumentParser,
    command: str,
) -> None:
    """allow/deny require both the container and the target argument."""
    with pytest.raises(SystemExit):
        parser.parse_args([command])


def test_prepare_parser_supports_profiles(parser: argparse.ArgumentParser) -> None:
    """prepare accepts a positional container plus comma-separated profile overrides.

    Regression for #606 — argparse's greedy ``nargs="+"`` used to
    silently slurp the following positional, so
    ``--profiles base extra mycontainer`` parsed as
    ``profiles=["base","extra","mycontainer"]`` and
    ``container=missing``.  The fix switches to a single comma-separated
    value (matches podman's ``--cap-add=A,B`` convention) and a small
    ``_csv_list`` splitter so the parsed shape stays ``list[str]`` for
    downstream consumers.
    """
    parsed = parser.parse_args(["prepare", "my-ctr", "--profiles", "base,extra"])
    assert parsed.command == "prepare"
    assert parsed.container == "my-ctr"
    assert parsed.profiles == ["base", "extra"]


def test_run_parser_supports_profiles(parser: argparse.ArgumentParser) -> None:
    """run accepts a positional container plus comma-separated profile overrides."""
    parsed = parser.parse_args(["run", "my-ctr", "--profiles", "base"])
    assert parsed.command == "run"
    assert parsed.container == "my-ctr"
    assert parsed.profiles == ["base"]


def test_profiles_flag_does_not_eat_following_positional(
    parser: argparse.ArgumentParser,
) -> None:
    """#606: ``--profiles foo my-ctr`` no longer hijacks the container positional.

    Under the old ``nargs="+"`` this parsed ``profiles=["foo","my-ctr"]``
    and errored "the following arguments are required: container".
    Under the comma-separated contract, ``foo`` is the entire profile
    list and ``my-ctr`` lands on ``container`` as intended.
    """
    parsed = parser.parse_args(["prepare", "--profiles", "foo", "my-ctr"])
    assert parsed.profiles == ["foo"]
    assert parsed.container == "my-ctr"


def test_logs_parser_supports_optional_container_and_count(parser: argparse.ArgumentParser) -> None:
    """logs accepts optional filtering and count flags."""
    default_args = parser.parse_args(["logs"])
    filtered_args = parser.parse_args(["logs", "--container", _CONTAINER, "-n", "10"])
    assert default_args.container is None
    assert default_args.n == 50
    assert filtered_args.container == _CONTAINER
    assert filtered_args.n == 10


def test_down_parser_supports_disengaged(parser: argparse.ArgumentParser) -> None:
    """down defaults to disengaged=False and flips with --disengage."""
    base = ["down", "ctr", "--container-id", _CONTAINER_ID]
    assert not parser.parse_args(base).disengaged
    assert parser.parse_args([*base, "--disengage"]).disengaged


@pytest.mark.parametrize(
    "verb",
    [pytest.param("up", id="up"), pytest.param("down", id="down")],
)
def test_emit_verbs_require_container_id(parser: argparse.ArgumentParser, verb: str) -> None:
    """The hub-emitting verbs reject argv without ``--container-id``.

    The shield CLI has no host-wide fallback hub socket; every emit
    needs the routing key supplied by the caller.  Argparse enforces
    this via ``required=True`` on the ``--container-id`` option.
    """
    with pytest.raises(SystemExit):
        parser.parse_args([verb, "ctr"])


def test_container_id_parses_as_attribute(parser: argparse.ArgumentParser) -> None:
    """``--container-id <uuid>`` lands on ``args.container_id``."""
    parsed = parser.parse_args(["up", "ctr", "--container-id", _CONTAINER_ID])
    assert parsed.container_id == _CONTAINER_ID


@pytest.mark.parametrize(
    ("args", "expected_down", "expected_disengaged"),
    [
        pytest.param(["preview"], False, False, id="defaults"),
        pytest.param(["preview", "--down"], True, False, id="down"),
        pytest.param(["preview", "--down", "--disengage"], True, True, id="down-disengage"),
    ],
)
def test_preview_parser_supports_flags(
    parser: argparse.ArgumentParser,
    args: list[str],
    expected_down: bool,
    expected_disengaged: bool,
) -> None:
    """preview parses down/disengage flags without custom post-processing."""
    parsed = parser.parse_args(args)
    assert parsed.down is expected_down
    assert parsed.disengaged is expected_disengaged


def test_preview_parser_supports_profiles(parser: argparse.ArgumentParser) -> None:
    """preview takes the same comma-separated ``--profiles`` as the launch verbs."""
    parsed = parser.parse_args(["preview", "--profiles", "base,my-project"])
    assert parsed.profiles == ["base", "my-project"]
    assert parser.parse_args(["preview"]).profiles is None


def test_parser_supports_state_dir_flag(parser: argparse.ArgumentParser) -> None:
    """The global --state-dir option is available to all commands."""
    parsed = parser.parse_args(["--state-dir", FAKE_STATE_DIR_STR, "status"])
    assert parsed.state_dir == FAKE_STATE_DIR


@pytest.mark.parametrize(
    "argv", [pytest.param([], id="no-command"), pytest.param(["--help"], id="help")]
)
def test_main_help_paths_exit_zero(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """main() prints help and exits 0 for help-style invocations."""
    with pytest.raises(SystemExit) as ctx:
        main(argv)
    assert ctx.value.code == 0
    assert "terok-shield" in capsys.readouterr().out


def test_main_status_dispatches_to_shield(cli_dispatch: CliDispatchHarness) -> None:
    """status constructs a Shield and calls shield.status()."""
    cli_dispatch.shield.status.return_value = {
        "mode": "hook",
        "audit_enabled": True,
        "profiles": ["dev-standard"],
    }
    main(["status"])
    cli_dispatch.shield.status.assert_called_once_with()


@pytest.mark.parametrize(
    ("argv", "profiles"),
    [
        pytest.param(["prepare", _CONTAINER], None, id="default-profiles"),
        pytest.param(
            ["prepare", _CONTAINER, "--profiles", "base,extra"],
            ["base", "extra"],
            id="explicit-profiles",
        ),
    ],
)
def test_prepare_dispatches_and_prints_flags(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    profiles: list[str] | None,
) -> None:
    """prepare delegates to pre_start() and prints the podman flags."""
    cli_dispatch.shield.pre_start.return_value = ["--annotation", "a=b"]
    main(argv)
    cli_dispatch.shield.pre_start.assert_called_once_with(_CONTAINER, profiles)
    output = capsys.readouterr().out.strip()
    assert "--annotation" in output
    assert "--name" in output
    assert _CONTAINER in output


def _pin_names(state_dir: Path) -> None:
    """Record a lookup-tier bundle that pins one allowlisted name."""
    bundle = StateBundle(state_dir)
    bundle.ensure_dirs()
    bundle.dns_tier.write_text(f"{DnsTier.LOOKUP.value}\n")
    bundle.write_tier("project_allow", f"+{TEST_DOMAIN}\n")


def test_prepare_warns_on_stderr_and_keeps_stdout_eval_ready(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """``eval "$(terok-shield prepare …)"`` sees the flags alone; the warning goes to stderr."""
    _pin_names(tmp_path)
    cli_dispatch.shield.config.state_dir = tmp_path
    cli_dispatch.shield.pre_start.return_value = ["--annotation", "a=b"]
    main(["prepare", _CONTAINER])
    out, err = capsys.readouterr()
    assert out.strip() == f"--annotation a=b --name {_CONTAINER}"
    assert TEST_DOMAIN in err


def test_run_warns_before_it_hands_over_to_podman(
    cli_run: CliRunHarness, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """``run`` execs podman — the warning has to land before it does."""
    _pin_names(tmp_path)
    cli_run.shield.config.state_dir = tmp_path
    cli_run.shield.pre_start.return_value = []
    main(["run", _CONTAINER, "--", _IMAGE])
    assert TEST_DOMAIN in capsys.readouterr().err
    cli_run.execv.assert_called_once()


def test_prepare_json_output(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str]
) -> None:
    """prepare --json emits a JSON array instead of shell-quoted args."""
    cli_dispatch.shield.pre_start.return_value = ["--annotation", "a=b"]
    main(["prepare", _CONTAINER, "--json"])
    output = json.loads(capsys.readouterr().out)
    assert output == ["--annotation", "a=b", "--name", _CONTAINER]


def test_prepare_output_is_shell_safe(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str]
) -> None:
    """prepare quotes annotations that contain spaces."""
    annotation = f"terok.shield.state_dir={STATE_DIR_WITH_SPACES}"
    cli_dispatch.shield.pre_start.return_value = ["--annotation", annotation]
    main(["prepare", _CONTAINER])
    assert f"'{annotation}'" in capsys.readouterr().out.strip()


@pytest.mark.parametrize(
    ("argv", "profiles", "expected_tail"),
    [
        pytest.param(
            ["run", _CONTAINER, "--", _IMAGE, "sh"],
            None,
            [_IMAGE, "sh"],
            id="basic-run",
        ),
        pytest.param(
            ["run", _CONTAINER, "--profiles", "custom", "--", _IMAGE],
            ["custom"],
            [_IMAGE],
            id="run-with-profiles",
        ),
        pytest.param(
            ["run", _CONTAINER, "--", "-v", VOLUME_MOUNT_HOST, _IMAGE, "sh"],
            None,
            ["-v", VOLUME_MOUNT_HOST, _IMAGE, "sh"],
            id="split-trailing-args",
        ),
        pytest.param(
            ["run", _CONTAINER, "--", "-d", "-e", "FOO=bar", _IMAGE],
            None,
            ["-d", "-e", "FOO=bar", _IMAGE],
            id="non-managed-flags-pass-through",
        ),
        pytest.param(
            ["run", _CONTAINER, "--", "-v", VOLUME_MOUNT_DATA, "-p", "8080:80", _IMAGE],
            None,
            ["-v", VOLUME_MOUNT_DATA, "-p", "8080:80", _IMAGE],
            id="user-podman-flags",
        ),
    ],
)
def test_run_execs_podman_with_shield_flags(
    cli_run: CliRunHarness,
    argv: list[str],
    profiles: list[str] | None,
    expected_tail: list[str],
) -> None:
    """run() validates args, calls pre_start(), and execs podman run."""
    cli_run.shield.pre_start.return_value = ["--annotation", "a=b"]
    main(argv)
    cli_run.shield.pre_start.assert_called_once_with(_CONTAINER, profiles)
    cli_run.execv.assert_called_once()
    assert cli_run.execv.call_args.args[0] == PODMAN_BINARY
    podman_argv = cli_run.execv.call_args.args[1]
    assert podman_argv[:3] == [PODMAN_BINARY, "run", "--name"]
    assert _CONTAINER in podman_argv
    for item in expected_tail:
        assert item in podman_argv


def test_find_podman_preserves_absolute_path_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """CLI exec retains the exact executable spelling selected by the shared lookup."""
    binaries = tmp_path / BIN_DIR_NAME
    binaries.mkdir()
    executable = binaries / "podman"
    executable.touch()
    executable.chmod(0o755)
    profile = tmp_path / "profile"
    profile.symlink_to(binaries, target_is_directory=True)
    monkeypatch.setenv("PATH", str(profile))
    assert _find_podman() == str(profile / "podman")


@pytest.mark.parametrize("relative", [False, True], ids=["not-executable", "relative-path"])
def test_find_podman_rejects_unusable_search_sources(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, relative: bool
) -> None:
    """A non-executable file or relative PATH directory must not supply Podman."""
    binaries = tmp_path / BIN_DIR_NAME
    binaries.mkdir()
    executable = binaries / "podman"
    executable.touch()
    executable.chmod(0o755 if relative else 0o644)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", BIN_DIR_NAME if relative else str(binaries))
    with pytest.raises(OSError, match="podman binary not found"):
        _find_podman()


def test_run_reports_missing_podman(cli_dispatch: CliDispatchHarness) -> None:
    """run() exits with a clear error when podman cannot be found."""
    cli_dispatch.shield.pre_start.return_value = ["--annotation", "a=b"]
    with mock.patch("terok_shield.cli.main.find_host_tool", return_value=None):
        with pytest.raises(SystemExit) as ctx:
            main(["run", _CONTAINER, "--", _IMAGE])
    assert ctx.value.code == 1
    cli_dispatch.shield.pre_start.assert_not_called()


@pytest.mark.parametrize(
    ("argv", "expected_code"),
    [
        pytest.param(["run", _CONTAINER, "--"], 1, id="no-image-after-separator"),
        pytest.param(["run", _CONTAINER], 1, id="no-separator-or-image"),
        pytest.param(["resolve", _CONTAINER, "--", "junk"], 2, id="separator-on-non-run"),
        pytest.param(["--", "junk"], 2, id="bare-separator"),
    ],
)
def test_run_and_separator_validation(
    cli_dispatch: CliDispatchHarness,
    argv: list[str],
    expected_code: int,
) -> None:
    """main() rejects malformed run invocations and misplaced separators."""
    with pytest.raises(SystemExit) as ctx:
        main(argv)
    assert ctx.value.code == expected_code
    cli_dispatch.shield.pre_start.assert_not_called()


@pytest.mark.parametrize(
    "flag",
    [
        pytest.param("--name", id="name"),
        pytest.param("--network", id="network"),
        pytest.param("--hooks-dir", id="hooks-dir"),
        pytest.param("--annotation", id="annotation"),
        pytest.param("--cap-add", id="cap-add"),
        pytest.param("--cap-drop", id="cap-drop"),
        pytest.param("--network=host", id="network-equals"),
        pytest.param("--name=other", id="name-equals"),
        pytest.param("--annotation=a=b", id="annotation-equals"),
        pytest.param("--hooks-dir=/tmp", id="hooks-dir-equals"),
        pytest.param("--cap-add=NET_ADMIN", id="cap-add-equals"),
        pytest.param("--cap-drop=ALL", id="cap-drop-equals"),
        pytest.param("--net", id="net-alias"),
        pytest.param("--net=host", id="net-alias-equals"),
    ],
)
def test_run_rejects_shield_managed_flags(
    cli_dispatch: CliDispatchHarness,
    flag: str,
) -> None:
    """run() rejects podman flags that terok-shield manages itself."""
    args = ["run", _CONTAINER, "--", flag, _IMAGE]
    if "=" not in flag:
        args.insert(-1, "val")
    with pytest.raises(SystemExit) as ctx:
        main(args)
    assert ctx.value.code == 1
    cli_dispatch.shield.pre_start.assert_not_called()


def test_main_uses_sys_argv_when_argv_is_none(cli_dispatch: CliDispatchHarness) -> None:
    """main(None) falls back to sys.argv[1:]."""
    cli_dispatch.shield.status.return_value = {
        "mode": "hook",
        "audit_enabled": True,
        "profiles": ["dev-standard"],
    }
    with mock.patch.object(sys, "argv", ["terok-shield", "status"]):
        main(None)
    cli_dispatch.shield.status.assert_called_once_with()


@pytest.mark.parametrize(
    ("argv", "force"),
    [
        pytest.param(["resolve", _CONTAINER], False, id="default"),
        pytest.param(["resolve", _CONTAINER, "--force"], True, id="force"),
    ],
)
def test_resolve_dispatches_force_flag(
    cli_dispatch: CliDispatchHarness,
    tmp_path: Path,
    argv: list[str],
    force: bool,
) -> None:
    """resolve delegates to shield.resolve() with the parsed force flag."""
    cli_dispatch.shield.config.state_dir = tmp_path
    cli_dispatch.shield.resolve.return_value = [TEST_IP1]
    main(argv)
    cli_dispatch.shield.resolve.assert_called_once_with(force=force)


def test_resolve_on_the_live_tier_says_dnsmasq_resolves_per_query(
    cli_dispatch: CliDispatchHarness,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """On dnsmasq-live, resolve names the tier instead of printing an allow count."""
    StateBundle(tmp_path).dns_tier.write_text(f"{DnsTier.DNSMASQ_LIVE.value}\n")
    cli_dispatch.shield.config.state_dir = tmp_path
    cli_dispatch.shield.resolve.return_value = []
    main(["resolve", _CONTAINER])
    out = capsys.readouterr().out
    assert "dnsmasq resolves allowed domains per query" in out
    assert "Resolved" not in out


@pytest.mark.parametrize(
    ("command", "method_name", "outcome"),
    [
        pytest.param("allow", "allow", AllowResult(TEST_IP1, (TEST_IP1,)), id="allow"),
        pytest.param("deny", "deny", [TEST_IP1], id="deny"),
    ],
)
def test_allow_and_deny_dispatch_to_shield(
    cli_dispatch: CliDispatchHarness,
    command: str,
    method_name: str,
    outcome: object,
) -> None:
    """allow/deny dispatch to the corresponding facade methods."""
    getattr(cli_dispatch.shield, method_name).return_value = outcome
    main([command, _CONTAINER, TEST_IP1])
    getattr(cli_dispatch.shield, method_name).assert_called_once_with(_CONTAINER, TEST_IP1)


@pytest.mark.parametrize(
    ("argv", "method_name", "expected_call"),
    [
        pytest.param(
            ["down", _CONTAINER, "--container-id", _CONTAINER_ID],
            "down",
            mock.call(_CONTAINER, _CONTAINER_ID, disengaged=False),
            id="down",
        ),
        pytest.param(
            ["down", _CONTAINER, "--container-id", _CONTAINER_ID, "--disengage"],
            "down",
            mock.call(_CONTAINER, _CONTAINER_ID, disengaged=True),
            id="down-disengage",
        ),
        pytest.param(
            ["up", _CONTAINER, "--container-id", _CONTAINER_ID],
            "up",
            mock.call(_CONTAINER, _CONTAINER_ID),
            id="up",
        ),
        pytest.param(
            ["preview"],
            "preview",
            mock.call(down=False, disengaged=False, profiles=None),
            id="preview-default",
        ),
        pytest.param(
            ["preview", "--down"],
            "preview",
            mock.call(down=True, disengaged=False, profiles=None),
            id="preview-down",
        ),
        pytest.param(
            ["preview", "--down", "--disengage"],
            "preview",
            mock.call(down=True, disengaged=True, profiles=None),
            id="preview-down-disengage",
        ),
        pytest.param(
            ["preview", "--profiles", "base,my-project"],
            "preview",
            mock.call(down=False, disengaged=False, profiles=["base", "my-project"]),
            id="preview-profiles",
        ),
        pytest.param(["profiles"], "profiles_list", mock.call(), id="profiles"),
    ],
)
def test_misc_dispatch_paths(
    cli_dispatch: CliDispatchHarness,
    argv: list[str],
    method_name: str,
    expected_call: Any,
) -> None:
    """Simple CLI subcommands dispatch to the expected Shield methods."""
    if method_name == "preview":
        cli_dispatch.shield.preview.return_value = "table inet terok_shield {}"
    elif method_name == "profiles_list":
        cli_dispatch.shield.profiles_list.return_value = ["dev-standard", "dev-python"]

    main(argv)

    dispatched = getattr(cli_dispatch.shield, method_name)
    assert dispatched.call_count == 1
    assert dispatched.call_args == expected_call


_SOON = date.today() + timedelta(days=7)


def test_override_parses_its_expiry_as_a_date(parser: argparse.ArgumentParser) -> None:
    """``--expires`` arrives as a date, so the record is always the plain day it names."""
    args = parser.parse_args(
        ["override", _CONTAINER, TEST_DOMAIN, "--expires", _SOON.isoformat(), "--reason", "outage"]
    )
    assert (args.target, args.expires, args.reason, args.off) == (
        TEST_DOMAIN,
        _SOON,
        "outage",
        False,
    )


def test_override_with_an_expiry_that_is_no_date_is_a_usage_error(
    parser: argparse.ArgumentParser, capsys: pytest.CaptureFixture[str]
) -> None:
    """argparse refuses it before any shield is built, naming the form it wants."""
    with pytest.raises(SystemExit) as ctx:
        parser.parse_args(["override", _CONTAINER, TEST_DOMAIN, "--expires", "soon"])
    assert ctx.value.code == 2
    assert "expected YYYY-MM-DD" in capsys.readouterr().err


def test_override_grant_dispatches_with_its_expiry_and_reason(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str]
) -> None:
    """Both flags reach the facade, and the grant is reported with the day it holds through."""
    cli_dispatch.shield.override.return_value = [TEST_IP1]
    main(
        ["override", _CONTAINER, TEST_DOMAIN, "--expires", _SOON.isoformat(), "--reason", "outage"]
    )
    cli_dispatch.shield.override.assert_called_once_with(
        _CONTAINER, TEST_DOMAIN, _SOON, reason="outage"
    )
    assert f"Valid through {_SOON.isoformat()}" in capsys.readouterr().out


def test_override_off_dispatches_the_revoke(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--off`` reaches ``revoke_override`` and nothing else."""
    cli_dispatch.shield.revoke_override.return_value = OverrideRevocation(
        target=TEST_DOMAIN, closed=(TEST_IP1,)
    )
    main(["override", _CONTAINER, TEST_DOMAIN, "--off"])
    cli_dispatch.shield.revoke_override.assert_called_once_with(_CONTAINER, TEST_DOMAIN)
    cli_dispatch.shield.override.assert_not_called()
    assert f"closed {TEST_IP1}" in capsys.readouterr().out


def test_override_grant_without_its_flags_exits_1(
    cli_dispatch: CliDispatchHarness, capsys: pytest.CaptureFixture[str]
) -> None:
    """A bare grant is an error naming both missing flags; nothing is opened."""
    with pytest.raises(SystemExit) as ctx:
        main(["override", _CONTAINER, TEST_DOMAIN])
    assert ctx.value.code == 1
    assert "needs --expires and --reason" in capsys.readouterr().err
    cli_dispatch.shield.override.assert_not_called()


def test_rules_dispatches_to_state_and_rules(cli_dispatch: CliDispatchHarness) -> None:
    """rules shows state first and then the rendered nft ruleset."""
    cli_dispatch.shield.state.return_value = ShieldState.UP
    cli_dispatch.shield.rules.return_value = "table inet terok_shield {}"
    main(["rules", _CONTAINER])
    cli_dispatch.shield.state.assert_called_once_with(_CONTAINER)
    cli_dispatch.shield.rules.assert_called_once_with(_CONTAINER)


def test_preview_requires_down_for_disengage() -> None:
    """preview --disengage without --down exits 1."""
    with pytest.raises(SystemExit) as ctx:
        main(["preview", "--disengage"])
    assert ctx.value.code == 1


@pytest.mark.parametrize(
    ("status", "expected_substrings"),
    [
        pytest.param(
            {"mode": "hook", "audit_enabled": True, "profiles": ["dev-standard"]},
            ["Mode:", "hook", "Audit:", "enabled", "Available profiles: dev-standard"],
            id="audit-enabled",
        ),
        pytest.param(
            {"mode": "hook", "audit_enabled": False, "profiles": []},
            ["disabled", "(none)"],
            id="audit-disabled-no-profiles",
        ),
    ],
)
def test_status_output_formatting(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
    status: dict[str, object],
    expected_substrings: list[str],
) -> None:
    """status output is human-readable for both enabled and disabled audit."""
    cli_dispatch.shield.status.return_value = status
    main(["status"])
    output = capsys.readouterr().out
    for text in expected_substrings:
        assert text in output


@pytest.mark.parametrize(
    ("command", "method_name", "outcome"),
    [
        pytest.param("allow", "allow", AllowResult(TEST_DOMAIN), id="allow"),
        pytest.param("deny", "deny", [], id="deny"),
    ],
)
def test_allow_and_deny_exit_3_when_nothing_changes(
    cli_dispatch: CliDispatchHarness,
    command: str,
    method_name: str,
    outcome: object,
) -> None:
    """allow/deny fail with exit code 3 when no IPs are changed."""
    getattr(cli_dispatch.shield, method_name).return_value = outcome
    with pytest.raises(SystemExit) as ctx:
        main([command, _CONTAINER, TEST_DOMAIN])
    assert ctx.value.code == 3


@pytest.fixture
def running_container(force_hook_mode: None, state_root: Path) -> Iterator[StateBundle]:
    """The bundle of a running container whose nft fails, and whose names have no address.

    Everything between the command line and the runner is real.
    """
    bundle = StateBundle(state_root / CONTAINERS_DIR_NAME / _CONTAINER)
    bundle.ensure_dirs()
    bundle.dns_tier.write_text(f"{DnsTier.LOOKUP.value}\n")
    runner = mock.MagicMock()
    runner.nft_via_nsenter.side_effect = ExecError(["nft"], 1, "nft is gone")
    runner.podman_inspect.return_value = _RUNNING_PID
    runner.lookup_all.return_value = []
    with mock.patch("terok_shield.run.SubprocessRunner", return_value=runner):
        yield bundle


@pytest.mark.parametrize(
    ("command", "target", "status", "said"),
    [
        pytest.param("allow", VAULT_HOST, 3, "break-glass only", id="security-tier"),
        pytest.param("allow", LAN_HOST, 3, "in a private network range", id="private-range"),
        pytest.param(
            "allow", TEST_NET1_HOST, 3, f"allow {TEST_NET1} to lift that deny", id="denied-range"
        ),
        pytest.param("allow", TEST_DOMAIN, 3, "nothing to allow", id="allow-without-an-address"),
        pytest.param("deny", TEST_DOMAIN, 3, "nothing to deny", id="deny-without-an-address"),
        pytest.param("allow", IPV6_CLOUDFLARE, 3, "so nothing changed", id="nft-fails-an-allow"),
        pytest.param("deny", IPV6_CLOUDFLARE, 1, "is on record", id="nft-fails-a-deny"),
    ],
)
def test_exit_status_3_says_that_the_verdict_changed_nothing(
    running_container: StateBundle,
    state_root: Path,
    capsys: pytest.CaptureFixture[str],
    command: str,
    target: str,
    status: int,
    said: str,
) -> None:
    """The program that runs the CLI tells a refusal from a verdict that is in place in part."""
    running_container.write_tier("security_deny", f"-{VAULT_HOST}\n")
    running_container.overlay_set("-", TEST_NET1)
    overlay = running_container.policy_live.read_text()

    with pytest.raises(SystemExit) as ctx:
        main(["--state-dir", str(state_root), command, _CONTAINER, target])

    assert ctx.value.code == status
    assert said in capsys.readouterr().err
    assert (running_container.policy_live.read_text() == overlay) is (status == 3)


def test_allow_refused_by_the_security_tier_exits_3_naming_the_way_through(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A security-tier refusal is an exit-3 error that names the shared address and the override.

    The clearance popup shows this stderr verbatim, so it carries the reason
    and the one remedy rather than a generic failure.
    """
    cli_dispatch.shield.allow.side_effect = SecurityTierRefusal(
        TEST_DOMAIN, entry=TEST_IP1, address=TEST_IP1
    )
    with pytest.raises(SystemExit) as ctx:
        main(["allow", _CONTAINER, TEST_DOMAIN])
    assert ctx.value.code == 3
    err = capsys.readouterr().err
    assert TEST_IP1 in err
    assert "break-glass only: use a shield.override" in err


def test_allow_refused_for_a_private_address_exits_3_naming_both_ways_through(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A private-range refusal is an exit-3 error, in one line a clearance popup can show whole.

    The verdict helper forwards 512 bytes of stderr, so the line has to say
    why and what to do next within them.
    """
    cli_dispatch.shield.allow.side_effect = PrivateRangeRefusal(TEST_DOMAIN, address=LAN_HOST)
    with pytest.raises(SystemExit) as ctx:
        main(["allow", _CONTAINER, TEST_DOMAIN])
    assert ctx.value.code == 3
    err = capsys.readouterr().err
    assert f"{TEST_DOMAIN} resolves to {LAN_HOST}, in a private network range" in err
    assert "write it into shield.allow and reload the policy" in err
    assert "shield.override (reason + expires)" in err
    assert len(err.encode()) < _CLEARANCE_STDERR_CAP


def test_allow_on_a_stopped_container_says_it_applies_at_the_next_start(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An offline grant is a success, worded as one that waits for the next start."""
    cli_dispatch.shield.allow.return_value = AllowResult(TEST_DOMAIN, live=False)
    main(["allow", _CONTAINER, TEST_DOMAIN])
    out = capsys.readouterr().out
    assert "applies at its next start" in out
    assert TEST_DOMAIN in out


def test_rules_output_for_missing_rules(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """rules prints a friendly message when the ruleset is empty."""
    cli_dispatch.shield.state.return_value = ShieldState.OFFLINE
    cli_dispatch.shield.rules.return_value = ""
    main(["rules", _CONTAINER])
    assert "No rules found" in capsys.readouterr().out


def test_logs_without_files_reports_empty(
    state_root: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """logs reports when no audit files exist in the state root."""
    main(["--state-dir", str(state_root), "logs"])
    assert "No audit logs found" in capsys.readouterr().out


def test_logs_with_container_reads_single_audit_file(
    state_root: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """logs --container reads and prints entries from one audit file."""
    _write_audit_entries(
        state_root,
        _CONTAINER,
        [{"action": "setup", "ts": "2026-01-01T00:00:00"}],
    )
    main(["--state-dir", str(state_root), "logs", "--container", _CONTAINER])
    entry = json.loads(capsys.readouterr().out.strip())
    assert entry["action"] == "setup"


def test_logs_global_mode_merges_and_sorts(
    state_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """logs without --container merges entries across containers by timestamp."""
    _write_audit_entries(
        state_root,
        "ctr-a",
        [
            {"action": "a1", "ts": "2026-01-01T00:00:02"},
            {"action": "a2", "ts": "2026-01-01T00:00:04"},
        ],
    )
    _write_audit_entries(
        state_root,
        "ctr-b",
        [
            {"action": "b1", "ts": "2026-01-01T00:00:01"},
            {"action": "b2", "ts": "2026-01-01T00:00:03"},
        ],
    )

    main(["--state-dir", str(state_root), "logs", "-n", "3"])
    actions = [json.loads(line)["action"] for line in capsys.readouterr().out.strip().splitlines()]
    assert actions == ["a1", "b2", "a2"]


def test_logs_global_mode_ignores_containers_without_audit_files(
    state_root: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """logs reports no audit logs when container directories lack audit files."""
    (state_root / CONTAINERS_DIR_NAME / "empty-ctr").mkdir(parents=True)
    main(["--state-dir", str(state_root), "logs"])
    assert "No audit logs found" in capsys.readouterr().out


def test_logs_rejects_container_path_traversal(state_root: Path) -> None:
    """logs validates the optional --container value."""
    with pytest.raises(SystemExit) as ctx:
        main(["--state-dir", str(state_root), "logs", "--container", FORBIDDEN_TRAVERSAL])
    assert ctx.value.code == 1


def test_profiles_output_lists_one_profile_per_line(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """profiles prints one profile name per line."""
    cli_dispatch.shield.profiles_list.return_value = ["dev-standard", "dev-python"]
    main(["profiles"])
    assert capsys.readouterr().out.strip().splitlines() == ["dev-standard", "dev-python"]


def test_status_with_container_dispatches(cli_dispatch: CliDispatchHarness) -> None:
    """status <container> reads one listing through shield.inspect()."""
    main(["status", _CONTAINER])
    cli_dispatch.shield.inspect.assert_called_once_with(_CONTAINER)


def test_status_container_output(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """status <container> prints the state value, not the enum repr."""
    cli_dispatch.shield.inspect.return_value = ShieldReading(state=ShieldState.DOWN)
    main(["status", _CONTAINER])
    assert capsys.readouterr().out.strip() == "down"


def test_status_container_names_an_open_window(
    cli_dispatch: CliDispatchHarness,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An open window rides on the posture's line, so it is never read as the trusted UP."""
    cli_dispatch.shield.inspect.return_value = ShieldReading(
        state=ShieldState.UP, bypass_remaining=299
    )
    main(["status", _CONTAINER])
    assert capsys.readouterr().out.strip() == "up (bypass window open, 4m59s left)"


@pytest.mark.parametrize(
    ("argv", "method_name", "error"),
    [
        pytest.param(["status"], "status", RuntimeError("nope"), id="runtime-error"),
        pytest.param(["allow", _CONTAINER, "bad"], "allow", ValueError("bad ip"), id="value-error"),
        pytest.param(
            ["status"],
            "status",
            ExecError(["nft", "list"], 1, "command failed"),
            id="exec-error",
        ),
        pytest.param(["rules", _CONTAINER], "rules", OSError("permission denied"), id="os-error"),
    ],
)
def test_main_dispatch_errors_exit_1(
    cli_dispatch: CliDispatchHarness,
    argv: list[str],
    method_name: str,
    error: Exception,
) -> None:
    """main() converts expected dispatch errors into exit code 1."""
    getattr(cli_dispatch.shield, method_name).side_effect = error
    with pytest.raises(SystemExit) as ctx:
        main(argv)
    assert ctx.value.code == 1


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        pytest.param({}, None, id="default"),
        pytest.param(
            {"TEROK_SHIELD_STATE_DIR": str(FAKE_STATE_DIR)}, FAKE_STATE_DIR, id="env-override"
        ),
        pytest.param(
            {"XDG_STATE_HOME": str(FAKE_XDG_STATE_HOME)},
            FAKE_XDG_STATE_HOME / "terok" / "shield",
            id="xdg",
        ),
        pytest.param(
            {
                "TEROK_SHIELD_STATE_DIR": str(FAKE_STATE_DIR),
                "XDG_STATE_HOME": str(FAKE_XDG_STATE_HOME),
            },
            FAKE_STATE_DIR,
            id="explicit-overrides-xdg",
        ),
    ],
)
def test_resolve_state_root(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], expected: Path | None
) -> None:
    """_resolve_state_root() honors explicit env vars before XDG defaults."""
    _set_env(
        monkeypatch,
        cleared_keys=("TEROK_SHIELD_STATE_DIR", "XDG_STATE_HOME"),
        env=env,
    )
    root = _resolve_state_root()
    if expected is None:
        assert str(root).endswith(str(Path("terok") / "shield"))
    else:
        assert root == expected


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        pytest.param({}, None, id="default"),
        pytest.param(
            {"TEROK_SHIELD_CONFIG_DIR": str(FAKE_CONFIG_DIR)}, FAKE_CONFIG_DIR, id="env-override"
        ),
        pytest.param(
            {"XDG_CONFIG_HOME": str(FAKE_XDG_CONFIG_HOME)},
            FAKE_XDG_CONFIG_HOME / "terok" / "shield",
            id="xdg",
        ),
    ],
)
def test_resolve_config_root(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], expected: Path | None
) -> None:
    """_resolve_config_root() honors explicit env vars before XDG defaults."""
    _set_env(
        monkeypatch,
        cleared_keys=("TEROK_SHIELD_CONFIG_DIR", "XDG_CONFIG_HOME"),
        env=env,
    )
    root = _resolve_config_root()
    if expected is None:
        assert str(root).endswith(str(Path("terok") / "shield"))
    else:
        assert root == expected


def test_auto_detect_mode_raises_without_nft(monkeypatch: pytest.MonkeyPatch) -> None:
    """_auto_detect_mode() fails when nft is unavailable."""
    monkeypatch.setattr("terok_shield.run.find_nft", lambda: "")
    with pytest.raises(NftNotFoundError):
        _auto_detect_mode()


def test_auto_detect_mode_returns_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    """_auto_detect_mode() selects hook mode when nft is installed."""
    monkeypatch.setattr("terok_shield.run.find_nft", lambda: NFT_BINARY)
    assert _auto_detect_mode() == ShieldMode.HOOK


@pytest.mark.parametrize(
    "config_text",
    [
        pytest.param(": [invalid yaml\n  bad: {unclosed", id="malformed-yaml"),
        pytest.param("- just\n- a\n- list\n", id="non-dict-yaml"),
    ],
)
def test_load_config_file_returns_defaults_for_invalid_inputs(
    monkeypatch: pytest.MonkeyPatch,
    config_root: Path,
    config_text: str,
) -> None:
    """_load_config_file() returns defaults for malformed or non-dict YAML."""
    (config_root / "config.yml").write_text(config_text)
    monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))
    assert _load_config_file() == ShieldFileConfig()


def test_build_config_uses_defaults_when_config_file_is_missing(
    force_hook_mode: None,
) -> None:
    """_build_config() falls back to defaults when config.yml is absent."""
    config = _build_config("test-ctr", state_dir_override=NONEXISTENT_DIR)
    assert config.mode == ShieldMode.HOOK
    assert config.state_dir == NONEXISTENT_DIR.resolve() / "containers" / "test-ctr"


def test_build_config_loads_yaml(
    isolated_roots: tuple[Path, Path],
    write_config: Callable[[str], Path],
) -> None:
    """_build_config() loads mode, profiles, and audit settings from YAML.

    ``loopback_ports`` is *not* a config-file knob in the per-container
    model — it lives in the state bundle, written by ``pre_start`` from
    the caller-supplied ``ShieldConfig``.
    """
    state_root, _ = isolated_roots
    write_config("mode: hook\ndefault_profiles: [base, dev-python]\naudit:\n  enabled: false\n")
    config = _build_config("ctr", state_dir_override=state_root)
    assert config.mode == ShieldMode.HOOK
    assert config.default_profiles == ("base", "dev-python")
    assert config.loopback_ports == ()
    assert not config.audit_enabled


def test_build_config_state_dir_override_and_default_container(
    force_hook_mode: None,
    state_root: Path,
) -> None:
    """_build_config() respects explicit state roots and default container names."""
    assert (
        _build_config("my-ctr", state_dir_override=state_root).state_dir
        == state_root / "containers" / "my-ctr"
    )
    assert (
        _build_config(state_dir_override=state_root).state_dir
        == state_root / "containers" / "_default"
    )


def test_build_config_prefers_podman_annotation(
    force_hook_mode: None,
    tmp_path: Path,
) -> None:
    """When a container is given and it carries the state_dir annotation, use it.

    Covers the bottom-up resolution path: the hub (or any other external
    consumer) knows only the container name, but terok-sandbox wrote the
    per-task state_dir into the ``terok.shield.state_dir`` annotation at
    pre_start — so shield can recover it via ``podman inspect`` rather
    than guessing with the legacy ``<state-root>/containers/<name>``
    layout, which never matches terok's ``tasks/<name>/<id>/shield``.
    """
    annotated = tmp_path / "sandbox-live" / "tasks" / "t" / "abc" / "shield"
    annotated.mkdir(parents=True)
    with mock.patch(
        "terok_shield.cli.main.resolve_container_state_dir", return_value=annotated
    ) as resolver:
        config = _build_config("my-ctr")
    resolver.assert_called_once_with("my-ctr")
    assert config.state_dir == annotated


def test_build_config_errors_when_annotation_missing(
    force_hook_mode: None,
    state_root: Path,
) -> None:
    """Without an annotation, fail loudly — don't silently target a state dir that can't exist.

    Shielded containers must go through ``shield.pre_start()`` (directly
    or via sandbox), which writes the annotation.  If it's absent, the
    container either wasn't shielded or was launched by a third party
    that forgot to carry the annotation through — guessing a layout in
    either case writes to / operates on the wrong state.
    """
    with (
        mock.patch("terok_shield.cli.main.resolve_container_state_dir", return_value=None),
        mock.patch("terok_shield.cli.main._resolve_state_root", return_value=state_root),
        pytest.raises(SystemExit, match="no 'terok.shield.state_dir' annotation"),
    ):
        _build_config("my-ctr")


def test_build_config_launch_verb_authors_the_bundle_under_the_default_root(
    force_hook_mode: None,
    state_root: Path,
) -> None:
    """A launch verb never looks for an annotation: it creates the bundle the launch will stamp.

    ``podman run --name`` refuses a taken name, so the container a launch
    verb names cannot be running yet — inspecting it only fails (and
    warned on every first launch).  The bundle goes under the default
    root, exactly where the annotation will then point.
    """
    with (
        mock.patch("terok_shield.cli.main.resolve_container_state_dir") as resolver,
        mock.patch("terok_shield.cli.main._resolve_state_root", return_value=state_root),
    ):
        config = _build_config("my-ctr", launching=True)
    resolver.assert_not_called()
    assert config.state_dir == state_root.resolve() / "containers" / "my-ctr"


@pytest.mark.parametrize(
    ("argv", "launching"),
    [
        pytest.param(["prepare", _CONTAINER], True, id="prepare"),
        pytest.param(["status", _CONTAINER], False, id="status"),
    ],
)
def test_main_marks_launch_verbs_when_building_config(
    cli_dispatch: CliDispatchHarness, argv: list[str], launching: bool
) -> None:
    """Only ``prepare`` / ``run`` build their config as a launch; lookup verbs do not."""
    cli_dispatch.shield.pre_start.return_value = []
    cli_dispatch.shield.status.return_value = {
        "mode": "hook",
        "audit_enabled": True,
        "profiles": [],
    }
    main(argv)
    cli_dispatch.build_config.assert_called_once_with(
        _CONTAINER, state_dir_override=None, launching=launching
    )


def test_main_run_builds_config_as_a_launch(cli_run: CliRunHarness) -> None:
    """``run`` authors a fresh bundle, so its config is built as a launch."""
    cli_run.shield.pre_start.return_value = []
    main(["run", _CONTAINER, "--", "alpine:latest", "sh"])
    cli_run.build_config.assert_called_once_with(
        _CONTAINER, state_dir_override=None, launching=True
    )


def test_build_config_state_dir_override_wins_over_annotation(
    force_hook_mode: None,
    state_root: Path,
) -> None:
    """Explicit --state-dir takes precedence — the operator said so on purpose."""
    with mock.patch(
        "terok_shield.cli.main.resolve_container_state_dir",
        return_value=Path("/ignored/annotated/path"),
    ) as resolver:
        config = _build_config("my-ctr", state_dir_override=state_root)
    # override short-circuits the annotation lookup entirely.
    resolver.assert_not_called()
    assert config.state_dir == state_root.resolve() / "containers" / "my-ctr"


def test_build_config_rejects_unknown_mode(
    isolated_roots: tuple[Path, Path],
    write_config: Callable[[str], Path],
) -> None:
    """_build_config() exits when config.yml contains an invalid mode."""
    state_root, _ = isolated_roots
    write_config("mode: bridge\n")
    with pytest.raises(SystemExit, match="1"):
        _build_config("ctr", state_dir_override=state_root)


@pytest.mark.parametrize(
    "config_text",
    [
        pytest.param("default_profiles: not-a-list\n", id="profiles-not-list"),
        pytest.param("default_profiles: [1, null]\n", id="profiles-not-strings"),
        pytest.param("audit: not-a-dict\n", id="audit-not-dict"),
        pytest.param("audit:\n  enabled: yes-please\n", id="audit-enabled-not-bool"),
    ],
)
def test_build_config_exits_for_invalid_sections(
    isolated_roots: tuple[Path, Path],
    write_config: Callable[[str], Path],
    config_text: str,
) -> None:
    """_build_config() exits with error for invalid config values (strict Pydantic validation)."""
    write_config(config_text)
    with pytest.raises(SystemExit, match="1"):
        _build_config("ctr", state_dir_override=isolated_roots[0])


def test_build_config_exits_for_unknown_keys(
    isolated_roots: tuple[Path, Path],
    write_config: Callable[[str], Path],
) -> None:
    """_build_config() exits when config.yml contains unknown keys (typo detection)."""
    write_config("mod: hook\n")  # typo: "mod" instead of "mode"
    with pytest.raises(SystemExit, match="1"):
        _build_config("ctr", state_dir_override=isolated_roots[0])


def test_build_config_rejects_container_path_traversal(
    force_hook_mode: None,
    state_root: Path,
) -> None:
    """_build_config() validates container names before constructing state paths."""
    with pytest.raises(ValueError):
        _build_config(FORBIDDEN_TRAVERSAL, state_dir_override=state_root)


def test_build_config_uses_resolved_state_root_when_no_container(
    force_hook_mode: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commands without a container (install-hooks, setup) keep the env-based state root.

    When a container *is* given, shield refuses to guess — it requires
    either ``--state-dir`` or a ``terok.shield.state_dir`` annotation.
    But commands that aren't per-container still resolve the state root
    from ``TEROK_SHIELD_STATE_DIR`` and use its ``containers/_default``
    slot for generic bookkeeping.
    """
    monkeypatch.setenv("TEROK_SHIELD_STATE_DIR", str(FAKE_STATE_DIR))
    monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(NONEXISTENT_DIR / "config"))
    config = _build_config()
    assert config.state_dir == FAKE_STATE_DIR / "containers" / "_default"


# ── setup command tests ──────────────────────────────────


class TestSetupCommand:
    """Tests for the setup CLI command."""

    @mock.patch("terok_shield.hooks.install.HooksInstaller.install")
    def test_setup_installs(
        self,
        install: mock.Mock,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """``setup`` installs hooks to the canonical user-owned dir."""
        main(["setup"])
        install.assert_called_once()
        out = capsys.readouterr().out
        assert "Done" in out

    def test_setup_rejects_root_flag(self) -> None:
        """``--root`` is gone; passing it is a parser error."""
        with pytest.raises(SystemExit):
            main(["setup", "--root"])

    def test_setup_rejects_user_flag(self) -> None:
        """``--user`` is gone; the single layout is implicit."""
        with pytest.raises(SystemExit):
            main(["setup", "--user"])


# ── check-environment command test ───────────────────────


@mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY)
def test_check_environment_command(
    _find: mock.Mock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """check-environment outputs machine-readable key=value block."""
    monkeypatch.setenv("TEROK_SHIELD_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(NONEXISTENT_DIR / "config"))
    with mock.patch("terok_shield.Shield.check_environment") as mock_check:
        from terok_shield import EnvironmentCheck

        mock_check.return_value = EnvironmentCheck(
            dns_tier="dig", ok=True, podman_version=(5, 8, 0), hooks="per-container", health="ok"
        )
        main(["check-environment"])
    out = capsys.readouterr().out
    assert "podman_version=5.8.0" in out
    assert "hooks=per-container" in out
    assert "health=ok" in out


# ── version command test ─────────────────────────────────


@mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY)
def test_version_flag_prints_versions(
    _find: mock.Mock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--version prints terok-shield + podman + nft versions."""
    with (
        mock.patch("subprocess.run") as mock_run,
        mock.patch("terok_shield.cli.main.require_host_tool", return_value="podman"),
    ):
        mock_run.return_value = mock.Mock(returncode=0, stdout="5.8.0\n")
        with pytest.raises(SystemExit, match="0"):
            main(["--version"])
    out = capsys.readouterr().out
    assert "terok-shield" in out
    assert "podman 5.8.0" in out
    assert "nft found" in out


@mock.patch("terok_shield.run.find_nft", return_value="")
def test_version_flag_podman_missing(
    _find: mock.Mock,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--version handles missing podman gracefully."""
    with mock.patch("subprocess.run", side_effect=FileNotFoundError):
        with pytest.raises(SystemExit, match="0"):
            main(["--version"])
    out = capsys.readouterr().out
    assert "podman not found" in out
    assert "nft not found" in out


def test_simple_clearance_command_routes_to_handler(cli_dispatch: CliDispatchHarness) -> None:
    """simple-clearance subcommand dispatches to the terminal fallback handler."""
    with mock.patch("terok_shield.simple_clearance.run_simple_clearance") as mock_run:
        main(["simple-clearance", _CONTAINER])
    mock_run.assert_called_once()
