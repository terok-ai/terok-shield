# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for subprocess helpers."""

import subprocess
from collections.abc import Iterator
from unittest import mock

import pytest

from terok_shield.run import (
    CommandRunner,
    ExecError,
    LookupToolNotFoundError,
    NftNotFoundError,
    SubprocessRunner,
    find_nft,
)

from ..testfs import DNSMASQ_SBIN, DRILL_BINARY, FAKE_STATE_DIR, NFT_BINARY
from ..testnet import (
    ALIAS_DOMAIN,
    IPV6_CLOUDFLARE,
    IPV6_VERBOSE_CANONICAL,
    NONEXISTENT_DOMAIN,
    TEST_DOMAIN,
    TEST_IP1,
    TEST_IP2,
)


def _completed(*, rc: int = 0, stdout: str = "", stderr: str = "") -> mock.Mock:
    """Return a completed subprocess result mock."""
    return mock.Mock(returncode=rc, stdout=stdout, stderr=stderr)


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> SubprocessRunner:
    """Return a fresh subprocess runner with a mocked nft path."""
    with mock.patch("terok_shield.run.find_nft", return_value=NFT_BINARY):
        r = SubprocessRunner()
    # Assume dig is available for most tests; individual tests override.
    monkeypatch.setattr(
        "terok_shield.run.require_host_tool", lambda name: NFT_BINARY if name == "nft" else name
    )
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda name: name)
    return r


@pytest.fixture
def subprocess_run() -> Iterator[mock.Mock]:
    """Patch ``subprocess.run`` for the duration of a test."""
    with mock.patch("subprocess.run") as patched:
        yield patched


def test_exec_error_attributes() -> None:
    """Store command, return code, and stderr."""
    err = ExecError(["nft", "list"], 1, "permission denied")
    assert err.cmd == ["nft", "list"]
    assert err.rc == 1
    assert err.stderr == "permission denied"


def test_exec_error_message() -> None:
    """Format a human-readable error message."""
    err = ExecError(["nft"], 2, "  error  ")
    assert "rc=2" in str(err)
    assert "error" in str(err)


def test_subprocess_runner_implements_command_runner(runner: SubprocessRunner) -> None:
    """SubprocessRunner satisfies the CommandRunner protocol."""
    assert isinstance(runner, CommandRunner)


@pytest.mark.parametrize(
    ("check", "result", "expected"),
    [
        pytest.param(True, _completed(stdout="output\n"), "output\n", id="success"),
        pytest.param(
            False, _completed(rc=1, stdout="partial", stderr="err"), "partial", id="check-false"
        ),
    ],
)
def test_run_returns_stdout(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    *,
    check: bool,
    result: mock.Mock,
    expected: str,
) -> None:
    """run() returns stdout on success and on check=False failures."""
    subprocess_run.return_value = result
    assert runner.run(["echo", "hi"], check=check) == expected


def test_run_raises_on_failure(runner: SubprocessRunner, subprocess_run: mock.Mock) -> None:
    """run() raises ExecError on non-zero exit when check=True."""
    subprocess_run.return_value = _completed(rc=1, stderr="fail")
    with pytest.raises(ExecError):
        runner.run(["false"])


@pytest.mark.parametrize(
    ("check", "expected_rc", "expected_result"),
    [
        pytest.param(True, 127, None, id="raises"),
        pytest.param(False, None, "", id="returns-empty"),
    ],
)
def test_run_handles_missing_binary(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    *,
    check: bool,
    expected_rc: int | None,
    expected_result: str | None,
) -> None:
    """run() converts missing binaries into a stable ExecError or empty result."""
    subprocess_run.side_effect = FileNotFoundError("No such file")

    if check:
        with pytest.raises(ExecError) as ctx:
            runner.run(["nonexistent"], check=check, timeout=5)
        assert ctx.value.rc == expected_rc
    else:
        assert runner.run(["nonexistent"], check=check, timeout=5) == expected_result


@pytest.mark.parametrize(
    ("check", "expected_rc", "expected_result", "expected_message"),
    [
        pytest.param(True, -1, None, "timed out", id="raises"),
        pytest.param(False, None, "", None, id="returns-empty"),
    ],
)
def test_run_handles_timeout(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    *,
    check: bool,
    expected_rc: int | None,
    expected_result: str | None,
    expected_message: str | None,
) -> None:
    """run() converts timeouts into a stable ExecError or empty result."""
    subprocess_run.side_effect = subprocess.TimeoutExpired(["slow-cmd"], 5)

    if check:
        with pytest.raises(ExecError) as ctx:
            runner.run(["slow-cmd"], check=check, timeout=5)
        assert ctx.value.rc == expected_rc
        if expected_message is not None:
            assert expected_message in ctx.value.stderr
    else:
        assert runner.run(["slow-cmd"], check=check, timeout=5) == expected_result


def test_run_reads_a_refused_kill_as_the_timeout_it_follows(runner: SubprocessRunner) -> None:
    """A tool that may not be killed still only timed out, as the lookups expect."""
    refused = PermissionError(13, "Permission denied")
    with mock.patch.object(subprocess.Popen, "kill", side_effect=refused):
        assert runner.run(["sleep", "0.1"], check=False, timeout=0) == ""
        with pytest.raises(ExecError, match="timed out"):
            runner.run(["sleep", "0.1"], timeout=0)


def test_run_keeps_a_refused_start_apart_from_a_timeout(
    runner: SubprocessRunner, subprocess_run: mock.Mock
) -> None:
    """A tool that may not be run at all is no slow tool."""
    subprocess_run.side_effect = PermissionError(13, "Permission denied")
    with pytest.raises(PermissionError):
        runner.run(["dig"], check=False, timeout=2)


def test_run_keeps_a_refused_start_apart_from_the_callers_timeout(
    runner: SubprocessRunner, subprocess_run: mock.Mock
) -> None:
    """A timeout the caller is handling says nothing about the tool it starts next."""
    subprocess_run.side_effect = PermissionError(13, "Permission denied")
    try:
        raise subprocess.TimeoutExpired(["dig"], 2)
    except subprocess.TimeoutExpired:
        with pytest.raises(PermissionError):
            runner.run(["dig"], check=False, timeout=2)


@pytest.mark.parametrize(
    ("which_result", "expected"),
    [
        pytest.param(NFT_BINARY, True, id="found"),
        pytest.param(None, False, id="missing"),
    ],
)
def test_has_uses_shutil_which(
    runner: SubprocessRunner,
    monkeypatch: pytest.MonkeyPatch,
    which_result: str | None,
    expected: bool,
) -> None:
    """has() reflects whether the executable can be found."""
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda _name, path=None: which_result)
    assert runner.has("nft") is expected


@pytest.mark.parametrize(
    ("args", "stdin", "expected_cmd", "expected_input"),
    [
        pytest.param(
            ("list", "ruleset"),
            None,
            [NFT_BINARY, "list", "ruleset"],
            None,
            id="args-only",
        ),
        pytest.param(
            ("-c",),
            "table ip test {}",
            [NFT_BINARY, "-c", "-f", "-"],
            "table ip test {}",
            id="stdin-with-extra-args",
        ),
        pytest.param(
            (),
            "table ip test {}",
            [NFT_BINARY, "-f", "-"],
            "table ip test {}",
            id="stdin-only",
        ),
    ],
)
def test_nft_builds_expected_command(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    args: tuple[str, ...],
    stdin: str | None,
    expected_cmd: list[str],
    expected_input: str | None,
) -> None:
    """nft() translates args/stdin combinations into subprocess calls."""
    subprocess_run.return_value = _completed(stdout="output")
    result = runner.nft(*args, stdin=stdin)
    assert subprocess_run.call_args[0][0] == expected_cmd
    assert subprocess_run.call_args[1]["input"] == expected_input
    assert result == "output"


@pytest.mark.parametrize("check", [True, False])
@pytest.mark.parametrize("stdin", [None, "flush ruleset"])
def test_nft_handles_lookup_failure(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    check: bool,
    stdin: str | None,
) -> None:
    """A vanished nft stays inside the runner's error boundary."""
    monkeypatch.setattr(
        "terok_shield.run.require_host_tool",
        mock.Mock(side_effect=FileNotFoundError("nft missing")),
    )
    if check:
        with pytest.raises(ExecError, match="nft missing") as error:
            runner.nft("list", "ruleset", stdin=stdin)
        assert error.value.rc == 127
    else:
        assert runner.nft("list", "ruleset", stdin=stdin, check=False) == ""
    subprocess_run.assert_not_called()


@pytest.mark.parametrize("check", [True, False])
@pytest.mark.parametrize("missing", ["nsenter", "nft"])
def test_nft_via_nsenter_handles_lookup_failure(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    check: bool,
    missing: str,
) -> None:
    """Nested tool lookup failures obey check just like subprocess failures."""

    def resolve(name: str) -> str:
        if name == missing:
            raise FileNotFoundError(f"{name} missing")
        return name

    monkeypatch.setattr("terok_shield.run.require_host_tool", resolve)
    if check:
        with pytest.raises(ExecError, match=f"{missing} missing") as error:
            runner.nft_via_nsenter("my-ctr", "list", "ruleset", pid="999")
        assert error.value.rc == 127
    else:
        assert runner.nft_via_nsenter("my-ctr", "list", "ruleset", pid="999", check=False) == ""
    subprocess_run.assert_not_called()


def test_nft_via_nsenter_enters_container_netns(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """nft_via_nsenter looks up the PID and enters the container namespace."""
    subprocess_run.side_effect = [
        _completed(stdout="12345\n"),
        _completed(stdout="output"),
    ]

    result = runner.nft_via_nsenter("my-ctr", "list", "ruleset")

    assert subprocess_run.call_count == 2
    assert "podman" in subprocess_run.call_args_list[0][0][0]
    nsenter_cmd = subprocess_run.call_args_list[1][0][0]
    assert "nsenter" in nsenter_cmd
    assert "12345" in nsenter_cmd
    assert result == "output"


def test_nft_via_nsenter_uses_explicit_pid(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """nft_via_nsenter skips podman inspect when pid is provided."""
    subprocess_run.return_value = _completed(stdout="output")
    result = runner.nft_via_nsenter("my-ctr", "list", "ruleset", pid="999")
    assert subprocess_run.call_args[0][0].count("999") == 1
    assert result == "output"


def test_nft_via_nsenter_passes_stdin(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """nft_via_nsenter forwards stdin to ``nft -f -`` inside nsenter."""
    subprocess_run.side_effect = [_completed(stdout="12345\n"), _completed()]
    runner.nft_via_nsenter("my-ctr", stdin="flush ruleset")
    nsenter_call = subprocess_run.call_args_list[1]
    assert "-f" in nsenter_call[0][0]
    assert nsenter_call[1]["input"] == "flush ruleset"


@pytest.mark.parametrize("pid", [None, "999"])
def test_dnsmasq_via_nsenter_builds_expected_command(
    runner: SubprocessRunner, subprocess_run: mock.Mock, pid: str | None
) -> None:
    """dnsmasq uses the requested binary in the supplied or inspected netns."""
    subprocess_run.side_effect = ([_completed(stdout="999\n")] if pid is None else []) + [
        _completed(stdout="started")
    ]
    conf = str(FAKE_STATE_DIR / "dnsmasq.conf")
    assert runner.dnsmasq_via_nsenter("my-ctr", conf, binary=DNSMASQ_SBIN, pid=pid) == "started"
    assert subprocess_run.call_count == (2 if pid is None else 1)
    assert subprocess_run.call_args.args[0] == [
        "podman",
        "unshare",
        "nsenter",
        "-t",
        "999",
        "-n",
        DNSMASQ_SBIN,
        f"--conf-file={conf}",
    ]


def test_dnsmasq_via_nsenter_handles_lookup_failure(
    runner: SubprocessRunner, subprocess_run: mock.Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing nsenter raises the same ExecError as a failed launch."""
    monkeypatch.setattr(
        "terok_shield.run.require_host_tool",
        mock.Mock(side_effect=FileNotFoundError("nsenter missing")),
    )
    with pytest.raises(ExecError, match="nsenter missing") as error:
        runner.dnsmasq_via_nsenter(
            "my-ctr", str(FAKE_STATE_DIR / "dnsmasq.conf"), binary=DNSMASQ_SBIN, pid="999"
        )
    assert error.value.rc == 127
    subprocess_run.assert_not_called()


def test_podman_inspect_returns_stripped_output(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """podman_inspect strips whitespace from inspect output."""
    subprocess_run.return_value = _completed(stdout="  12345  \n")
    result = runner.podman_inspect("my-ctr", "{{.State.Pid}}")
    assert subprocess_run.call_args[0][0] == [
        "podman",
        "inspect",
        "--format",
        "{{.State.Pid}}",
        "my-ctr",
    ]
    assert result == "12345"


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        pytest.param(
            f"{TEST_IP1}\n{TEST_IP2}\n{IPV6_CLOUDFLARE}\n",
            [TEST_IP1, TEST_IP2, IPV6_CLOUDFLARE],
            id="ipv4-and-ipv6",
        ),
        pytest.param(
            f"{ALIAS_DOMAIN}\n{TEST_IP1}\n{IPV6_CLOUDFLARE}\n",
            [TEST_IP1, IPV6_CLOUDFLARE],
            id="filters-non-ip-lines",
        ),
        pytest.param(
            f"\n{TEST_IP1}\n\n{TEST_IP2}\n\n",
            [TEST_IP1, TEST_IP2],
            id="skips-blank-lines",
        ),
    ],
)
def test_lookup_all_filters_output(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    stdout: str,
    expected: list[str],
) -> None:
    """lookup_all() keeps only parsed IP addresses from subprocess output."""
    subprocess_run.return_value = _completed(stdout=stdout)
    assert runner.lookup_all(TEST_DOMAIN) == expected


def test_lookup_all_returns_empty_on_failure(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """lookup_all() returns an empty list when dig fails under check=False."""
    subprocess_run.return_value = _completed(rc=1)
    assert runner.lookup_all(NONEXISTENT_DOMAIN) == []


def test_lookup_all_raises_when_binary_missing(
    runner: SubprocessRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """lookup_all() raises LookupToolNotFoundError when neither tool is on PATH."""
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda name, path=None: None)
    with pytest.raises(LookupToolNotFoundError, match="no DNS lookup tool found"):
        runner.lookup_all(TEST_DOMAIN)


def test_lookup_all_uses_single_query(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """lookup_all() uses a single subprocess for both A and AAAA lookups."""
    subprocess_run.return_value = _completed(stdout=f"{TEST_IP1}\n")
    runner.lookup_all(TEST_DOMAIN)
    cmd = subprocess_run.call_args[0][0]
    assert "A" in cmd
    assert "AAAA" in cmd


def test_lookup_all_falls_back_to_drill(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without dig, lookup_all() runs drill once per record type and merges."""
    monkeypatch.setattr(
        "terok_shield.run.find_host_tool", lambda name: DRILL_BINARY if name == "drill" else None
    )
    subprocess_run.side_effect = [
        _completed(stdout=f"{TEST_IP1}\n"),
        _completed(stdout=f"{IPV6_VERBOSE_CANONICAL}\n"),
    ]

    assert runner.lookup_all(TEST_DOMAIN) == [TEST_IP1, IPV6_VERBOSE_CANONICAL]

    commands = [call.args[0] for call in subprocess_run.call_args_list]
    assert [cmd[0] for cmd in commands] == ["drill", "drill"]
    assert [cmd[-1] for cmd in commands] == ["A", "AAAA"]
    assert all("-Q" in cmd and TEST_DOMAIN in cmd for cmd in commands)


# ── find_nft tests ───────────────────────────────────────


def test_find_nft_returns_path_from_which(monkeypatch: pytest.MonkeyPatch) -> None:
    """find_nft() returns the PATH result when shutil.which succeeds."""
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda _name, path=None: NFT_BINARY)
    assert find_nft() == NFT_BINARY


def test_find_nft_does_not_add_sbin(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tool missing from the user's PATH stays missing."""
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda name: None)
    assert find_nft() == ""


def test_find_nft_returns_empty_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """find_nft() returns empty string when nft is not found anywhere."""
    monkeypatch.setattr("terok_shield.run.find_host_tool", lambda _name, path=None: None)
    assert find_nft() == ""


def test_subprocess_runner_raises_when_nft_missing() -> None:
    """SubprocessRunner raises NftNotFoundError with install instructions when nft is missing."""
    with mock.patch("terok_shield.run.find_nft", return_value=""):
        with pytest.raises(NftNotFoundError, match="nft binary not found"):
            SubprocessRunner()


def test_getent_hosts_queries_both_families(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """Both address families are queried explicitly and results merge.

    Plain ``getent hosts`` stops at the first family glibc resolves
    (AAAA for dual-stack names), which left allow_v4 empty when dig was
    broken (terok#1119) -- the fallback must ask v4 and v6 separately.
    """
    subprocess_run.side_effect = [
        _completed(stdout=f"{TEST_IP1}   STREAM {TEST_DOMAIN}\n{TEST_IP1}   DGRAM  \n"),
        _completed(stdout=f"2606:4700:4700::1111 STREAM {TEST_DOMAIN}\n"),
    ]
    assert runner.getent_hosts(TEST_DOMAIN) == [TEST_IP1, "2606:4700:4700::1111"]
    databases = [call.args[0][1] for call in subprocess_run.call_args_list]
    assert databases == ["ahostsv4", "ahostsv6"]


def test_getent_hosts_skips_non_stream_and_junk_lines(
    runner: SubprocessRunner,
    subprocess_run: mock.Mock,
) -> None:
    """Only STREAM rows with valid addresses count; duplicates collapse."""
    subprocess_run.side_effect = [
        _completed(
            stdout=f"{TEST_IP1} STREAM a\n{TEST_IP1} STREAM b\nnot-an-ip STREAM c\nbare-line\n"
        ),
        _completed(stdout=""),
    ]
    assert runner.getent_hosts(TEST_DOMAIN) == [TEST_IP1]
