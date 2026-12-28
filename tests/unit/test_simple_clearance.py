# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the terminal clearance fallback CLI."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
from collections.abc import Iterator
from io import FileIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from terok_shield import simple_clearance
from terok_shield._hub_events import _per_container_hub_socket
from terok_shield.resources import nflog_reader
from terok_shield.state import StateBundle

from ..testnet import TEST_DOMAIN, TEST_IP1, TEST_IP2

_CONTAINER = "c1"


# ── Entry point ───────────────────────────────────────────────────────

_CONTAINER_ID = "0123456789ab"

#: A reader that reports one block, to a hub's socket or on stdout, as soon as somebody takes it.
#: Its first line says that it runs: until then ``/proc`` can show no command line for it.
_READER = f"""
import sys, time
sys.path.insert(0, {str(Path(nflog_reader.__file__).parent)!r})
import nflog_reader

print(flush=True)
(mode,) = (arg.removeprefix("--emit=") for arg in sys.argv if arg.startswith("--emit="))
block = nflog_reader.BlockedEvent(
    container=sys.argv[2], request_id="1", dest={TEST_IP1!r}, port=443, proto=6, domain=""
)
emitter = nflog_reader._select_emitter(mode, sys.argv[2])
while not emitter.connection_blocked(block):
    time.sleep(0.01)
time.sleep(60)
"""


class TestRunSimpleClearance:
    """The fallback takes the place of a hub, never that of the container's reader."""

    @pytest.fixture(autouse=True)
    def _host(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
        """A host with the reader installed, whose runtime directory has a short path."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        script = simple_clearance.reader_script_path()
        script.parent.mkdir(parents=True)
        script.write_text(_READER)
        handlers = {
            signum: signal.getsignal(signum)
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        }
        yield
        for signum, handler in handlers.items():
            signal.signal(signum, handler)

    @pytest.fixture
    def managed_reader(self, tmp_path: Path) -> Iterator[subprocess.Popen]:
        """The reader of the container, started and recorded as the OCI hook does it."""
        StateBundle(tmp_path).container_id.write_text(f"{_CONTAINER_ID}\n")
        script = simple_clearance.reader_script_path()
        argv = [sys.executable, "-I", script, tmp_path, _CONTAINER_ID, "--emit=socket"]
        with subprocess.Popen(argv, stdout=subprocess.PIPE, start_new_session=True) as reader:
            reader.stdout.readline()
            StateBundle(tmp_path).reader_pid.write_text(f"{reader.pid}\n")
            yield reader
            reader.kill()

    @pytest.fixture
    def keyboard(self, monkeypatch: pytest.MonkeyPatch) -> Iterator[FileIO]:
        """What the operator types on: the other end of the terminal's stdin."""
        terminal, keys = os.pipe()
        with open(terminal) as stdin, open(keys, "wb", buffering=0) as keyboard:
            monkeypatch.setattr(sys, "stdin", stdin)
            yield keyboard

    @pytest.fixture
    def verdicts(
        self, keyboard: FileIO, monkeypatch: pytest.MonkeyPatch
    ) -> Iterator[list[list[str]]]:
        """The verdicts of an operator who allows each block, and leaves when none is left."""
        prompt = simple_clearance.ClearanceSession._prompt_head

        def answered(session: simple_clearance.ClearanceSession) -> None:
            prompt(session)
            keyboard.write(b"a\n") if session._queue else keyboard.close()

        monkeypatch.setattr(simple_clearance.ClearanceSession, "_prompt_head", answered)
        given: list[list[str]] = []

        def verdict(command: list[str], **_options: object) -> SimpleNamespace:
            given.append(command[-3:])
            return SimpleNamespace(returncode=0, stderr=b"")

        with mock.patch.object(simple_clearance.subprocess, "run", side_effect=verdict):
            yield given

    def test_refuses_while_a_hub_listens(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The operator answers there, and the hub keeps its socket."""
        StateBundle(tmp_path).container_id.write_text(f"{_CONTAINER_ID}\n")
        path = _per_container_hub_socket(_CONTAINER_ID)
        path.parent.mkdir(parents=True)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as hub:
            hub.bind(str(path))
            hub.listen(1)
            with pytest.raises(SystemExit) as stopped:
                simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert stopped.value.code == 1
        assert "`terok clearance`" in capsys.readouterr().err
        assert path.exists()

    def test_takes_the_place_of_the_hub(
        self, tmp_path: Path, managed_reader: subprocess.Popen, verdicts: list[list[str]]
    ) -> None:
        """The container's reader reports to the terminal, and runs on after it."""
        simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert verdicts == [["allow", _CONTAINER, TEST_IP1]]
        assert managed_reader.poll() is None
        assert not _per_container_hub_socket(_CONTAINER_ID).exists()

    @pytest.mark.parametrize("recorded_id", [None, _CONTAINER_ID])
    def test_starts_a_reader_for_a_container_that_has_none(
        self, tmp_path: Path, verdicts: list[list[str]], recorded_id: str | None
    ) -> None:
        """It reports on stdout, and ends with the session."""
        if recorded_id:
            StateBundle(tmp_path).container_id.write_text(f"{recorded_id}\n")
        spawn = simple_clearance.ClearanceSession._spawn_reader
        started: list[subprocess.Popen] = []

        def spawning(session: simple_clearance.ClearanceSession) -> subprocess.Popen:
            started.append(spawn(session))
            return started[-1]

        with mock.patch.object(simple_clearance.ClearanceSession, "_spawn_reader", spawning):
            simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert verdicts == [["allow", _CONTAINER, TEST_IP1]]
        assert [reader.returncode for reader in started] == [-signal.SIGTERM]
        assert not _per_container_hub_socket(_CONTAINER_ID).parent.exists()

    def test_ends_with_the_containers_reader(
        self,
        tmp_path: Path,
        managed_reader: subprocess.Popen,
        keyboard: FileIO,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A terminal that nobody reports to would look as if nothing were blocked."""
        prompt = simple_clearance.ClearanceSession._prompt_head

        def stopping(session: simple_clearance.ClearanceSession) -> None:
            prompt(session)
            managed_reader.kill()

        with mock.patch.object(simple_clearance.ClearanceSession, "_prompt_head", stopping):
            simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert f"The reader of {_CONTAINER} has ended" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("command", "runs"),
    [
        pytest.param(["{state}", _CONTAINER_ID, "--emit=socket"], True, id="its-reader"),
        pytest.param(["{state}", _CONTAINER_ID, "--emit=json"], False, id="another-terminal"),
        pytest.param(["{state}-2", _CONTAINER_ID, "--emit=socket"], False, id="another-container"),
        pytest.param([], False, id="a-recycled-pid"),
    ],
)
def test_reader_runs_only_when_it_reports_for_the_container(
    tmp_path: Path, command: list[str], runs: bool
) -> None:
    """``reader.pid`` can outlive its reader, and its number can be given to any process."""
    argv = [sys.executable, "-c", "import time; print(flush=True); time.sleep(60)"]
    argv += [arg.format(state=tmp_path) for arg in command]
    with subprocess.Popen(argv, stdout=subprocess.PIPE) as process:
        process.stdout.readline()
        StateBundle(tmp_path).reader_pid.write_text(f"{process.pid}\n")
        seen = simple_clearance._reader_runs(tmp_path)
        process.kill()
    assert seen is runs
    assert not simple_clearance._reader_runs(tmp_path)


# ── Event handling ────────────────────────────────────────────────────


def _session(tmp_path: Path) -> simple_clearance.ClearanceSession:
    """Build a session rooted under *tmp_path* with no reader attached."""
    return simple_clearance.ClearanceSession(state_dir=tmp_path, container=_CONTAINER)


class TestHandleReaderEvent:
    """Reader ``pending`` events enqueue a prompt; other types are ignored."""

    def test_pending_event_is_enqueued_and_prompts(
        self, tmp_path: Path, capsys: pytest.CaptureFixture
    ) -> None:
        session = _session(tmp_path)
        event = {
            "type": "pending",
            "id": f"{_CONTAINER}:1",
            "dest": TEST_IP1,
            "port": 443,
            "domain": TEST_DOMAIN,
        }
        session._handle_reader_event(json.dumps(event))
        assert len(session._queue) == 1
        assert session._queue[0].dest == TEST_IP1
        assert "[BLOCKED]" in capsys.readouterr().out

    def test_unknown_type_is_ignored(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        session._handle_reader_event('{"type":"container_started","container":"c1"}')
        assert session._queue == []

    @pytest.mark.parametrize("line", ["not json", '["pending"]'])
    def test_a_line_that_is_no_event_is_ignored(self, tmp_path: Path, line: str) -> None:
        session = _session(tmp_path)
        session._handle_reader_event(line)
        assert session._queue == []

    def test_second_pending_is_queued_with_marker(
        self, tmp_path: Path, capsys: pytest.CaptureFixture
    ) -> None:
        session = _session(tmp_path)
        session._handle_reader_event(
            json.dumps(
                {"type": "pending", "id": "c1:1", "dest": TEST_IP1, "port": 80, "domain": ""}
            )
        )
        capsys.readouterr()  # drain first prompt
        session._handle_reader_event(
            json.dumps(
                {"type": "pending", "id": "c1:2", "dest": TEST_IP2, "port": 443, "domain": ""}
            )
        )
        assert len(session._queue) == 2
        assert "queued" in capsys.readouterr().out


# ── Operator input ────────────────────────────────────────────────────


class TestHandleOperatorInput:
    """Operator keystrokes apply to the head of the queue via terok-shield allow/deny."""

    def _enqueue(self, session: simple_clearance.ClearanceSession) -> None:
        session._queue.append(
            simple_clearance._Pending(
                request_id="c1:1", dest=TEST_IP1, port=443, domain=TEST_DOMAIN
            )
        )

    def test_allow_invokes_shield_allow(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        self._enqueue(session)
        fake_result = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        with mock.patch.object(
            simple_clearance.subprocess, "run", return_value=fake_result
        ) as m_run:
            session._handle_operator_input("a")
        cmd = m_run.call_args[0][0]
        assert "allow" in cmd
        assert _CONTAINER in cmd
        assert TEST_IP1 in cmd
        assert session._queue == []

    def test_deny_invokes_shield_deny(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        self._enqueue(session)
        fake_result = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        with mock.patch.object(
            simple_clearance.subprocess, "run", return_value=fake_result
        ) as m_run:
            session._handle_operator_input("deny")
        cmd = m_run.call_args[0][0]
        assert "deny" in cmd

    def test_unknown_input_leaves_queue_intact(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        self._enqueue(session)
        with mock.patch.object(simple_clearance.subprocess, "run") as m_run:
            session._handle_operator_input("xyz")
        m_run.assert_not_called()
        assert len(session._queue) == 1

    def test_failed_verdict_keeps_entry_for_retry(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        self._enqueue(session)
        fake_result = SimpleNamespace(returncode=1, stdout=b"", stderr=b"")
        with mock.patch.object(simple_clearance.subprocess, "run", return_value=fake_result):
            session._handle_operator_input("a")
        assert len(session._queue) == 1

    def test_failed_verdict_shows_why(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A refused allow names its reason — the last stderr line — instead of a bare failure."""
        session = _session(tmp_path)
        self._enqueue(session)
        reason = f"Error: {TEST_IP1} is a security-tier address — break-glass only\x1b[0m"
        fake_result = SimpleNamespace(
            returncode=1, stdout=b"", stderr=f"warming up\n{reason}\n".encode()
        )
        with mock.patch.object(simple_clearance.subprocess, "run", return_value=fake_result):
            session._handle_operator_input("a")
        out = capsys.readouterr().out
        assert f"verdict failed for {TEST_IP1}: Error: {TEST_IP1} is a security-tier address" in out
        assert "\x1b" not in out
        assert "warming up" not in out

    def test_accept_on_empty_queue_is_silent_noop(self, tmp_path: Path) -> None:
        """``a``/``d`` with nothing queued is a no-op, not a crash."""
        session = _session(tmp_path)
        assert session._queue == []
        with mock.patch.object(simple_clearance.subprocess, "run") as m_run:
            session._handle_operator_input("a")
        m_run.assert_not_called()
        assert session._queue == []


# ── Buffer helpers ────────────────────────────────────────────────────


class TestBufferHelpers:
    """``_drain_lines`` + ``_tail_partial`` together implement line-buffered reads."""

    def test_complete_lines_are_drained(self) -> None:
        assert simple_clearance._drain_lines("a\nb\nc\n") == ["a", "b", "c"]

    def test_partial_trailing_segment_is_kept(self) -> None:
        assert simple_clearance._drain_lines("a\nb\npartial") == ["a", "b"]
        assert simple_clearance._tail_partial("a\nb\npartial") == "partial"

    def test_no_newline_drains_nothing(self) -> None:
        assert simple_clearance._drain_lines("partial") == []
        assert simple_clearance._tail_partial("partial") == "partial"


# ── Drain helpers (reader / stdin) ────────────────────────────────────


def _make_session() -> simple_clearance.ClearanceSession:
    """Test fixture: a bare ClearanceSession with no real subprocess."""
    return simple_clearance.ClearanceSession(state_dir=Path("/tmp/sd"), container="c1")


class TestDrainReader:
    """``_drain_reader`` takes what a reader sent, and its EOF."""

    def test_dispatches_complete_lines(self) -> None:
        session = _make_session()
        with mock.patch.object(simple_clearance, "_read_into_buffer", return_value=("x\n", False)):
            session._handle_reader_event = mock.MagicMock()  # type: ignore[method-assign]
            buf, eof = session._drain_reader(reader_fd=5, buf="")
        session._handle_reader_event.assert_called_once_with("x")
        assert buf == ""
        assert eof is False

    def test_eof_is_propagated(self) -> None:
        session = _make_session()
        with mock.patch.object(simple_clearance, "_read_into_buffer", return_value=("", True)):
            _, eof = session._drain_reader(reader_fd=5, buf="")
        assert eof is True


class TestDrainStdin:
    """``_drain_stdin`` takes what the operator typed, same contract as reader."""

    def test_dispatches_stripped_input(self) -> None:
        session = _make_session()
        with mock.patch.object(simple_clearance, "_read_into_buffer", return_value=("a\n", False)):
            session._handle_operator_input = mock.MagicMock()  # type: ignore[method-assign]
            session._drain_stdin(stdin_fd=0, buf="")
        session._handle_operator_input.assert_called_once_with("a")


# ── Reader spawn + shutdown ───────────────────────────────────────────


class TestSpawnReader:
    """Missing reader script exits with SystemExit; happy path returns Popen."""

    def test_missing_reader_script_exits(self) -> None:
        session = _make_session()
        with mock.patch.object(Path, "exists", return_value=False):
            with pytest.raises(SystemExit, match="1"):
                session._spawn_reader()

    def test_spawn_passes_expected_argv(self) -> None:
        session = simple_clearance.ClearanceSession(state_dir=Path("/sd"), container="cname")
        fake_proc = mock.MagicMock()
        with (
            mock.patch.object(Path, "exists", return_value=True),
            mock.patch.object(
                simple_clearance.subprocess, "Popen", return_value=fake_proc
            ) as popen,
        ):
            result = session._spawn_reader()
        assert result is fake_proc
        argv = popen.call_args[0][0]
        assert argv[-4:] == [
            str(simple_clearance.reader_script_path()),
            "/sd",
            "cname",
            "--emit=json",
        ]


class TestShutdownReader:
    """``_shutdown_reader`` ends the whole process group: the reader proper is a grandchild."""

    @pytest.mark.parametrize(
        ("at_start", "ended_by"),
        [
            pytest.param("", signal.SIGTERM, id="on-request"),
            pytest.param(
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)", signal.SIGKILL, id="by-force"
            ),
        ],
    )
    def test_no_process_of_the_reader_survives(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        at_start: str,
        ended_by: signal.Signals,
    ) -> None:
        """A survivor would hold the NFLOG group, and no other reader could take it."""
        script = tmp_path / "head.py"
        reader_proper = "import os, time; print(os.getpid(), flush=True); time.sleep(60)"
        script.write_text(
            f"import signal, subprocess, sys\n{at_start}\n"
            f"subprocess.run([sys.executable, '-c', {reader_proper!r}])\n"
        )
        monkeypatch.setattr(simple_clearance, "reader_script_path", lambda: script)
        monkeypatch.setattr(simple_clearance, "_READER_EXIT_TIMEOUT_S", 0.3)
        session = _session(tmp_path)
        head = session._spawn_reader()
        command_line = Path(f"/proc/{int(head.stdout.readline())}/cmdline")
        assert command_line.read_bytes()

        session._shutdown_reader(head)

        assert head.returncode == -ended_by
        # Until it is reaped, a process that has ended still has the file, but it is empty.
        assert not command_line.exists() or not command_line.read_bytes()


# ── Signal handling ──────────────────────────────────────────────────


class TestSignalHandling:
    """Stop handler sets the flag; install wires every way to leave to it."""

    def test_on_stop_signal_sets_flag(self) -> None:
        session = _make_session()
        assert session._stop_requested is False
        session._on_stop_signal(2, None)
        assert session._stop_requested is True

    def test_install_signal_handlers_registers_each(self) -> None:
        """Ctrl-C, a request to end, and a terminal that closes."""
        session = _make_session()
        installed: list[int] = []
        with mock.patch.object(
            simple_clearance.signal, "signal", side_effect=lambda sig, _h: installed.append(sig)
        ):
            session._install_signal_handlers()
        assert installed == [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]


# ── Read-into-buffer ─────────────────────────────────────────────────


class TestReadIntoBuffer:
    """``_read_into_buffer`` is the one place we touch raw fds."""

    def test_eof_returns_original_buffer_and_eof_true(self) -> None:
        with mock.patch.object(simple_clearance.os, "read", return_value=b""):
            buf, eof = simple_clearance._read_into_buffer(fd=3, buf="head")
        assert (buf, eof) == ("head", True)

    def test_chunk_is_appended(self) -> None:
        with mock.patch.object(simple_clearance.os, "read", return_value=b"x\n"):
            buf, eof = simple_clearance._read_into_buffer(fd=3, buf="head")
        assert (buf, eof) == ("headx\n", False)

    def test_a_failed_read_is_the_end_of_the_stream(self) -> None:
        """A terminal that is gone stays readable, and every read of it fails."""
        with mock.patch.object(simple_clearance.os, "read", side_effect=OSError):
            buf, eof = simple_clearance._read_into_buffer(fd=3, buf="head")
        assert (buf, eof) == ("head", True)
