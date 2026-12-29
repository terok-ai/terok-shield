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
import threading
from collections.abc import Iterator
from io import FileIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from terok_shield import simple_clearance
from terok_shield._hub_events import HubPlace, _per_container_hub_socket, listen_as_hub
from terok_shield.config import ANNOTATION_STATE_DIR_KEY
from terok_shield.hooks.install import HooksInstaller, _write_role_files
from terok_shield.paths import reader_script_path
from terok_shield.resources import nflog_reader
from terok_shield.state import StateBundle

from ..testfs import FAKE_STATE_DIR, PROC_DIR
from ..testnet import TEST_DOMAIN, TEST_DOMAIN_ATTACK, TEST_IP1, TEST_IP2
from .helpers import ends_within

_CONTAINER = "c1"
_CONTAINER_ID = "0123456789ab"


def _session(state_dir: Path) -> simple_clearance.ClearanceSession:
    """Build a session of the one container of these tests."""
    return simple_clearance.ClearanceSession(
        state_dir=state_dir, container=_CONTAINER, container_id=_CONTAINER_ID
    )


def _event(**changed: object) -> str:
    """Return a blocked connection as the reader reports it, on its own line."""
    event = {"type": "pending", "id": "1", "dest": TEST_IP1, "port": 443, "domain": ""}
    return f"{json.dumps(event | changed)}\n"


@pytest.fixture
def keyboard(monkeypatch: pytest.MonkeyPatch) -> Iterator[FileIO]:
    """What the operator types on: the other end of the terminal's stdin."""
    terminal, keys = os.pipe()
    with open(terminal) as stdin, open(keys, "wb", buffering=0) as keyboard:
        monkeypatch.setattr(sys, "stdin", stdin)
        yield keyboard


@pytest.fixture
def verdicts(keyboard: FileIO, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """The verdicts of an operator who allows each block, and leaves when none is left."""
    prompt = simple_clearance.ClearanceSession._prompt_head
    given: list[tuple[str, str]] = []

    def answered(session: simple_clearance.ClearanceSession) -> None:
        prompt(session)
        keyboard.write(b"a\n") if session._queue else keyboard.close()

    def applied(
        _session: simple_clearance.ClearanceSession,
        pending: simple_clearance._Pending,
        action: str,
    ) -> tuple[bool, str]:
        given.append((action, pending.dest))
        return True, ""

    monkeypatch.setattr(simple_clearance.ClearanceSession, "_prompt_head", answered)
    monkeypatch.setattr(simple_clearance.ClearanceSession, "_apply_verdict", applied)
    return given


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Give the sockets a short path, bound each session, and put its signal handlers back."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    signums = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    handlers = [signal.getsignal(signum) for signum in signums]
    with ends_within(30):
        yield
    for signum, handler in zip(signums, handlers, strict=True):
        signal.signal(signum, handler)


# ── Entry point ───────────────────────────────────────────────────────

#: A reader that reports one block as soon as somebody takes it.
_READER = f"""
import sys, time
sys.path.insert(0, {str(Path(nflog_reader.__file__).parent)!r})
import nflog_reader

container_id = sys.argv[2]
block = nflog_reader.BlockedEvent(
    container=container_id, request_id="1", dest={TEST_IP1!r}, port=443, proto=6, domain=""
)
emitter = nflog_reader.SocketEmitter(nflog_reader._resolve_hub_socket_path(container_id))
while not emitter.connection_blocked(block):
    time.sleep(0.01)
time.sleep(60)
"""


def _run_hook(state_dir: Path, stage: str) -> None:
    """Run the installed hook as podman does it for the container."""
    annotations = {ANNOTATION_STATE_DIR_KEY: str(state_dir)}
    subprocess.run(
        [sys.executable, "-I", HooksInstaller().reader_entrypoint, stage],
        input=json.dumps({"id": _CONTAINER_ID, "annotations": annotations}),
        text=True,
        check=True,
    )


@pytest.mark.usefixtures("host")
class TestRunSimpleClearance:
    """The fallback takes the place of a hub, never that of the container's reader."""

    @pytest.fixture(autouse=True)
    def _container(self, host: None, tmp_path: Path) -> Iterator[None]:
        """A container that has started under the installed hooks, and has lost its reader."""
        hooks = HooksInstaller().target_dir
        hooks.mkdir(parents=True)
        _write_role_files(hooks)
        reader_script_path().parent.mkdir(parents=True, exist_ok=True)
        reader_script_path().write_text(_READER)
        StateBundle(tmp_path).container_id.write_text(f"{_CONTAINER_ID}\n")
        yield
        _run_hook(tmp_path, "poststop")

    def test_takes_the_place_of_the_hub(
        self, tmp_path: Path, verdicts: list[tuple[str, str]]
    ) -> None:
        """The container's reader reports to the terminal, and runs on after it."""
        _run_hook(tmp_path, "createRuntime")
        reader = StateBundle(tmp_path).reader_pid.read_text()

        simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert verdicts == [("allow", TEST_IP1)]
        assert StateBundle(tmp_path).reader_pid.read_text() == reader
        assert simple_clearance._reader_runs(tmp_path, _CONTAINER_ID)
        assert not _per_container_hub_socket(_CONTAINER_ID).exists()

    def test_gives_a_container_its_reader_back(
        self, tmp_path: Path, verdicts: list[tuple[str, str]]
    ) -> None:
        """It knows the task as before, outlives the terminal, and ends with the container."""
        task = str(tmp_path / "task.json")
        (tmp_path / "meta_path").write_text(task)

        simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

        assert verdicts == [("allow", TEST_IP1)]
        assert simple_clearance._reader_runs(tmp_path, _CONTAINER_ID)
        assert StateBundle(tmp_path).reader_log.exists()
        reader = PROC_DIR / StateBundle(tmp_path).reader_pid.read_text().strip() / "cmdline"
        assert task.encode() in reader.read_bytes()
        _run_hook(tmp_path, "poststop")
        assert not simple_clearance._reader_runs(tmp_path, _CONTAINER_ID)

    def test_ends_with_the_reader(
        self, tmp_path: Path, keyboard: FileIO, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A terminal that nobody reports to would look as if nothing were blocked."""
        monkeypatch.setattr(
            simple_clearance.ClearanceSession,
            "_prompt_head",
            lambda _session: _run_hook(tmp_path, "poststop"),
        )
        with pytest.raises(RuntimeError, match=f"reader has ended .*{tmp_path / 'reader.log'}"):
            simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)

    def test_refuses_while_somebody_listens(self, tmp_path: Path) -> None:
        """The operator answers there, and that hub or terminal keeps its socket."""
        with listen_as_hub(_CONTAINER_ID) as first:
            with pytest.raises(RuntimeError, match="`terok clearance`"):
                simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)
            assert first.is_held

    def test_refuses_a_container_that_has_never_started(self, tmp_path: Path) -> None:
        """Nothing has said yet which socket its reader will report to."""
        StateBundle(tmp_path).container_id.unlink()
        with pytest.raises(RuntimeError, match="has not started under the shield yet"):
            simple_clearance.run_simple_clearance(tmp_path, _CONTAINER)


@pytest.mark.parametrize(
    ("command", "runs"),
    [
        pytest.param(["{state}", _CONTAINER_ID], True, id="its-reader"),
        pytest.param(["{state}-2", _CONTAINER_ID], False, id="of-another-container"),
        pytest.param(["{state}", _CONTAINER_ID[::-1]], False, id="of-an-earlier-container"),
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
        process.stdout.readline()  # until then /proc can show no command line for it
        StateBundle(tmp_path).reader_pid.write_text(f"{process.pid}\n")
        seen = simple_clearance._reader_runs(tmp_path, _CONTAINER_ID)
        process.kill()
    assert seen is runs
    assert not simple_clearance._reader_runs(tmp_path, _CONTAINER_ID)


# ── The session ───────────────────────────────────────────────────────


@pytest.mark.usefixtures("host")
class TestSession:
    """What a session makes of the events and the answers that reach it."""

    @pytest.fixture
    def place(self, host: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[HubPlace]:
        """The event socket of a container whose reader runs."""
        monkeypatch.setattr(simple_clearance, "_reader_runs", lambda *_container: True)
        with listen_as_hub(_CONTAINER_ID) as place:
            yield place

    @pytest.fixture
    def reader(self, place: HubPlace) -> Iterator[socket.socket]:
        """The reader's end of its connection."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as reader:
            reader.connect(str(place.path))
            yield reader

    def test_an_event_can_arrive_in_parts(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        verdicts: list[tuple[str, str]],
    ) -> None:
        """A connection is a stream, not a sequence of lines."""
        first, rest = _event().encode().split(b",", 1)
        reader.sendall(first)
        threading.Timer(0.1, reader.sendall, [b"," + rest]).start()

        _session(tmp_path).run(place)

        assert verdicts == [("allow", TEST_IP1)]

    def test_a_reader_can_connect_again(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        verdicts: list[tuple[str, str]],
    ) -> None:
        """What the first connection has left unfinished is lost, and spoils nothing."""
        reader.sendall(b'{"type": "pend')
        reader.close()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as again:
            again.connect(str(place.path))
            again.sendall(_event().encode())

            _session(tmp_path).run(place)

        assert verdicts == [("allow", TEST_IP1)]

    def test_an_answer_never_comes_before_its_question(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        keyboard: FileIO,
        verdicts: list[tuple[str, str]],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """What is typed at an empty prompt does not decide the connection that arrives with it."""
        prompt = simple_clearance.ClearanceSession._prompt_head

        def hasty(session: simple_clearance.ClearanceSession) -> None:
            if session._queue or len(verdicts) > 1:
                prompt(session)
            else:
                keyboard.write(b"d\n")
                reader.sendall(_event(dest=TEST_IP2).encode())

        monkeypatch.setattr(simple_clearance.ClearanceSession, "_prompt_head", hasty)
        reader.sendall(_event().encode())

        _session(tmp_path).run(place)

        assert verdicts == [("allow", TEST_IP1), ("allow", TEST_IP2)]

    @pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
    def test_a_signal_ends_it(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        keyboard: FileIO,
        monkeypatch: pytest.MonkeyPatch,
        signum: signal.Signals,
    ) -> None:
        """Ctrl-C, a request to end, and a terminal that closes leave the question open."""
        monkeypatch.setattr(
            simple_clearance.ClearanceSession,
            "_prompt_head",
            lambda _session: os.kill(os.getpid(), signum),
        )
        reader.sendall(_event().encode())
        session = _session(tmp_path)

        session.run(place)

        assert [pending.dest for pending in session._queue] == [TEST_IP1]

    def test_a_signal_ends_it_also_when_the_reader_ends_with_it(
        self,
        tmp_path: Path,
        place: HubPlace,
        keyboard: FileIO,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The operator has left, so the missing reader is no failure."""
        monkeypatch.setattr(simple_clearance, "_reader_runs", lambda *_container: False)
        threading.Timer(0.1, os.kill, [os.getpid(), signal.SIGTERM]).start()

        _session(tmp_path).run(place)

    def test_what_a_reader_sent_before_its_end_is_still_asked(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        verdicts: list[tuple[str, str]],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The session ends for want of a reader only when nothing is left to read."""
        monkeypatch.setattr(simple_clearance, "_reader_runs", lambda *_container: False)
        reader.sendall(_event().encode())
        reader.close()

        _session(tmp_path).run(place)

        assert verdicts == [("allow", TEST_IP1)]

    def test_a_connection_that_has_ended_is_closed(self, tmp_path: Path) -> None:
        """A session can outlast many of them."""
        ours, readers = socket.socketpair()
        readers.close()
        partial = {ours: "unfinished"}

        _session(tmp_path)._drain_events(partial, [ours])

        assert partial == {}
        assert ours.fileno() == -1

    @pytest.mark.parametrize("busy", [False, True], ids=["idle", "busy"])
    def test_gives_way_to_a_hub_that_comes_later(
        self,
        tmp_path: Path,
        place: HubPlace,
        reader: socket.socket,
        keyboard: FileIO,
        monkeypatch: pytest.MonkeyPatch,
        busy: bool,
    ) -> None:
        """New connections go there, so that the terminal would show no block any more."""
        if busy:  # each block brings the next one
            reader.sendall(_event().encode())
            monkeypatch.setattr(
                simple_clearance.ClearanceSession,
                "_prompt_head",
                lambda _session: reader.sendall(_event().encode()),
            )
        session = _session(tmp_path)
        place.path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as hub:
            hub.bind(str(place.path))
            hub.listen()
            with pytest.raises(RuntimeError, match="answer them there"):
                session.run(place)


# ── Event handling ────────────────────────────────────────────────────


class TestHandleReaderEvent:
    """Reader ``pending`` events enqueue a prompt; other types are ignored."""

    def test_pending_event_is_enqueued_and_prompts(
        self, tmp_path: Path, capsys: pytest.CaptureFixture
    ) -> None:
        session = _session(tmp_path)
        session._handle_reader_event(_event(domain=TEST_DOMAIN))
        assert len(session._queue) == 1
        assert session._queue[0].dest == TEST_IP1
        assert "[BLOCKED]" in capsys.readouterr().out

    def test_unknown_type_is_ignored(self, tmp_path: Path) -> None:
        session = _session(tmp_path)
        session._handle_reader_event('{"type":"container_started","container":"c1"}')
        assert session._queue == []

    @pytest.mark.parametrize(
        "line",
        [
            pytest.param("not json", id="no-json"),
            pytest.param('["pending"]', id="no-object"),
            pytest.param('{"type": "pending"}', id="no-fields"),
            pytest.param(_event(port=None), id="no-port"),
            pytest.param(_event(port="https"), id="port-by-name"),
            pytest.param(_event(port=float("inf")), id="endless-port"),
            pytest.param("[" * 100_000, id="endless-nesting"),
        ],
    )
    def test_a_line_that_is_no_event_is_ignored(self, tmp_path: Path, line: str) -> None:
        session = _session(tmp_path)
        session._handle_reader_event(line)
        assert session._queue == []

    def test_nothing_in_an_event_controls_the_terminal(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The name comes from the workload's own lookup, and any process can write a line."""
        session = _session(tmp_path)
        for _ in range(2):
            session._handle_reader_event(
                _event(dest=f"{TEST_IP1}\x1b[2J", domain=TEST_DOMAIN_ATTACK)
            )
        shown = capsys.readouterr().out
        assert shown.count(TEST_IP1) == 3
        assert "\x1b" not in shown

    def test_second_pending_is_queued_with_marker(
        self, tmp_path: Path, capsys: pytest.CaptureFixture
    ) -> None:
        session = _session(tmp_path)
        session._handle_reader_event(_event(port=80))
        capsys.readouterr()  # drain first prompt
        session._handle_reader_event(_event(id="2", dest=TEST_IP2))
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


# ── Drain helper (stdin) ──────────────────────────────────────────────


class TestDrainStdin:
    """``_drain_stdin`` takes what the operator typed."""

    def test_dispatches_stripped_input(self) -> None:
        session = _session(FAKE_STATE_DIR)
        with mock.patch.object(simple_clearance, "_read_into_buffer", return_value=("a\n", False)):
            session._handle_operator_input = mock.MagicMock()  # type: ignore[method-assign]
            session._drain_stdin(stdin_fd=0, buf="")
        session._handle_operator_input.assert_called_once_with("a")


# ── Signal handling ──────────────────────────────────────────────────


class TestSignalHandling:
    """Stop handler sets the flag; install wires every way to leave to it."""

    def test_on_stop_signal_sets_flag(self) -> None:
        session = _session(FAKE_STATE_DIR)
        assert session._stop_requested is False
        session._on_stop_signal(2, None)
        assert session._stop_requested is True

    def test_install_signal_handlers_registers_each(self) -> None:
        """Ctrl-C, a request to end, and a terminal that closes."""
        session = _session(FAKE_STATE_DIR)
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
