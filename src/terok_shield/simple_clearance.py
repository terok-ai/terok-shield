# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Terminal-based clearance fallback for hosts without a clearance hub.

``simple-clearance`` is the stripped-down sibling of the full Clearance
flow: instead of desktop notifications and a TUI fed by a hub, it prompts
the operator on a terminal for each blocked connection.  Verdicts are
applied by shelling out to the audited ``terok-shield allow|deny`` CLI, so
the trust boundary is identical.

The reader that the OCI hook started for the container reports to a socket.
The fallback listens there in the place of a hub, so it refuses to run while
one does.  For a container whose reader does not run it starts one, for the
session only.
"""

from __future__ import annotations

import contextlib
import json
import os
import select
import signal
import socket
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from ._hub_events import hub_listens, listen_as_hub
from .paths import reader_script_path
from .state import StateBundle
from .subprocess_env import child_process_env

#: How long the session's reader may take to end by itself.  It looks for the request once a second.
_READER_EXIT_TIMEOUT_S = 3.0

# ── Entry point ──────────────────────────────────────────


def run_simple_clearance(state_dir: Path, container: str) -> None:
    """Run the terminal clearance fallback for *container*.

    Refuses to start while a clearance hub or another terminal listens for
    the container's events: the operator answers there.

    Args:
        state_dir: Per-container shield state directory.
        container: Container name.
    """
    container_id = StateBundle(state_dir).read_container_id()
    if container_id is not None and hub_listens(container_id):
        print(
            f"The blocked connections of {container} already go to a clearance hub or to "
            "another terminal, so answer them there. `terok clearance` shows those of a hub.",
            file=sys.stderr,
        )
        raise SystemExit(1)

    session = ClearanceSession(state_dir=state_dir, container=container)
    if container_id is not None and _reader_runs(state_dir):
        with listen_as_hub(container_id) as hub:
            session.run(hub)
    else:
        session.run()


def _reader_runs(state_dir: Path) -> bool:
    """Whether the reader that the OCI hook started for the container runs, and reports to a hub."""
    try:
        pid = int(StateBundle(state_dir).reader_pid.read_text())
        command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError):
        return False
    return os.fsencode(state_dir.resolve()) in command and b"--emit=socket" in command


# ── Session ──────────────────────────────────────────────


@dataclass
class _Pending:
    """A blocked connection awaiting the operator's verdict."""

    request_id: str
    dest: str
    port: int
    domain: str


class ClearanceSession:
    """Drive the terminal clearance loop for a single container.

    Owns the operator prompt UI, the verdict subprocess calls, and the reader
    when the container has none.  Lives until the reader ends or the operator
    interrupts with Ctrl-C.
    """

    def __init__(self, *, state_dir: Path, container: str) -> None:
        """Prepare the session — it starts in [`run`][terok_shield.simple_clearance.ClearanceSession.run]."""
        self._state_dir = state_dir
        self._container = container
        self._queue: list[_Pending] = []
        self._stop_requested = False

    def run(self, hub: socket.socket | None = None) -> None:
        """Prompt for each blocked connection, until the operator stops or no reader is left.

        The container's reader reports them over a connection to *hub*.
        Without it the session starts a reader of its own, and ends it too.
        """
        self._install_signal_handlers()
        reader = None if hub else self._spawn_reader()
        print("Watching for blocked connections... (Ctrl-C to stop)\n", flush=True)
        try:
            self._event_loop(hub, reader.stdout if reader else None)
        finally:
            if reader:
                self._shutdown_reader(reader)

    def _spawn_reader(self) -> subprocess.Popen:
        """Start the NFLOG reader in JSON mode, as a process group of its own."""
        reader = reader_script_path()
        if not reader.exists():
            print(f"Error: NFLOG reader script missing at {reader}", file=sys.stderr)
            raise SystemExit(1)
        return subprocess.Popen(  # nosec B603
            [
                sys.executable,
                "-I",
                str(reader),
                str(self._state_dir),
                self._container,
                "--emit=json",
            ],
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            bufsize=1,
            start_new_session=True,
        )

    def _shutdown_reader(self, reader: subprocess.Popen) -> None:
        """End every process of the reader, so that its NFLOG group is free again.

        The one that holds the group is a descendant of *reader*.  All of them
        hold the pipe, so its end says that they are gone.
        """
        for signum in (signal.SIGTERM, signal.SIGKILL):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(reader.pid, signum)
            with contextlib.suppress(subprocess.TimeoutExpired):
                reader.communicate(timeout=_READER_EXIT_TIMEOUT_S)
                return

    def _event_loop(self, hub: socket.socket | None, stream: IO[str] | None) -> None:
        """Take events from the connections to *hub* or from *stream*, and verdicts from stdin."""
        typed = ""
        partial: dict[socket.socket | IO[str], str] = {stream: ""} if stream else {}
        with contextlib.ExitStack() as connections:
            while partial or (hub and _reader_runs(self._state_dir)):
                watched = [*partial, sys.stdin, *([hub] if hub else [])]
                readable, _, _ = select.select(watched, [], [], 0.5)
                if self._stop_requested:
                    return
                for source in readable:
                    if source is hub:
                        partial[connections.enter_context(hub.accept()[0])] = ""
                    elif source is sys.stdin:
                        typed, ended = self._drain_stdin(source.fileno(), typed)
                        if ended:
                            return
                    else:
                        buf, ended = self._drain_reader(source.fileno(), partial.pop(source))
                        if ended:
                            source.close()
                        else:
                            partial[source] = buf
        print(
            f"\nThe reader of {self._container} has ended, "
            "so nothing reports its blocked connections any more.",
            file=sys.stderr,
        )

    def _drain_reader(self, reader_fd: int, buf: str) -> tuple[str, bool]:
        """Dispatch the reader-side events that have arrived; carry over partials."""
        buf, eof = _read_into_buffer(reader_fd, buf)
        for line in _drain_lines(buf):
            self._handle_reader_event(line)
        return _tail_partial(buf), eof

    def _drain_stdin(self, stdin_fd: int, buf: str) -> tuple[str, bool]:
        """Dispatch the operator keystrokes that have arrived; carry over partials."""
        buf, eof = _read_into_buffer(stdin_fd, buf)
        for line in _drain_lines(buf):
            self._handle_operator_input(line.strip())
        return _tail_partial(buf), eof

    def _handle_reader_event(self, line: str) -> None:
        """Enqueue a pending event and prompt if it's the head of the queue."""
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return
        if not isinstance(event, dict) or event.get("type") != "pending":
            return
        pending = _Pending(
            request_id=str(event.get("id", "")),
            dest=str(event.get("dest", "")),
            port=int(event.get("port", 0)),
            domain=str(event.get("domain", "")),
        )
        self._queue.append(pending)
        if len(self._queue) > 1:
            label = f"{pending.dest} ({pending.domain})" if pending.domain else pending.dest
            print(f"\n[BLOCKED] {label} :{pending.port} (queued)", flush=True)
        self._prompt_head()

    def _handle_operator_input(self, line: str) -> None:
        """Map operator keystrokes to accept/deny; apply to the head of queue."""
        action = _INPUT_MAP.get(line.lower())
        if action is None:
            print("  Unknown input. Type 'a' to allow or 'd' to deny.", flush=True)
            self._prompt_head()
            return
        if not self._queue:
            return
        head = self._queue[0]
        ok, reason = self._apply_verdict(head, action)
        if ok:
            self._queue.pop(0)
            mark = "\u2713" if action == "allow" else "\u2717"
            verb = "allowed" if action == "allow" else "denied"
            label = f"{head.dest} ({head.domain})" if head.domain else head.dest
            print(f"  {mark} {verb} {label}")
        else:
            because = f": {reason}" if reason else ""
            print(f"  ! verdict failed for {head.dest}{because} (retry with a/d)")
        self._prompt_head()

    def _apply_verdict(self, pending: _Pending, action: str) -> tuple[bool, str]:
        """Apply *action* to *pending* by shelling out to ``terok-shield <action>``.

        Returns whether the verdict took and, when it did not, the last line
        the verb wrote to stderr \u2014 a security-tier refusal says there why
        retrying the allow cannot help and what can, so the operator must see
        it rather than a bare failure.
        """
        # Under Nix (and other setups where ``sys.executable`` is a wrapper
        # that normally rewrites the env on startup) spawning ``python -m
        # terok_shield.cli`` from inside a running terok_shield process
        # bypasses that wrapper, and the child can't find the ``terok_shield``
        # package on its import path.  ``child_process_env`` threads the
        # parent's ``sys.path`` through as ``PYTHONPATH`` so the subprocess
        # resolves the same install this process is running from.
        result = subprocess.run(  # nosec B603
            [sys.executable, "-m", "terok_shield.cli", action, self._container, pending.dest],
            check=False,
            capture_output=True,
            env=child_process_env(),
        )
        if result.returncode == 0:
            return True, ""
        lines = (result.stderr or b"").decode(errors="replace").strip().splitlines()
        last = lines[-1] if lines else ""
        return False, "".join(ch if ch.isprintable() else "?" for ch in last)

    def _prompt_head(self) -> None:
        """Print the allow/deny prompt for the head-of-queue pending event."""
        if not self._queue:
            return
        head = self._queue[0]
        label = f"{head.dest} ({head.domain})" if head.domain else head.dest
        print(f"[BLOCKED] {label} :{head.port} \u2014 allow/deny? ", end="", flush=True)

    def _install_signal_handlers(self) -> None:
        """Arrange a clean exit on Ctrl-C, on a request to end, and when the terminal closes."""
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, self._on_stop_signal)

    def _on_stop_signal(self, _signum: int, _frame: object) -> None:
        """Flip the stop flag — the select loop picks it up on the next tick."""
        self._stop_requested = True


# ── Operator-input vocabulary ────────────────────────────

_INPUT_MAP: dict[str, str] = {
    "a": "allow",
    "allow": "allow",
    "d": "deny",
    "deny": "deny",
}


# ── Buffer helpers ───────────────────────────────────────


def _read_into_buffer(fd: int, buf: str) -> tuple[str, bool]:
    """Append readable bytes from *fd* to *buf*; returns the buffer and EOF flag.

    A stream that fails has ended too: the terminal is gone, or a peer was killed.
    """
    try:
        data = os.read(fd, 4096)
    except OSError:
        return buf, True
    if not data:
        return buf, True
    return buf + data.decode("utf-8", errors="replace"), False


def _drain_lines(buf: str) -> list[str]:
    """Split *buf* into complete lines; the partial suffix stays in the buffer."""
    if "\n" not in buf:
        return []
    parts = buf.split("\n")
    return [p for p in parts[:-1] if p]


def _tail_partial(buf: str) -> str:
    """Return the partial trailing segment after the last newline."""
    if "\n" not in buf:
        return buf
    return buf.rsplit("\n", 1)[-1]
