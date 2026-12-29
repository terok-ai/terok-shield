# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Terminal-based clearance fallback for hosts without a clearance hub.

``simple-clearance`` is the stripped-down sibling of the full Clearance
flow: instead of desktop notifications and a TUI fed by a hub, it prompts
the operator on a terminal for each blocked connection.  Verdicts are
applied by shelling out to the audited ``terok-shield allow|deny`` CLI, so
the trust boundary is identical.

The container's reader reports to a socket.  The fallback listens there in
the place of a hub: it refuses to run beside one, and gives way to one that
starts later.  A container whose reader does not run gets it back first.
"""

from __future__ import annotations

import json
import os
import select
import signal
import socket
import subprocess  # nosec B404
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ._hub_events import HubPlace, listen_as_hub
from ._wire_sanitize import sanitize
from .config import ANNOTATION_STATE_DIR_KEY
from .hooks.install import HooksInstaller
from .resources._oci_state import read_meta_path
from .state import StateBundle
from .subprocess_env import child_process_env

# ── Entry point ──────────────────────────────────────────


def run_simple_clearance(state_dir: Path, container: str) -> None:
    """Prompt for the blocked connections of *container*, until the operator leaves.

    Args:
        state_dir: Per-container shield state directory.
        container: Container name.

    Raises:
        RuntimeError: When they do not come here, from the start or at some
            point: a clearance hub or another terminal gets them, or the
            container has no reader to report them.
    """
    container_id = StateBundle(state_dir).read_container_id()
    if container_id is None:
        raise RuntimeError(f"{container} has not started under the shield yet")
    session = ClearanceSession(state_dir=state_dir, container=container, container_id=container_id)
    with listen_as_hub(container_id) as place:
        if not place.is_held:
            raise RuntimeError(_answered_elsewhere(container))
        if not _reader_runs(state_dir, container_id):
            _start_reader(state_dir, container_id)
        session.run(place)


def _answered_elsewhere(container: str) -> str:
    """Tell the operator where the blocked connections of *container* go."""
    return (
        f"a clearance hub or another terminal gets the blocked connections of {container}, "
        "so answer them there; `terok clearance` shows those of a hub"
    )


# ── The container's reader ───────────────────────────────


def _reader_runs(state_dir: Path, container_id: str) -> bool:
    """Whether the reader of the container runs, which reports to the socket of *container_id*."""
    try:
        pid = int(StateBundle(state_dir).reader_pid.read_text())
        command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError):
        return False
    return {os.fsencode(state_dir.resolve()), container_id.encode()} <= set(command)


def _start_reader(state_dir: Path, container_id: str) -> None:
    """Have the OCI hook start the reader of the container once more.

    The reader belongs to the container, not to this terminal: it runs on
    after it, and the hook ends it with the container.  The hook says on
    stderr why it could not start one.
    """
    oci_state = {
        "id": container_id,
        "annotations": {
            ANNOTATION_STATE_DIR_KEY: str(state_dir.resolve()),
            "dossier.meta_path": read_meta_path(state_dir),
        },
    }
    subprocess.run(  # nosec B603
        [sys.executable, "-I", str(HooksInstaller().reader_entrypoint), "createRuntime"],
        input=json.dumps(oci_state),
        text=True,
        check=False,
    )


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

    Owns the operator prompt UI and the verdict subprocess calls.  Lives
    until the operator leaves (Ctrl-C, or the end of stdin), or until no
    event can come any more.
    """

    def __init__(self, *, state_dir: Path, container: str, container_id: str) -> None:
        """Prepare the session — it starts in [`run`][terok_shield.simple_clearance.ClearanceSession.run]."""
        self._state_dir = state_dir
        self._container = container
        self._container_id = container_id
        self._queue: list[_Pending] = []
        self._stop_requested = False

    def run(self, place: HubPlace) -> None:
        """Take events from the connections to *place*, and the operator's verdicts from stdin.

        Raises:
            RuntimeError: When no event can come any more.
        """
        self._install_signal_handlers()
        print("Watching for blocked connections... (Ctrl-C to stop)\n", flush=True)
        typed = ""
        partial: dict[socket.socket, str] = {}
        try:
            while not self._stop_requested:
                readable, _, _ = select.select([sys.stdin, place.listener, *partial], [], [], 0.5)
                self._check_events_can_come(place, idle=not readable)
                # What is typed already cannot answer an event that is not on the screen yet.
                if sys.stdin in readable:
                    typed = self._drain_stdin(sys.stdin.fileno(), typed)
                if place.listener in readable:
                    partial[place.listener.accept()[0]] = ""
                self._drain_events(partial, readable)
        finally:
            for connection in partial:
                connection.close()

    def _check_events_can_come(self, place: HubPlace, *, idle: bool) -> None:
        """Raise when another listener has *place*, or when there is no reader to connect to it.

        A reader that has ended counts only once the session is *idle*: what
        it sent before is still to be read.  Neither counts once the operator
        has ended the session.
        """
        if self._stop_requested:
            return
        if not place.is_held:
            reason = _answered_elsewhere(self._container)
        elif idle and not _reader_runs(self._state_dir, self._container_id):
            reason = (
                f"nothing reports the blocked connections of {self._container}: it has stopped, "
                f"or its reader has ended (see {StateBundle(self._state_dir).reader_log})"
            )
        else:
            return
        print(flush=True)
        raise RuntimeError(reason)

    def _drain_stdin(self, stdin_fd: int, buf: str) -> str:
        """Dispatch the operator keystrokes that have arrived; carry over partials.

        The end of stdin ends the session.
        """
        buf, eof = _read_into_buffer(stdin_fd, buf)
        for line in _drain_lines(buf):
            self._handle_operator_input(line.strip())
        if eof:
            self._stop_requested = True
        return _tail_partial(buf)

    def _drain_events(self, partial: dict[socket.socket, str], readable: Iterable[object]) -> None:
        """Dispatch the events that have arrived on *readable* connections; carry over partials.

        *partial* loses a connection that has ended.
        """
        for connection in partial.keys() & readable:
            buf, eof = _read_into_buffer(connection.fileno(), partial[connection])
            for line in _drain_lines(buf):
                self._handle_reader_event(line)
            partial[connection] = _tail_partial(buf)
            if eof:
                del partial[connection]
                connection.close()

    def _handle_reader_event(self, line: str) -> None:
        """Enqueue a pending event and prompt if it's the head of the queue.

        Every process of the user can write to the socket, so a line that is
        no event is dropped, and nothing in one reaches the terminal raw.
        """
        try:
            event = json.loads(line)
            if event["type"] != "pending":
                return
            pending = _Pending(
                request_id=str(event["id"]),
                dest=sanitize(str(event["dest"])),
                port=int(event["port"]),
                domain=sanitize(str(event["domain"])),
            )
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            return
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
