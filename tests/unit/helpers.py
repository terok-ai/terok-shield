# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shared helper utilities for unit tests."""

from __future__ import annotations

import contextlib
import json
import signal
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest


@contextlib.contextmanager
def ends_within(seconds: int) -> Iterator[None]:
    """Fail when the block hangs: the alarm interrupts whatever the main thread waits for."""

    def still_running(_signum: int, _frame: object) -> None:
        pytest.fail(f"still running after {seconds} s")

    previous = signal.signal(signal.SIGALRM, still_running)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def write_lines(path: Path, lines: Sequence[str]) -> Path:
    """Write non-empty *lines* to *path* with a trailing newline when needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines)
    path.write_text(f"{content}\n" if content else "")
    return path


def write_jsonl(path: Path, entries: Sequence[Mapping[str, Any] | str]) -> Path:
    """Write JSONL *entries* to *path* and return the written path."""
    rendered = [json.dumps(entry) if isinstance(entry, Mapping) else entry for entry in entries]
    return write_lines(path, rendered)
