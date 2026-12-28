# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the standalone NFLOG reader resource.

The reader lives at ``src/terok_shield/resources/nflog_reader.py`` and is
shipped verbatim as a stdlib-only script.  It is also importable as
``terok_shield.resources.nflog_reader`` for unit coverage — no import
in the script itself requires anything outside the standard library.
"""

from __future__ import annotations

import json
import re
import socket
import struct
from pathlib import Path
from unittest import mock
from uuid import UUID

import pytest

from terok_shield.nft import constants as nft_constants
from terok_shield.nft.rules import RulesetBuilder
from terok_shield.resources import nflog_reader as reader
from terok_shield.state import StateBundle

from ..testfs import (
    AUDIT_FILENAME,
    DNSMASQ_LOG_FILENAME,
    EVENTS_RUNTIME_SUBPATH,
    FORBIDDEN_ABSOLUTE,
    FORBIDDEN_TRAVERSAL,
    INGESTER_SOCKET_FILENAME,
    READER_EVENTS_SOCK_FILENAME,
    RUN_USER_PREFIX,
)
from ..testnet import (
    DNSMASQ_DOMAIN,
    IPV6_LINK_LOCAL,
    IPV6_MCAST_ALL_ROUTERS,
    IPV6_MCAST_MLDV2,
    TEST_DOMAIN,
    TEST_DOMAIN_ATTACK,
    TEST_DOMAIN_MARKUP,
    TEST_IP1,
    TEST_IP2,
    TEST_IP3,
    TEST_IP99,
)

# ── Packet-format helpers (pure constructors for fixtures) ────────────


def _ipv4_tcp_packet(*, dest: str, port: int) -> bytes:
    """Build the minimal IPv4+TCP header bytes NFLOG will deliver to us."""
    ihl_words = 5  # 20-byte header
    version_ihl = (4 << 4) | ihl_words
    tcp_header = struct.pack("!HHIIBBHHH", 12345, port, 0, 0, (5 << 4), 0, 0, 0, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        ihl_words * 4 + len(tcp_header),
        0,
        0,
        64,
        socket.IPPROTO_TCP,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton(dest),
    )
    return ip_header + tcp_header


def _ipv6_udp_packet(*, dest: str, port: int) -> bytes:
    """Build the minimal IPv6+UDP header bytes NFLOG will deliver to us."""
    version_tc_flow = (6 << 28).to_bytes(4, "big")
    payload_len = (8).to_bytes(2, "big")
    next_header = bytes([socket.IPPROTO_UDP])
    hop_limit = bytes([64])
    src = socket.inet_pton(socket.AF_INET6, "::1")
    dst = socket.inet_pton(socket.AF_INET6, dest)
    ip_header = version_tc_flow + payload_len + next_header + hop_limit + src + dst
    udp_header = struct.pack("!HHHH", 12345, port, 8, 0)
    return ip_header + udp_header


def _nflog_message(prefix: str, payload: bytes) -> bytes:
    """Wrap a packet payload into one NFLOG-formatted netlink message."""
    attrs = _tlv(reader._NFULA_PREFIX, prefix.encode() + b"\x00") + _tlv(
        reader._NFULA_PAYLOAD, payload
    )
    nfgen = reader._NFGEN_HDR.pack(reader._AF_INET, 0, 0)
    body = nfgen + attrs
    nl_type = (reader._NFNL_SUBSYS_ULOG << 8) | reader._NFULNL_MSG_PACKET
    nl_header = reader._NLMSG_HDR.pack(reader._NLMSG_HDR.size + len(body), nl_type, 0, 0, 0)
    return nl_header + body


def _tlv(attr_type: int, value: bytes) -> bytes:
    """Encode one netlink TLV attribute (length-type-value with 4-byte align)."""
    nfa_len = reader._NFA_HDR.size + len(value)
    header = reader._NFA_HDR.pack(nfa_len, attr_type)
    padding = b"\x00" * ((4 - nfa_len % 4) % 4)
    return header + value + padding


# ── IP packet parsing ─────────────────────────────────────────────────


class TestExtractIpDest:
    """``_extract_ip_dest`` must surface the fields a blocked-connection event needs."""

    def test_ipv4_tcp_packet_yields_dest_proto_port(self) -> None:
        packet = _ipv4_tcp_packet(dest=TEST_IP1, port=443)
        assert reader._extract_ip_dest(packet) == (TEST_IP1, socket.IPPROTO_TCP, 443)

    def test_ipv6_udp_packet_yields_dest_proto_port(self) -> None:
        packet = _ipv6_udp_packet(dest="2001:db8::1", port=53)
        assert reader._extract_ip_dest(packet) == ("2001:db8::1", socket.IPPROTO_UDP, 53)

    def test_short_packet_returns_empty_tuple(self) -> None:
        assert reader._extract_ip_dest(b"\x00" * 10) == ("", 0, 0)

    def test_unknown_version_returns_empty_tuple(self) -> None:
        assert reader._extract_ip_dest(b"\x50" + b"\x00" * 40) == ("", 0, 0)

    def test_ipv4_with_invalid_ihl_returns_empty_tuple(self) -> None:
        """IHL < 5 (<20 bytes of header) is malformed — must not decode anything."""
        bad = bytearray(b"\x00" * 40)
        bad[0] = 0x40  # version 4, IHL 0
        assert reader._extract_ip_dest(bytes(bad)) == ("", 0, 0)


class TestParseMessagesBoundary:
    """``_parse_messages`` must give up on short / malformed netlink headers."""

    def test_short_nlmsg_len_breaks_loop(self) -> None:
        """nl_len smaller than the header stops parsing without crashing."""
        bad = reader._NLMSG_HDR.pack(8, 0, 0, 0, 0)  # nl_len < header size
        assert reader._parse_messages(bad) == []


class TestParseAttrsBoundary:
    """``_parse_attrs`` must bail on a too-small TLV length field."""

    def test_short_nfa_len_breaks_loop(self) -> None:
        """nfa_len smaller than its own header → parser stops, returns what it has."""
        bad = reader._NFA_HDR.pack(2, 0)  # nfa_len < header size
        assert reader._parse_attrs(bad) == {}


class TestSelectEmitter:
    """``_select_emitter`` picks the right emitter for ``--emit``."""

    def test_json_mode_returns_json_emitter(self) -> None:
        assert isinstance(reader._select_emitter("json"), reader.JsonEmitter)

    def test_default_mode_returns_socket_emitter(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        assert isinstance(
            reader._select_emitter("socket", container_id="c" * 64),
            reader.SocketEmitter,
        )

    def test_socket_emitter_uses_per_container_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A non-empty ``container_id`` routes the socket emitter at the per-container path.

        The basename uses the 12-char short ID so the path fits within
        AF_UNIX's 108-byte ``sun_path`` limit.
        """
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        cid = "cafef00d" * 8
        emitter = reader._select_emitter("socket", container_id=cid)
        assert isinstance(emitter, reader.SocketEmitter)
        assert emitter._path == (
            tmp_path / EVENTS_RUNTIME_SUBPATH / cid[:12] / INGESTER_SOCKET_FILENAME
        )

    def test_socket_emitter_uses_explicit_hub_socket(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An explicit ``hub_socket`` wins over the per-container default."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        override = tmp_path / "custom.sock"
        emitter = reader._select_emitter("socket", container_id="abc", hub_socket=str(override))
        assert isinstance(emitter, reader.SocketEmitter)
        assert emitter._path == override


class TestParseAnnotations:
    """``_parse_annotations`` turns the JSON ``--annotations`` payload into a flat dict."""

    def test_well_formed_json_object_returns_dict(self) -> None:
        assert reader._parse_annotations('{"task": "abc", "project": "terok"}') == {
            "task": "abc",
            "project": "terok",
        }

    def test_empty_string_returns_empty_dict(self) -> None:
        assert reader._parse_annotations("") == {}

    def test_empty_object_returns_empty_dict(self) -> None:
        assert reader._parse_annotations("{}") == {}

    def test_malformed_json_soft_fails_to_empty(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level("WARNING", logger=reader.__name__)
        assert reader._parse_annotations("{not json") == {}
        assert any("malformed" in r.message for r in caplog.records)

    def test_non_object_payload_soft_fails_to_empty(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level("WARNING", logger=reader.__name__)
        assert reader._parse_annotations("[1, 2, 3]") == {}
        assert any("non-object" in r.message for r in caplog.records)

    def test_non_string_values_are_coerced(self) -> None:
        assert reader._parse_annotations('{"port": 1234}') == {"port": "1234"}


class TestReaderSessionDossierStorage:
    """ReaderSession holds onto the static dossier and meta_path for emit-time use."""

    def test_static_dossier_round_trips_unchanged(self, tmp_path: Path) -> None:
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "project": "terok"},
        )
        assert session._static_dossier == {"task": "abc", "project": "terok"}
        assert session._meta_path is None

    def test_meta_path_is_lifted_into_a_path(self, tmp_path: Path) -> None:
        meta = tmp_path / "task.json"
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"meta_path": str(meta)},
        )
        assert session._meta_path == meta

    def test_default_static_dossier_is_empty(self, tmp_path: Path) -> None:
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
        )
        assert session._static_dossier == {}
        assert session._meta_path is None


class TestResolveDossier:
    """``_resolve_dossier`` merges the orchestrator's wire-dossier JSON file with static annotations.

    The file at ``meta_path`` is wire-shape JSON (the keys the
    clearance UI renders directly) so the resolver is just a
    soft-fail merge.  Orchestrator bookkeeping lives in a separate
    file the orchestrator alone consumes — never on the wire.
    """

    def test_static_only_when_no_meta_path(self, tmp_path: Path) -> None:
        """Standalone path: static ``dossier.*`` annotations alone form the wire dossier."""
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "project": "terok"},
        )
        assert session._resolve_dossier() == {"task": "abc", "project": "terok"}

    def test_meta_path_key_does_not_leak_into_dossier(self, tmp_path: Path) -> None:
        """``meta_path`` is plumbing — it must never appear on the wire."""
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "meta_path": "/some/file.json"},
        )
        # File doesn't exist → dossier is just the static floor minus meta_path.
        assert session._resolve_dossier() == {"task": "abc"}

    def test_dossier_file_overrides_static_keys(self, tmp_path: Path) -> None:
        """Live wire-dossier JSON wins over static floor for matching keys.

        Static ``dossier.task=original`` (set at podman run) is
        overridden by the dossier JSON's ``task=renamed`` — the file is
        the orchestrator's live wire dossier and re-read on every emit
        so renames surface without a reader restart.
        """
        meta = tmp_path / "dossier.json"
        meta.write_text(json.dumps({"project": "terok", "task": "renamed", "name": "live-name"}))
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "original", "project": "terok", "meta_path": str(meta)},
        )
        assert session._resolve_dossier() == {
            "task": "renamed",
            "project": "terok",
            "name": "live-name",
        }

    def test_missing_meta_file_falls_back_to_static(self, tmp_path: Path) -> None:
        """A pointer at a deleted task → drop to the static-only floor."""
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "meta_path": str(tmp_path / "missing.json")},
        )
        assert session._resolve_dossier() == {"task": "abc"}

    def test_malformed_meta_file_falls_back_to_static(self, tmp_path: Path) -> None:
        meta = tmp_path / "dossier.json"
        meta.write_text("{not json")
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "meta_path": str(meta)},
        )
        assert session._resolve_dossier() == {"task": "abc"}

    def test_non_object_meta_file_falls_back_to_static(self, tmp_path: Path) -> None:
        """A JSON list/scalar at meta_path is rejected without crashing."""
        meta = tmp_path / "dossier.json"
        meta.write_text("[1, 2, 3]")
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"task": "abc", "meta_path": str(meta)},
        )
        assert session._resolve_dossier() == {"task": "abc"}

    def test_falsy_values_in_meta_drop_out(self, tmp_path: Path) -> None:
        """Empty / null fields in the file don't bloat the wire."""
        meta = tmp_path / "dossier.json"
        meta.write_text(json.dumps({"project": "terok", "task": "abc", "name": ""}))
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"meta_path": str(meta)},
        )
        assert session._resolve_dossier() == {"project": "terok", "task": "abc"}

    def test_meta_file_values_are_string_coerced(self, tmp_path: Path) -> None:
        """Forward-compat int/bool values still land as strings on the wire."""
        meta = tmp_path / "dossier.json"
        meta.write_text(json.dumps({"task": 42, "name": True}))
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
            static_dossier={"meta_path": str(meta)},
        )
        assert session._resolve_dossier() == {"task": "42", "name": "True"}


class TestIsNoiseDest:
    """``_is_noise_dest`` filters IPv6 link-local multicast only."""

    def test_ff02_address_is_noise(self) -> None:
        assert reader._is_noise_dest(IPV6_MCAST_ALL_ROUTERS) is True
        assert reader._is_noise_dest(IPV6_MCAST_MLDV2) is True

    def test_regular_ipv6_is_not_noise(self) -> None:
        """A public IPv6 destination must surface normally."""
        assert reader._is_noise_dest("2001:db8::1") is False

    def test_ipv4_is_not_noise(self) -> None:
        assert reader._is_noise_dest(TEST_IP1) is False

    def test_non_address_string_is_not_noise(self) -> None:
        """Unparseable input maps to False so malformed data falls through to emit."""
        assert reader._is_noise_dest("not-an-ip") is False

    def test_icmpv6_to_link_local_unicast_is_noise(self) -> None:
        """The kernel's neighbour-discovery probes are not the workload's doing."""
        assert reader._is_noise_dest(IPV6_LINK_LOCAL, socket.IPPROTO_ICMPV6) is True

    @pytest.mark.parametrize(
        "proto",
        [socket.IPPROTO_TCP, socket.IPPROTO_UDP, 0],
        ids=["tcp", "udp", "unknown"],
    )
    def test_a_connection_to_link_local_unicast_is_not_noise(self, proto: int) -> None:
        """A TCP or UDP attempt at a link-local address is the workload's own, and recorded."""
        assert reader._is_noise_dest(IPV6_LINK_LOCAL, proto) is False


class TestResolveHubSocketPath:
    """``_resolve_hub_socket_path`` picks the per-container path or the explicit override.

    Resolution order is the contract the OCI bridge hook and the
    per-container supervisor rely on — explicit ``--hub-socket`` first,
    then ``--container-id`` derived per-container path.  Neither
    supplied is a programming error and must raise loudly rather than
    silently picking a global default.
    """

    def test_explicit_hub_socket_wins(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """An explicit ``hub_socket`` is used verbatim even when a container id is also set."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        override = tmp_path / "explicit.sock"
        assert (
            reader._resolve_hub_socket_path(container_id="ignored", hub_socket=str(override))
            == override
        )

    def test_container_id_builds_per_container_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The 12-char short ID becomes the lane directory."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        cid = "f" * 64  # full podman UUID shape
        assert reader._resolve_hub_socket_path(container_id=cid) == (
            tmp_path / EVENTS_RUNTIME_SUBPATH / cid[:12] / INGESTER_SOCKET_FILENAME
        )

    def test_neither_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Missing both arguments must surface a clear, specific error."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        with pytest.raises(SystemExit) as excinfo:
            reader._resolve_hub_socket_path()
        assert "neither --hub-socket nor --container-id supplied" in str(excinfo.value)

    @pytest.mark.parametrize(
        "container_id",
        [
            pytest.param(FORBIDDEN_TRAVERSAL, id="path-traversal"),
            pytest.param(FORBIDDEN_ABSOLUTE, id="absolute-path"),
            pytest.param("dead/beef/cafe", id="slash"),
            pytest.param("deadbeef", id="too-short"),
            pytest.param("g" * 12, id="non-hex"),
            pytest.param("a" * 65, id="too-long"),
            pytest.param("deadbeefcafe\nfoo", id="newline"),
        ],
    )
    def test_malformed_container_id_is_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        container_id: str,
    ) -> None:
        """Untrusted IDs cannot escape or redirect the derived event-socket lane."""
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        with pytest.raises(ValueError, match="Unsafe container id"):
            reader._resolve_hub_socket_path(container_id=container_id)

    def test_xdg_missing_falls_back_to_run_user(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Direct CLI invocation without ``XDG_RUNTIME_DIR`` lands under ``/run/user/<uid>``."""
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        # Per-container branch still composes the path beneath /run/user/<uid>.
        short_id = "abc123def456"
        path = reader._resolve_hub_socket_path(container_id=short_id)
        assert str(path).startswith(RUN_USER_PREFIX)
        assert path.parent.name == short_id
        assert path.name == INGESTER_SOCKET_FILENAME


class TestResolveBinary:
    """``_resolve_binary`` returns an absolute path or the /usr/bin fallback."""

    def test_which_hit_returns_absolute_path(self) -> None:
        with mock.patch("_host_tools.find_host_tool", return_value="/opt/custom/bin/podman"):
            assert reader._resolve_binary("podman") == "/opt/custom/bin/podman"

    def test_which_miss_fails_loudly(self) -> None:
        with mock.patch("_host_tools.find_host_tool", return_value=None):
            with pytest.raises(FileNotFoundError, match="podman"):
                reader._resolve_binary("podman")


class TestOnStopSignal:
    """SIGTERM handler flips the stop flag so the select loop exits next tick."""

    def test_flips_stop_requested(self, tmp_path: Path) -> None:
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=_RecordingEmitter(),
        )
        assert session._stop_requested is False
        session._on_stop_signal(15, None)
        assert session._stop_requested is True


class TestSocketEmitterContainerExited:
    """Ensure ``container_exited`` publishes a well-formed JSON frame with reason."""

    def test_emits_exited_payload(self, tmp_path: Path) -> None:
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock):
            emitter.container_exited("c1", reason="poststop")
        sent = fake_sock.sendall.call_args[0][0]
        payload = json.loads(sent)
        assert payload == {"type": "container_exited", "container": "c1", "reason": "poststop"}


class TestAttrsToEvent:
    """``_attrs_to_event`` keeps the refusals and the window accepts, nothing else."""

    def test_blocked_prefix_returns_event(self) -> None:
        attrs = {
            reader._NFULA_PREFIX: b"BLOCKED\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        event = reader._attrs_to_event(attrs)
        assert event is not None
        assert event.dest == TEST_IP1

    def test_bypass_prefix_returns_a_bypass_event(self) -> None:
        attrs = {
            reader._NFULA_PREFIX: b"TEROK_SHIELD_BYPASS\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        event = reader._attrs_to_event(attrs)
        assert event is not None
        assert event.action == "bypass"

    def test_non_blocked_prefix_returns_none(self) -> None:
        attrs = {
            reader._NFULA_PREFIX: b"ALLOWED\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        assert reader._attrs_to_event(attrs) is None

    def test_unparsable_payload_returns_none(self) -> None:
        attrs = {
            reader._NFULA_PREFIX: b"BLOCKED\x00",
            reader._NFULA_PAYLOAD: b"\x00" * 5,
        }
        assert reader._attrs_to_event(attrs) is None

    @pytest.mark.parametrize(
        ("prefix", "action"),
        [
            pytest.param(f"{nft_constants.BLOCKED_LOG_PREFIX}: ", "blocked", id="blocked"),
            pytest.param(f"{nft_constants.BYPASS_LOG_PREFIX}: ", "bypass", id="bypass"),
            pytest.param(f"{nft_constants.DOWN_LOG_PREFIX}: ", "down", id="down"),
            pytest.param(f"{nft_constants.DENIED_LOG_PREFIX}: ", "security_deny", id="denied"),
            pytest.param(f"{nft_constants.PRIVATE_LOG_PREFIX}: ", "private_range", id="private"),
            pytest.param("DENIED", "security_deny", id="bare-tag"),
            pytest.param(nft_constants.PRIVATE_LOG_PREFIX, "private_range", id="no-separator"),
        ],
    )
    def test_each_recorded_tag_maps_to_its_action(self, prefix: str, action: str) -> None:
        """Every recorded prefix carries its own action — stemmed, bare, with or without ``: ``."""
        attrs = {
            reader._NFULA_PREFIX: prefix.encode() + b"\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        event = reader._attrs_to_event(attrs)
        assert event is not None
        assert event.action == action

    def test_an_allow_tier_accept_is_not_recorded(self) -> None:
        """``ALLOWED`` is the bulk of all traffic — nothing to review, so nothing to keep."""
        attrs = {
            reader._NFULA_PREFIX: f"{nft_constants.ALLOWED_LOG_PREFIX}: ".encode() + b"\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        assert reader._attrs_to_event(attrs) is None

    @pytest.mark.parametrize(
        "prefix",
        [
            "TEROK_SHIELD_QUARANTINE_BLOCKED: ",
            "TEROK_SHIELD_BLOCKED_LEGACY: ",
            "XBLOCKED",
            "NOT_DENIED: ",
            "TEROK_SHIELD_: ",
            "",
        ],
    )
    def test_a_tag_merely_containing_a_known_one_is_dropped(self, prefix: str) -> None:
        """Exact matching: a new tag that contains ``BLOCKED`` must never become a prompt."""
        attrs = {
            reader._NFULA_PREFIX: prefix.encode() + b"\x00",
            reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
        }
        assert reader._attrs_to_event(attrs) is None


class TestParseMessages:
    """``_parse_messages`` must handle batched netlink messages."""

    def test_single_blocked_packet_yields_one_event(self) -> None:
        message = _nflog_message("BLOCKED", _ipv4_tcp_packet(dest=TEST_IP1, port=80))
        events = reader._parse_messages(message)
        assert len(events) == 1
        assert events[0].dest == TEST_IP1

    def test_mixed_batch_returns_only_blocked(self) -> None:
        blocked = _nflog_message("BLOCKED", _ipv4_tcp_packet(dest=TEST_IP1, port=80))
        allowed = _nflog_message("ALLOWED", _ipv4_tcp_packet(dest=TEST_IP99, port=443))
        events = reader._parse_messages(blocked + allowed)
        assert len(events) == 1
        assert events[0].dest == TEST_IP1

    def test_mixed_batch_keeps_the_deny_set_and_the_floors_and_drops_allowed(self) -> None:
        """DENIED and PRIVATE are kept as audit-only actions; ALLOWED stays dropped."""
        batch = b"".join(
            _nflog_message(f"{prefix}: ", _ipv4_tcp_packet(dest=dest, port=443))
            for prefix, dest in (
                (nft_constants.DENIED_LOG_PREFIX, TEST_IP1),
                (nft_constants.ALLOWED_LOG_PREFIX, TEST_IP2),
                (nft_constants.PRIVATE_LOG_PREFIX, TEST_IP3),
                (nft_constants.DOWN_LOG_PREFIX, TEST_IP99),
            )
        )
        events = reader._parse_messages(batch)
        assert [(e.action, e.dest) for e in events] == [
            ("security_deny", TEST_IP1),
            ("private_range", TEST_IP3),
            ("down", TEST_IP99),
        ]


class TestBuildBindMsg:
    """``_build_bind_msg`` must produce a well-formed netlink bind request."""

    def test_length_field_matches_buffer_size(self) -> None:
        msg = reader._build_bind_msg(100)
        declared_length = reader._NLMSG_HDR.unpack_from(msg, 0)[0]
        assert declared_length == len(msg)

    def test_message_type_targets_ulog_subsys(self) -> None:
        msg = reader._build_bind_msg(100)
        nl_type = reader._NLMSG_HDR.unpack_from(msg, 0)[1]
        subsys = (nl_type >> 8) & 0xFF
        command = nl_type & 0xFF
        assert subsys == reader._NFNL_SUBSYS_ULOG
        assert command == reader._NFULNL_MSG_CONFIG


# ── Domain cache ──────────────────────────────────────────────────────


class TestDomainCache:
    """``_DomainCache`` reverses dnsmasq replies back to a domain."""

    def test_lookup_returns_domain_after_refresh(self, tmp_path: Path) -> None:
        log = tmp_path / DNSMASQ_LOG_FILENAME
        log.write_text(f"reply {TEST_DOMAIN} is {TEST_IP1}\n")
        cache = reader._DomainCache(tmp_path)
        cache.refresh()
        assert cache.lookup(TEST_IP1) == TEST_DOMAIN

    def test_lookup_returns_empty_string_when_missing(self, tmp_path: Path) -> None:
        cache = reader._DomainCache(tmp_path)
        cache.refresh()
        assert cache.lookup(TEST_IP1) == ""

    def test_refresh_survives_missing_log(self, tmp_path: Path) -> None:
        cache = reader._DomainCache(tmp_path)
        cache.refresh()  # no log file — should not raise
        assert cache.lookup(TEST_IP1) == ""

    def test_refresh_rereads_the_log_only_when_it_changed(self, tmp_path: Path) -> None:
        """A miss on an unchanged log costs a stat, not a full read — misses are the common case."""
        log = tmp_path / DNSMASQ_LOG_FILENAME
        log.write_text(f"reply {TEST_DOMAIN} is {TEST_IP1}\n")
        cache = reader._DomainCache(tmp_path)
        cache.refresh()

        with mock.patch.object(Path, "read_text", side_effect=AssertionError("re-read")):
            cache.refresh()  # unchanged: no read at all

        with log.open("a") as handle:
            handle.write(f"reply {DNSMASQ_DOMAIN} is {TEST_IP2}\n")
        cache.refresh()

        assert cache.lookup(TEST_IP1) == TEST_DOMAIN
        assert cache.lookup(TEST_IP2) == DNSMASQ_DOMAIN

    @pytest.mark.parametrize(
        "failure",
        [
            pytest.param(OSError("gone"), id="oserror"),
            pytest.param(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), id="not-utf8"),
        ],
    )
    def test_a_failed_read_keeps_the_previous_mapping(
        self, tmp_path: Path, failure: Exception
    ) -> None:
        """A read that fails after the log changed leaves the cache as it was, and retries later."""
        log = tmp_path / DNSMASQ_LOG_FILENAME
        log.write_text(f"reply {TEST_DOMAIN} is {TEST_IP1}\n")
        cache = reader._DomainCache(tmp_path)
        cache.refresh()
        with log.open("a") as handle:
            handle.write(f"reply {DNSMASQ_DOMAIN} is {TEST_IP2}\n")

        with mock.patch.object(Path, "read_text", side_effect=failure):
            cache.refresh()  # kept, not raised
        assert cache.lookup(TEST_IP1) == TEST_DOMAIN
        assert cache.lookup(TEST_IP2) == ""

        cache.refresh()  # the change was never parsed, so the next refresh reads it
        assert cache.lookup(TEST_IP2) == DNSMASQ_DOMAIN


# ── Emitters ──────────────────────────────────────────────────────────


class TestJsonEmitter:
    """``JsonEmitter`` writes one JSON object per event, one per line."""

    def test_connection_blocked_prints_pending_line(self, capsys: pytest.CaptureFixture) -> None:
        emitter = reader.JsonEmitter()
        emitter.connection_blocked(
            reader.BlockedEvent(
                container="c1",
                request_id="c1:1",
                dest=TEST_IP1,
                port=443,
                proto=socket.IPPROTO_TCP,
                domain=TEST_DOMAIN,
            )
        )
        line = capsys.readouterr().out.strip()
        payload = json.loads(line)
        assert payload["type"] == "pending"
        assert payload["container"] == "c1"
        assert payload["dest"] == TEST_IP1
        assert payload["domain"] == TEST_DOMAIN
        assert payload["dossier"] == {}

    def test_connection_blocked_carries_dossier(self, capsys: pytest.CaptureFixture) -> None:
        """A non-empty ``dossier`` field lands as a JSON object on the wire."""
        emitter = reader.JsonEmitter()
        emitter.connection_blocked(
            reader.BlockedEvent(
                container="c1",
                request_id="c1:1",
                dest=TEST_IP1,
                port=443,
                proto=socket.IPPROTO_TCP,
                domain=TEST_DOMAIN,
                dossier={"task": "abc", "container_name": "n1"},
            )
        )
        payload = json.loads(capsys.readouterr().out.strip())
        assert payload["dossier"] == {"task": "abc", "container_name": "n1"}

    def test_container_lifecycle_prints_own_types(self, capsys: pytest.CaptureFixture) -> None:
        emitter = reader.JsonEmitter()
        emitter.container_started("c1")
        emitter.container_exited("c1", reason="poststop")
        lines = capsys.readouterr().out.strip().splitlines()
        types = [json.loads(line)["type"] for line in lines]
        assert types == ["container_started", "container_exited"]


class TestSocketEmitter:
    """``SocketEmitter`` streams JSON lines to the hub's unix socket."""

    def test_connection_blocked_sends_pending_line(self, tmp_path: Path) -> None:
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock):
            emitter.connection_blocked(
                reader.BlockedEvent(
                    container="c1",
                    request_id="c1:1",
                    dest=TEST_IP1,
                    port=443,
                    proto=socket.IPPROTO_TCP,
                    domain=TEST_DOMAIN,
                    dossier={"task": "abc"},
                )
            )
        fake_sock.connect.assert_called_once_with(str(path))
        sent = fake_sock.sendall.call_args[0][0]
        assert sent.endswith(b"\n")
        payload = json.loads(sent)
        assert payload["type"] == "pending"
        assert payload["container"] == "c1"
        assert payload["domain"] == TEST_DOMAIN
        assert payload["dossier"] == {"task": "abc"}

    def test_connects_lazily_and_reuses_socket(self, tmp_path: Path) -> None:
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock) as make_sock:
            emitter.container_started("c1")
            emitter.container_started("c1")
        assert make_sock.call_count == 1  # single connection reused
        assert fake_sock.sendall.call_count == 2

    def test_reconnects_after_send_failure(self, tmp_path: Path) -> None:
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        first = mock.MagicMock()
        first.sendall.side_effect = ConnectionResetError("peer gone")
        second = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", side_effect=[first, second]):
            emitter.container_started("c1")  # first try fails, socket closed
            emitter.container_started("c1")  # second try connects fresh
        assert first.close.called
        assert second.sendall.called

    def test_single_send_retries_once_after_stale_socket(self, tmp_path: Path) -> None:
        """Hub restart leaves our cached fd dangling — one call must reach the new hub."""
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        stale = mock.MagicMock()
        stale.sendall.side_effect = BrokenPipeError("hub restarted")
        fresh = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", side_effect=[stale, fresh]):
            ok = emitter.connection_blocked(
                reader.BlockedEvent(
                    container="c1",
                    request_id="c1:1",
                    dest=TEST_IP1,
                    port=443,
                    proto=socket.IPPROTO_TCP,
                    domain=TEST_DOMAIN,
                )
            )
        assert ok is True
        assert stale.close.called
        fresh.sendall.assert_called_once()
        assert stale.sendall.call_args == fresh.sendall.call_args

    def test_send_returns_false_when_hub_unreachable(self, tmp_path: Path) -> None:
        """Persistent unreachability is the no-dedup signal ``_maybe_emit`` wants."""
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        fake_sock.connect.side_effect = FileNotFoundError(path)
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock):
            ok = emitter.connection_blocked(
                reader.BlockedEvent(
                    container="c1",
                    request_id="c1:1",
                    dest=TEST_IP1,
                    port=443,
                    proto=socket.IPPROTO_TCP,
                    domain=TEST_DOMAIN,
                )
            )
        assert ok is False

    def test_send_returns_false_when_retry_also_fails(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Both attempts fail → WARNING + return False (no silent dedup)."""
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        first = mock.MagicMock()
        first.sendall.side_effect = ConnectionResetError("peer gone")
        second = mock.MagicMock()
        second.sendall.side_effect = BrokenPipeError("still gone")
        emitter = reader.SocketEmitter(path)
        caplog.set_level("INFO", logger=reader.__name__)
        with mock.patch.object(reader.socket, "socket", side_effect=[first, second]):
            ok = emitter.connection_blocked(
                reader.BlockedEvent(
                    container="c1",
                    request_id="c1:1",
                    dest=TEST_IP1,
                    port=443,
                    proto=socket.IPPROTO_TCP,
                    domain=TEST_DOMAIN,
                )
            )
        assert ok is False
        assert any("hub event socket send failed" in r.message for r in caplog.records)

    def test_hub_unreachable_is_non_fatal(self, tmp_path: Path) -> None:
        """If the hub socket isn't there, sends are silently dropped after one warning."""
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        fake_sock.connect.side_effect = FileNotFoundError(path)
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock):
            emitter.container_started("c1")
            emitter.container_started("c1")  # must not raise, must not reconnect-loop
        assert fake_sock.sendall.call_count == 0

    def test_close_disconnects(self, tmp_path: Path) -> None:
        path = tmp_path / READER_EVENTS_SOCK_FILENAME
        fake_sock = mock.MagicMock()
        emitter = reader.SocketEmitter(path)
        with mock.patch.object(reader.socket, "socket", return_value=fake_sock):
            emitter.container_started("c1")
            emitter.close()
        fake_sock.close.assert_called_once()
        emitter.close()  # idempotent


# ── Session integration ───────────────────────────────────────────────


class _RecordingEmitter:
    """Test double that captures every emission in call-order."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []

    def container_started(self, container: str) -> None:
        self.calls.append(("started", container))

    def container_exited(self, container: str, *, reason: str) -> None:
        self.calls.append(("exited", (container, reason)))

    def connection_blocked(self, event: reader.BlockedEvent) -> bool:
        self.calls.append(("blocked", event))
        return True


class TestReaderSession:
    """``ReaderSession`` dedupes by dest IP and wraps events with lifecycle signals."""

    @pytest.mark.parametrize("container", ["c1", "c" * reader._SANITIZE_DEFAULT_MAX_LEN])
    def test_request_ids_do_not_collide_after_reader_restart(
        self, tmp_path: Path, container: str
    ) -> None:
        """A reader-local nonce survives wire sanitizing, even with a long container label."""
        recorder = _RecordingEmitter()
        nonces = [UUID(int=1), UUID(int=2)]
        with mock.patch.object(reader, "uuid4", side_effect=nonces) as new_nonce:
            for _ in nonces:
                session = reader.ReaderSession(
                    state_dir=tmp_path, container=container, emitter=recorder
                )
                for tick, dest in enumerate((TEST_IP1, TEST_IP2)):
                    event = reader._RawPacketEvent(dest=dest, port=443, proto=socket.IPPROTO_TCP)
                    session._maybe_emit(event, now=float(tick))

        assert new_nonce.call_count == 2
        events = [event for kind, event in recorder.calls if kind == "blocked"]
        expected = [f"{nonce.hex}:{counter}" for nonce in nonces for counter in (1, 2)]
        assert [event.request_id for event in events] == expected
        assert [reader._pending_payload(event)["id"] for event in events] == expected

    def test_no_socket_means_no_events(self, tmp_path: Path) -> None:
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        with mock.patch.object(reader, "_open_nflog_socket", return_value=None):
            session.run()
        assert recorder.calls == []

    def test_duplicate_dest_is_emitted_only_once(self, tmp_path: Path) -> None:
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        fake_sock = _FakeSocket()

        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)

        def fake_select(rfds: list, *_args: object, **_kwargs: object) -> tuple[list, list, list]:
            session._stop_requested = True  # exit after the first tick
            return (list(rfds), [], [])

        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=fake_sock),
            mock.patch.object(reader, "_drain", return_value=[raw, raw]),
            mock.patch.object(reader.select, "select", side_effect=fake_select),
        ):
            session.run()

        blocked_events = [payload for kind, payload in recorder.calls if kind == "blocked"]
        assert len(blocked_events) == 1
        assert blocked_events[0].dest == TEST_IP1

    def test_failed_emit_does_not_poison_dedup_window(self, tmp_path: Path) -> None:
        """Hub unreachable → emit fails → retry on next NFLOG tick must still fire."""

        class _FlakyEmitter:
            calls = 0

            def container_started(self, container: str) -> None: ...
            def container_exited(self, container: str, *, reason: str) -> None: ...
            def close(self) -> None: ...

            def connection_blocked(self, event: reader.BlockedEvent) -> bool:
                self.calls += 1
                return self.calls > 1  # first call fails, second succeeds

        emitter = _FlakyEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=emitter)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        # Drive two ticks so a failed emit on tick 1 can retry on tick 2
        # without the dedup window suppressing the retry.
        session._maybe_emit(raw, now=0.0)
        session._maybe_emit(raw, now=1.0)
        assert emitter.calls == 2

    def test_lifecycle_brackets_the_stream(self, tmp_path: Path) -> None:
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)

        def fake_select(*_args: object, **_kwargs: object) -> tuple[list, list, list]:
            session._stop_requested = True
            return ([], [], [])

        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=_FakeSocket()),
            mock.patch.object(reader.select, "select", side_effect=fake_select),
        ):
            session.run()

        kinds = [kind for kind, _ in recorder.calls]
        assert kinds[0] == "started"
        assert kinds[-1] == "exited"

    def test_select_oserror_exits_cleanly(self, tmp_path: Path) -> None:
        """If the NFLOG socket closes mid-loop, ``select.select`` raises — we return."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=_FakeSocket()),
            mock.patch.object(reader.select, "select", side_effect=OSError("bad fd")),
        ):
            session.run()
        # No blocked events emitted, but the container_started/exited bracket still runs.
        kinds = [kind for kind, _ in recorder.calls]
        assert kinds[0] == "started"
        assert kinds[-1] == "exited"

    def test_ipv6_link_local_multicast_is_silently_dropped(self, tmp_path: Path) -> None:
        """MLD / router-discovery blocks are kernel noise — the reader drops them."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        fake_sock = _FakeSocket()
        noise = [
            reader._RawPacketEvent(
                dest=IPV6_MCAST_ALL_ROUTERS, port=0, proto=socket.IPPROTO_ICMPV6
            ),
            reader._RawPacketEvent(dest=IPV6_MCAST_MLDV2, port=0, proto=socket.IPPROTO_ICMPV6),
        ]

        def fake_select(rfds: list, *_args: object, **_kwargs: object) -> tuple[list, list, list]:
            session._stop_requested = True
            return (list(rfds), [], [])

        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=fake_sock),
            mock.patch.object(reader, "_drain", return_value=noise),
            mock.patch.object(reader.select, "select", side_effect=fake_select),
        ):
            session.run()

        blocked_events = [payload for kind, payload in recorder.calls if kind == "blocked"]
        assert blocked_events == []

    def test_multi_ip_for_one_domain_is_emitted_once(self, tmp_path: Path) -> None:
        """Two IPs that resolve to the same domain collapse to one block event."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        # Seed the domain cache so both IPs map to the same name.
        session._domain_cache._mapping = {TEST_IP1: TEST_DOMAIN, TEST_IP2: TEST_DOMAIN}
        fake_sock = _FakeSocket()
        events = [
            reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP),
            reader._RawPacketEvent(dest=TEST_IP2, port=443, proto=socket.IPPROTO_TCP),
        ]

        def fake_select(rfds: list, *_args: object, **_kwargs: object) -> tuple[list, list, list]:
            session._stop_requested = True
            return (list(rfds), [], [])

        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=fake_sock),
            mock.patch.object(reader, "_drain", return_value=events),
            mock.patch.object(reader.select, "select", side_effect=fake_select),
        ):
            session.run()

        blocked_events = [payload for kind, payload in recorder.calls if kind == "blocked"]
        assert len(blocked_events) == 1
        assert blocked_events[0].domain == TEST_DOMAIN

    def test_emit_carries_resolved_dossier_on_blocked_event(self, tmp_path: Path) -> None:
        """End-to-end: static floor + wire-dossier JSON file land in ``BlockedEvent.dossier``."""
        meta = tmp_path / "dossier.json"
        meta.write_text(json.dumps({"task": "live", "name": "diligent-octopus"}))
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=recorder,
            static_dossier={
                "project": "terok",
                "task": "stale",
                "meta_path": str(meta),
            },
        )
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        blocked = next(payload for kind, payload in recorder.calls if kind == "blocked")
        assert blocked.dossier == {
            "project": "terok",
            "task": "live",  # the live dossier file overrides the stale static value
            "name": "diligent-octopus",
        }

    def test_dedup_falls_back_to_dest_when_domain_unknown(self, tmp_path: Path) -> None:
        """With no cached domain, dedup stays on raw dest IP — no regression."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        fake_sock = _FakeSocket()
        # Two *distinct* IPs, no domain in cache → two emissions expected.
        events = [
            reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP),
            reader._RawPacketEvent(dest=TEST_IP99, port=443, proto=socket.IPPROTO_TCP),
        ]

        def fake_select(rfds: list, *_args: object, **_kwargs: object) -> tuple[list, list, list]:
            session._stop_requested = True
            return (list(rfds), [], [])

        with (
            mock.patch.object(reader, "_open_nflog_socket", return_value=fake_sock),
            mock.patch.object(reader, "_drain", return_value=events),
            mock.patch.object(reader.select, "select", side_effect=fake_select),
        ):
            session.run()

        blocked_events = [payload for kind, payload in recorder.calls if kind == "blocked"]
        assert {e.dest for e in blocked_events} == {TEST_IP1, TEST_IP99}


class TestAuditBlockAppend:
    """Reader writes ``"action": "blocked"`` to ``state_dir/audit.jsonl`` per emit.

    Closes the audit-trail asymmetry: lifecycle (``shield_up`` /
    ``shield_down``) and verdicts (``allowed`` / ``denied``) were
    already audited by host-side shield code; blocks were not, leaving
    the timeline missing the very events that triggered every verdict.
    """

    def test_block_writes_audit_line_with_expected_shape(self, tmp_path: Path) -> None:
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        audit_path = tmp_path / AUDIT_FILENAME
        assert audit_path.is_file()
        entries = [json.loads(line) for line in audit_path.read_text().splitlines()]
        assert len(entries) == 1
        entry = entries[0]
        assert entry["action"] == "blocked"
        assert entry["container"] == "c1"
        assert entry["dest"] == TEST_IP1
        assert entry["port"] == 443
        assert entry["proto"] == "tcp"
        assert "ts" in entry  # don't pin timestamp content; just ensure presence

    def test_audit_includes_domain_when_resolved(self, tmp_path: Path) -> None:
        """Resolved domain ends up in the audit entry alongside dest IP."""
        # Seed the dnsmasq log so DomainCache resolves TEST_IP1 → TEST_DOMAIN.
        log_path = tmp_path / DNSMASQ_LOG_FILENAME
        log_path.write_text(f"... reply {TEST_DOMAIN} is {TEST_IP1}\n")

        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert entries[0]["domain"] == TEST_DOMAIN

    def test_audit_omits_domain_when_unresolved(self, tmp_path: Path) -> None:
        """No resolved domain → no ``domain`` key in the audit entry (vs. empty string)."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        entry = json.loads((tmp_path / AUDIT_FILENAME).read_text().splitlines()[0])
        assert "domain" not in entry

    def test_audit_includes_dossier_when_non_empty(self, tmp_path: Path) -> None:
        """Resolved dossier flows into the audit entry alongside dest/port/proto."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(
            state_dir=tmp_path,
            container="c1",
            emitter=recorder,
            static_dossier={"task": "abc", "project": "terok"},
        )
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        entry = json.loads((tmp_path / AUDIT_FILENAME).read_text().splitlines()[0])
        assert entry["dossier"] == {"task": "abc", "project": "terok"}

    def test_audit_omits_dossier_when_empty(self, tmp_path: Path) -> None:
        """Shield-only deployments don't pad audit rows with an empty ``dossier`` key."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        entry = json.loads((tmp_path / AUDIT_FILENAME).read_text().splitlines()[0])
        assert "dossier" not in entry

    def test_audit_written_before_wire_emit(self, tmp_path: Path) -> None:
        """Hub down (emitter returns False) → audit entry is still recorded.

        Auditing should be terminal-end, not best-effort: the operator
        can lose a popup to a hub restart and still need the audit
        record of which destination got blocked when.
        """

        class _AlwaysFailingEmitter:
            def container_started(self, container: str) -> None: ...
            def container_exited(self, container: str, *, reason: str) -> None: ...
            def close(self) -> None: ...

            def connection_blocked(self, event: reader.BlockedEvent) -> bool:
                return False  # hub unreachable

        emitter = _AlwaysFailingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=emitter)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        audit_path = tmp_path / AUDIT_FILENAME
        assert audit_path.is_file()
        assert "blocked" in audit_path.read_text()

    def test_audit_failure_does_not_break_wire_emit(self, tmp_path: Path) -> None:
        """Unwriteable audit log soft-fails — the wire emit must still happen."""
        recorder = _RecordingEmitter()
        # Make the audit write impossible by replacing audit.jsonl with a directory.
        (tmp_path / AUDIT_FILENAME).mkdir()

        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(raw, now=0.0)

        # Wire still received the event despite audit failure.
        kinds = [kind for kind, _ in recorder.calls]
        assert "blocked" in kinds

    def test_proto_falls_back_to_numeric_for_non_tcp_udp(self, tmp_path: Path) -> None:
        """Anything other than TCP/UDP gets the numeric proto in the audit entry."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=0, proto=132)  # SCTP
        session._maybe_emit(raw, now=0.0)

        entry = json.loads((tmp_path / AUDIT_FILENAME).read_text().splitlines()[0])
        assert entry["proto"] == "132"

    def test_hub_outage_does_not_flood_audit_log(self, tmp_path: Path) -> None:
        """Repeated retries during a hub outage produce one audit line per dedup window.

        Without separate audit/wire dedup tracking, a hub-down scenario
        would re-trigger ``_emit_connection_blocked`` on every NFLOG
        packet (because ``_last_emit`` stays unmarked while the wire
        keeps failing) and *each* of those retries would re-write the
        same ``"blocked"`` line — flooding the audit log during the
        very window where it's least helpful.  ``_last_audit`` is the
        knob that prevents that without giving up wire-side retries.
        """

        class _AlwaysFailingEmitter:
            def container_started(self, container: str) -> None: ...
            def container_exited(self, container: str, *, reason: str) -> None: ...
            def close(self) -> None: ...

            def connection_blocked(self, event: reader.BlockedEvent) -> bool:
                return False

        emitter = _AlwaysFailingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=emitter)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        # Five NFLOG packets within the same dedup window — TCP retries.
        for t in (0.0, 1.0, 2.0, 5.0, 10.0):
            session._maybe_emit(raw, now=t)

        lines = (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        assert len(lines) == 1, (
            "audit-log dedup window must collapse retry storms to one entry; "
            f"got {len(lines)} entries"
        )


class TestPayloadSanitisation:
    """``WIRE_SPEC(safe-string)``: every wire payload field is printable-ASCII clean."""

    def test_pending_payload_sanitises_attacker_controlled_domain(self) -> None:
        """A crafted DNS name leaves no control bytes in the wire JSON."""
        payload = reader._pending_payload(
            reader.BlockedEvent(
                container="c1",
                request_id="c1:1",
                dest=TEST_IP1,
                port=443,
                proto=6,
                domain=TEST_DOMAIN_ATTACK,
                dossier={},
            )
        )
        assert "\x1b" not in payload["domain"]
        assert "\x00" not in payload["domain"]

    def test_pending_payload_sanitises_dossier_values(self) -> None:
        """Non-ASCII / control bytes in dossier values collapse to spaces."""
        payload = reader._pending_payload(
            reader.BlockedEvent(
                container="c1",
                request_id="c1:1",
                dest=TEST_IP1,
                port=443,
                proto=6,
                domain=DNSMASQ_DOMAIN,
                dossier={"name": "p\nspoof", "task": "café"},
            )
        )
        assert payload["dossier"]["name"] == "p spoof"
        assert payload["dossier"]["task"] == "caf "

    def test_pending_payload_keeps_pango_chars_intact(self) -> None:
        """``& < >`` are printable ASCII — wire layer leaves them alone."""
        payload = reader._pending_payload(
            reader.BlockedEvent(
                container="c1",
                request_id="c1:1",
                dest=TEST_IP1,
                port=443,
                proto=6,
                domain=TEST_DOMAIN_MARKUP,
                dossier={},
            )
        )
        assert payload["domain"] == TEST_DOMAIN_MARKUP

    def test_started_payload_sanitises_container_id(self) -> None:
        payload = reader._started_payload("evil\x00\x1bfoo")
        assert payload["container"] == "evil  foo"

    def test_exited_payload_sanitises_reason(self) -> None:
        payload = reader._exited_payload("c1", "reason\nwith\tcontrol")
        assert payload["reason"] == "reason with control"


class TestInlineSanitizer:
    """The reader's stdlib-only sanitiser mirrors the canonical helper.

    Resource bypasses the package, so the inline copy can drift unless the
    invariants are pinned both ends.  These tests pair with
    ``test_wire_sanitize.py`` against the canonical version.
    """

    def test_empty_string_short_circuits(self) -> None:
        assert reader._sanitize_str("") == ""

    def test_truncation_marker_clipped_when_max_len_smaller(self) -> None:
        """``max_len`` shorter than ``...`` still bounds the result length."""
        assert reader._sanitize_str("x" * 100, max_len=2) == ".."
        assert reader._sanitize_str("x" * 100, max_len=1) == "."
        assert reader._sanitize_str("x" * 100, max_len=0) == ""

    def test_long_value_uses_full_marker(self) -> None:
        out = reader._sanitize_str("x" * 1000, max_len=10)
        assert out == "xxxxxxx..."
        assert len(out) == 10

    def test_dict_helper_passes_through_non_string_values(self) -> None:
        """``_sanitize_dict`` only touches strings — ints / lists pass verbatim."""
        out = reader._sanitize_dict({"name": "p\nspoof", "port": 8080, "tags": ["x"]})
        assert out == {"name": "p spoof", "port": 8080, "tags": ["x"]}


class _FakeSocket:
    """Minimal file-like stand-in for the NFLOG netlink socket."""

    def close(self) -> None:
        """No-op — present so ``ReaderSession.run``'s finally block can call it."""


class TestBypassWindowRecords:
    """While the window is open nothing is refused, so nothing is prompted on."""

    def test_bypass_event_is_audited_but_never_prompted(self, tmp_path: Path) -> None:
        """The window's traffic reaches audit.jsonl; the clearance wire stays quiet."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action="bypass"
        )

        session._maybe_emit(event, now=0.0)

        assert recorder.calls == []
        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert [e["action"] for e in entries] == ["bypass"]
        assert entries[0]["dest"] == TEST_IP1

    def test_a_window_accept_does_not_mute_a_later_refusal(self, tmp_path: Path) -> None:
        """Dedup is scoped per action, so the same host still records both verdicts."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        bypassed = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action="bypass"
        )
        blocked = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)

        session._maybe_emit(bypassed, now=0.0)
        session._maybe_emit(blocked, now=1.0)

        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert [e["action"] for e in entries] == ["bypass", "blocked"]

    def test_repeated_window_accepts_stay_bounded(self, tmp_path: Path) -> None:
        """An open window must not write one audit line per retransmit."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action="bypass"
        )

        session._maybe_emit(event, now=0.0)
        session._maybe_emit(event, now=1.0)
        session._maybe_emit(event, now=session._DEDUP_WINDOW_S + 1.0)

        lines = (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        assert len(lines) == 2


class TestAuditOnlyRecords:
    """The DOWN catch-all, the t20 deny set and the range floors are recorded, never prompted on."""

    @pytest.mark.parametrize("action", ["down", "security_deny", "private_range"])
    def test_audited_but_never_prompted(self, tmp_path: Path, action: str) -> None:
        """None of these is a question an allow can answer, so the clearance wire stays quiet."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action=action
        )

        session._maybe_emit(event, now=0.0)

        assert recorder.calls == []
        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert [(e["action"], e["dest"]) for e in entries] == [(action, TEST_IP1)]

    @pytest.mark.parametrize("action", ["down", "security_deny", "private_range"])
    def test_dedup_is_scoped_by_action(self, tmp_path: Path, action: str) -> None:
        """An audit-only line must not mute a terminal refusal to the same host, nor its prompt."""
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        audit_only = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action=action
        )
        blocked = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)

        session._maybe_emit(audit_only, now=0.0)
        session._maybe_emit(blocked, now=1.0)

        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert [e["action"] for e in entries] == [action, "blocked"]
        assert [kind for kind, _ in recorder.calls] == ["blocked"]

    @pytest.mark.parametrize("action", ["down", "security_deny", "private_range"])
    def test_repeats_stay_bounded(self, tmp_path: Path, action: str) -> None:
        """One line per target per window, however often the workload retries."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action=action
        )

        for now in (0.0, 1.0, 5.0, session._DEDUP_WINDOW_S + 1.0):
            session._maybe_emit(event, now=now)

        assert len((tmp_path / AUDIT_FILENAME).read_text().splitlines()) == 2

    def test_kernel_neighbour_probes_to_link_local_are_not_recorded(self, tmp_path: Path) -> None:
        """ICMPv6 to fe80::/10 hits the hard-deny floor on the kernel's schedule, not the task's."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        probe = reader._RawPacketEvent(
            dest=IPV6_LINK_LOCAL, port=0, proto=socket.IPPROTO_ICMPV6, action="private_range"
        )
        attempt = reader._RawPacketEvent(
            dest=IPV6_LINK_LOCAL, port=443, proto=socket.IPPROTO_TCP, action="private_range"
        )

        session._maybe_emit(probe, now=0.0)
        session._maybe_emit(attempt, now=1.0)

        entries = [
            json.loads(line) for line in (tmp_path / AUDIT_FILENAME).read_text().splitlines()
        ]
        assert [(e["dest"], e["port"]) for e in entries] == [(IPV6_LINK_LOCAL, 443)]


class TestAuditFlag:
    """The reader honours the audit flag ``pre_start`` recorded in the bundle."""

    @staticmethod
    def _disable_audit(state_dir: Path) -> None:
        """Record audit as off, the way ``pre_start`` does for an ``audit_enabled=False`` config."""
        StateBundle(state_dir).audit_flag.write_text("false\n")

    def test_a_refusal_is_still_prompted_with_audit_off(self, tmp_path: Path) -> None:
        """Audit off silences the log, never the clearance flow."""
        self._disable_audit(tmp_path)
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        raw = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)

        session._maybe_emit(raw, now=0.0)

        assert [kind for kind, _ in recorder.calls] == ["blocked"]
        assert not (tmp_path / AUDIT_FILENAME).exists()

    @pytest.mark.parametrize("action", ["bypass", "down", "security_deny", "private_range"])
    def test_an_audit_only_event_is_dropped_before_any_lookup(
        self, tmp_path: Path, action: str
    ) -> None:
        """With nowhere to go, an audit-only event costs nothing — not even the domain lookup."""
        self._disable_audit(tmp_path)
        recorder = _RecordingEmitter()
        session = reader.ReaderSession(state_dir=tmp_path, container="c1", emitter=recorder)
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action=action
        )

        with mock.patch.object(session, "_resolve_domain") as lookup:
            session._maybe_emit(event, now=0.0)

        lookup.assert_not_called()
        assert recorder.calls == []
        assert not (tmp_path / AUDIT_FILENAME).exists()

    @pytest.mark.parametrize(
        "flag",
        [pytest.param("true\n", id="on"), pytest.param(None, id="never-recorded")],
    )
    def test_audit_lines_are_written_unless_the_bundle_says_off(
        self, tmp_path: Path, flag: str | None
    ) -> None:
        """Only an explicit ``false`` is off — the shield's default and the reader's old behaviour."""
        if flag is not None:
            StateBundle(tmp_path).audit_flag.write_text(flag)
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        event = reader._RawPacketEvent(
            dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP, action="down"
        )

        session._maybe_emit(event, now=0.0)

        assert (tmp_path / AUDIT_FILENAME).read_text().count('"down"') == 1

    def test_a_garbled_flag_reads_as_on(self, tmp_path: Path) -> None:
        """Non-UTF-8 content is not an explicit ``false``."""
        StateBundle(tmp_path).audit_flag.write_bytes(b"\xff\xfe")
        assert reader._read_audit_flag(tmp_path) is True


class TestDedupPruning:
    """The dedup maps forget keys whose window has passed, once per window."""

    def test_a_sweep_does_not_grow_the_maps_forever(self, tmp_path: Path) -> None:
        """Keys older than the window are dropped; what they would have suppressed is nothing."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        for dest in (TEST_IP1, TEST_IP2, TEST_IP99):
            raw = reader._RawPacketEvent(dest=dest, port=443, proto=socket.IPPROTO_TCP)
            session._maybe_emit(raw, now=0.0)
        assert len(session._last_audit) == len(session._last_emit) == 3

        later = reader._RawPacketEvent(dest=TEST_IP3, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(later, now=session._DEDUP_WINDOW_S + 1.0)

        assert set(session._last_audit) == set(session._last_emit) == {f"blocked:{TEST_IP3}"}

    def test_a_key_inside_its_window_survives_a_prune(self, tmp_path: Path) -> None:
        """Pruning changes no decision: a recent key still suppresses its repeat."""
        session = reader.ReaderSession(
            state_dir=tmp_path, container="c1", emitter=_RecordingEmitter()
        )
        early = reader._RawPacketEvent(dest=TEST_IP1, port=443, proto=socket.IPPROTO_TCP)
        recent = reader._RawPacketEvent(dest=TEST_IP2, port=443, proto=socket.IPPROTO_TCP)
        session._maybe_emit(early, now=0.0)
        session._maybe_emit(recent, now=20.0)

        session._maybe_emit(recent, now=session._DEDUP_WINDOW_S + 1.0)  # prunes the early key

        assert set(session._last_audit) == {f"blocked:{TEST_IP2}"}
        assert len((tmp_path / AUDIT_FILENAME).read_text().splitlines()) == 2


class TestProtocolDrift:
    """The reader's mirrored protocol constants match the package's — it cannot import them."""

    @staticmethod
    def _ruleset_prefixes() -> set[str]:
        """Every ``*_LOG_PREFIX`` the nft constants define."""
        return {
            value for name, value in vars(nft_constants).items() if name.endswith("_LOG_PREFIX")
        }

    def test_every_ruleset_prefix_is_recorded_or_dropped_on_purpose(self) -> None:
        """A new prefix fails here until the reader decides what it is."""
        decided = {*reader._TAG_ACTIONS, *reader._UNRECORDED_TAGS}
        for prefix in self._ruleset_prefixes():
            assert prefix.startswith(reader._PREFIX_STEM), prefix
            assert prefix.removeprefix(reader._PREFIX_STEM) in decided, prefix

    def test_every_reader_tag_is_a_ruleset_prefix(self) -> None:
        """No stale tag: each one the reader knows is a prefix the ruleset can emit."""
        known = {reader._PREFIX_STEM + tag for tag in reader._TAG_ACTIONS}
        known |= {reader._PREFIX_STEM + tag for tag in reader._UNRECORDED_TAGS}
        assert known == self._ruleset_prefixes()

    def test_nflog_group_matches(self) -> None:
        assert reader.NFLOG_GROUP == nft_constants.NFLOG_GROUP

    def test_rendered_prefixes_round_trip_through_the_tag_table(self) -> None:
        """Every prefix and group the generated rulesets carry reads back as the table says."""
        rulesets = "".join(
            (
                RulesetBuilder().build_up(),
                RulesetBuilder().build_down(),
                RulesetBuilder().build_down(disengaged=True),
                RulesetBuilder.build_quarantine(),
            )
        )
        prefixes = set(re.findall(r'prefix "([^"]*)"', rulesets))
        assert prefixes == {f"{prefix}: " for prefix in self._ruleset_prefixes()}
        for prefix in prefixes:
            attrs = {
                reader._NFULA_PREFIX: prefix.encode() + b"\x00",
                reader._NFULA_PAYLOAD: _ipv4_tcp_packet(dest=TEST_IP1, port=443),
            }
            event = reader._attrs_to_event(attrs)
            tag = prefix.removesuffix(": ").removeprefix(reader._PREFIX_STEM)
            assert (event.action if event else None) == reader._TAG_ACTIONS.get(tag), prefix
        assert set(re.findall(r"log group (\d+)", rulesets)) == {str(reader.NFLOG_GROUP)}

    def test_the_audit_flag_file_is_the_bundles(self, tmp_path: Path) -> None:
        assert StateBundle(tmp_path).audit_flag.name == reader._AUDIT_FLAG_FILE_NAME
