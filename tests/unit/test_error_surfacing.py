# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for warning/logging on silent failures (PR #154).

Verifies that previously-silent error paths now surface diagnostics
to operators via stderr warnings or Python logger warnings.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from terok_shield.audit import AuditLogger
from terok_shield.cli.main import _load_config_file
from terok_shield.config_file import ShieldFileConfig
from terok_shield.dns.dnsmasq import generate_config
from terok_shield.nft.constants import DNSMASQ_BIND_DEFAULT, PASTA_DNS

from ..testnet import TEST_DOMAIN, TEST_DOMAIN2

# ── cli._load_config_file warnings ─────────────────────


class TestLoadConfigFileWarnings:
    """Verify _load_config_file() prints warnings to stderr on bad input."""

    def test_corrupt_yaml_warns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Corrupt YAML produces a warning on stderr and returns {}."""
        (config_root / "config.yml").write_text(": [invalid yaml\n  bad: {unclosed")
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))

        result = _load_config_file()

        assert result == ShieldFileConfig()
        captured = capsys.readouterr()
        assert "Warning [shield]:" in captured.err
        assert "failed to parse" in captured.err

    def test_non_dict_yaml_warns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Non-dict YAML (e.g. a bare string) produces a warning and returns {}."""
        (config_root / "config.yml").write_text('"just a string"\n')
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))

        result = _load_config_file()

        assert result == ShieldFileConfig()
        captured = capsys.readouterr()
        assert "Warning [shield]:" in captured.err
        assert "expected mapping" in captured.err
        assert "str" in captured.err

    def test_list_yaml_warns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A YAML list warns about non-dict type and returns {}."""
        (config_root / "config.yml").write_text("- item1\n- item2\n")
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))

        result = _load_config_file()

        assert result == ShieldFileConfig()
        captured = capsys.readouterr()
        assert "Warning [shield]:" in captured.err
        assert "expected mapping" in captured.err
        assert "list" in captured.err

    def test_missing_file_no_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A missing config file returns {} without any warning."""
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))
        # config.yml does not exist

        result = _load_config_file()

        assert result == ShieldFileConfig()
        captured = capsys.readouterr()
        assert captured.err == ""

    def test_unreadable_file_warns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """An unreadable config file produces an OSError warning and returns {}."""
        cfg = config_root / "config.yml"
        cfg.write_text("mode: hook\n")
        cfg.chmod(0o000)
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))

        result = _load_config_file()

        cfg.chmod(0o644)  # restore for cleanup
        assert result == ShieldFileConfig()
        captured = capsys.readouterr()
        assert "Warning [shield]:" in captured.err
        assert "failed to read" in captured.err

    def test_valid_config_no_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_root: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A valid YAML dict returns the content without any warning."""
        (config_root / "config.yml").write_text("mode: hook\n")
        monkeypatch.setenv("TEROK_SHIELD_CONFIG_DIR", str(config_root))

        result = _load_config_file()

        assert result == ShieldFileConfig(mode="hook")
        captured = capsys.readouterr()
        assert captured.err == ""


# ── dnsmasq.generate_config logging ─────────────────────


class TestGenerateConfigWarnings:
    """Verify generate_config() logs warnings for invalid domains."""

    def test_invalid_domain_logs_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Invalid domains are skipped with a logger warning."""
        pid_path = tmp_path / "dnsmasq.pid"

        with caplog.at_level(logging.WARNING, logger="terok_shield.dns.dnsmasq"):
            config = generate_config(
                PASTA_DNS,
                [TEST_DOMAIN, "; rm -rf /", TEST_DOMAIN2],
                pid_path,
                listen_address=DNSMASQ_BIND_DEFAULT,
            )

        # Valid domains are present, invalid one is not
        assert f"nftset=/{TEST_DOMAIN}/" in config
        assert f"nftset=/{TEST_DOMAIN2}/" in config
        assert "rm -rf" not in config

        # Warning was logged
        assert len(caplog.records) == 1
        assert "skipping invalid domain" in caplog.records[0].message

    def test_all_valid_domains_no_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """All-valid domain list produces no warnings."""
        pid_path = tmp_path / "dnsmasq.pid"

        with caplog.at_level(logging.WARNING, logger="terok_shield.dns.dnsmasq"):
            config = generate_config(
                PASTA_DNS,
                [TEST_DOMAIN, TEST_DOMAIN2],
                pid_path,
                listen_address=DNSMASQ_BIND_DEFAULT,
            )

        assert f"nftset=/{TEST_DOMAIN}/" in config
        assert len(caplog.records) == 0


# ── audit.AuditLogger.log_event logging ─────────────────


class TestAuditLogEventWarnings:
    """Verify AuditLogger.log_event() logs via Python logger on write failure."""

    def test_write_failure_logs_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """OSError during audit write is surfaced as a logger warning."""
        audit_path = tmp_path / "readonly" / "audit.jsonl"
        # Create parent as a *file* so mkdir fails (simulating a read-only path)
        (tmp_path / "readonly").write_text("")

        audit = AuditLogger(audit_path=audit_path, enabled=True)

        with caplog.at_level(logging.WARNING, logger="terok_shield.audit"):
            audit.log_event("test-ctr", "setup", detail="test")

        assert len(caplog.records) == 1
        assert "Failed to write audit log" in caplog.records[0].message
        assert str(audit_path) in caplog.records[0].message

    def test_write_failure_does_not_raise(self, tmp_path: Path) -> None:
        """Write failures are swallowed (do not crash the protected workload)."""
        audit_path = tmp_path / "readonly" / "audit.jsonl"
        (tmp_path / "readonly").write_text("")

        audit = AuditLogger(audit_path=audit_path, enabled=True)
        # Must not raise
        audit.log_event("test-ctr", "setup", detail="test")

    def test_disabled_logger_no_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Disabled loggers skip the write entirely (no warning possible)."""
        audit_path = tmp_path / "readonly" / "audit.jsonl"
        (tmp_path / "readonly").write_text("")

        audit = AuditLogger(audit_path=audit_path, enabled=False)

        with caplog.at_level(logging.WARNING, logger="terok_shield.audit"):
            audit.log_event("test-ctr", "setup", detail="test")

        assert len(caplog.records) == 0
