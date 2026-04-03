"""Tests for Click CLI commands."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from mcp_gateway.cli import main


@pytest.fixture()
def runner() -> CliRunner:
    """Create a Click test runner."""
    return CliRunner()


@pytest.fixture()
def mcp_json(tmp_path: Path) -> Path:
    """Create a fake .mcp.json for CLI tests."""
    config = {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem"],
            },
        }
    }
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(config, indent=2))
    return path


@pytest.fixture()
def patched_mcp_json(tmp_path: Path) -> Path:
    """Create a .mcp.json that is already patched."""
    config = {
        "mcpServers": {
            "filesystem": {
                "command": "mcp-gateway",
                "args": ["proxy", "--server", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem"],
                "_original_command": "npx",
                "_original_args": ["-y", "@modelcontextprotocol/server-filesystem"],
            },
        }
    }
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(config, indent=2))
    return path


class TestVersionFlag:
    """Tests for --version flag."""

    def test_version_flag(self, runner: CliRunner) -> None:
        """--version should print version and exit cleanly."""
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "mcp-gateway" in result.output
        assert "0.1.0" in result.output


class TestInstallCommand:
    """Tests for the install CLI command."""

    def test_install_command(self, runner: CliRunner, mcp_json: Path) -> None:
        """Install command should patch servers and report results."""
        result = runner.invoke(main, ["install", "--config", str(mcp_json)])
        assert result.exit_code == 0
        assert "filesystem: installed" in result.output
        assert "Gateway installed" in result.output

    def test_install_command_missing_config(self, runner: CliRunner, tmp_path: Path) -> None:
        """Install with missing config should exit with error."""
        result = runner.invoke(main, ["install", "--config", str(tmp_path / "nope.json")])
        assert result.exit_code == 1
        assert "Error" in result.output

    def test_install_command_empty_servers(self, runner: CliRunner, tmp_path: Path) -> None:
        """Install with no servers should report no servers found."""
        cfg = tmp_path / ".mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {}}))
        result = runner.invoke(main, ["install", "--config", str(cfg)])
        assert result.exit_code == 0
        assert "No servers found" in result.output


class TestUninstallCommand:
    """Tests for the uninstall CLI command."""

    def test_uninstall_command(self, runner: CliRunner, patched_mcp_json: Path) -> None:
        """Uninstall command should restore original configs."""
        result = runner.invoke(main, ["uninstall", "--config", str(patched_mcp_json)])
        assert result.exit_code == 0
        assert "filesystem: restored" in result.output
        assert "Gateway uninstalled" in result.output

    def test_uninstall_command_missing_config(self, runner: CliRunner, tmp_path: Path) -> None:
        """Uninstall with missing config should exit with error."""
        result = runner.invoke(main, ["uninstall", "--config", str(tmp_path / "nope.json")])
        assert result.exit_code == 1
        assert "Error" in result.output


class TestStatusCommand:
    """Tests for the status CLI command."""

    def test_status_command_not_installed(self, runner: CliRunner, mcp_json: Path) -> None:
        """Status should show not installed for unpatched config."""
        result = runner.invoke(main, ["status", "--config", str(mcp_json)])
        assert result.exit_code == 0
        assert "Gateway installed: no" in result.output
        assert "DIRECT" in result.output
        assert "filesystem" in result.output

    def test_status_command_installed(self, runner: CliRunner, patched_mcp_json: Path) -> None:
        """Status should show installed for patched config."""
        result = runner.invoke(main, ["status", "--config", str(patched_mcp_json)])
        assert result.exit_code == 0
        assert "Gateway installed: yes" in result.output
        assert "PROXIED" in result.output

    def test_status_command_no_servers(self, runner: CliRunner, tmp_path: Path) -> None:
        """Status with no servers should report none configured."""
        cfg = tmp_path / ".mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {}}))
        result = runner.invoke(main, ["status", "--config", str(cfg)])
        assert result.exit_code == 0
        assert "No servers configured" in result.output


class TestScanCommand:
    """Tests for the scan CLI command."""

    def test_scan_command(self, runner: CliRunner, mcp_json: Path) -> None:
        """Scan should list servers with status."""
        result = runner.invoke(main, ["scan", "--config", str(mcp_json)])
        assert result.exit_code == 0
        assert "1 MCP server(s)" in result.output
        assert "DIRECT" in result.output
        assert "filesystem" in result.output

    def test_scan_command_proxied(self, runner: CliRunner, patched_mcp_json: Path) -> None:
        """Scan should show PROXIED for patched servers."""
        result = runner.invoke(main, ["scan", "--config", str(patched_mcp_json)])
        assert result.exit_code == 0
        assert "PROXIED" in result.output

    def test_scan_command_empty(self, runner: CliRunner, tmp_path: Path) -> None:
        """Scan with no servers should report none found."""
        cfg = tmp_path / ".mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {}}))
        result = runner.invoke(main, ["scan", "--config", str(cfg)])
        assert result.exit_code == 0
        assert "No servers found" in result.output


class TestAuditCommand:
    """Tests for the audit CLI command."""

    def test_audit_command_no_log(self, runner: CliRunner, tmp_path: Path) -> None:
        """Audit with no log file should report no audit log."""
        result = runner.invoke(main, ["audit", "--log-path", str(tmp_path / "audit.jsonl")])
        assert result.exit_code == 0
        assert "No audit log found" in result.output

    def test_audit_command_with_events(self, runner: CliRunner, tmp_path: Path) -> None:
        """Audit with events should display them."""
        log_path = tmp_path / "audit.jsonl"
        event = {
            "event_type": "mcp_tool_call",
            "tool_name": "test-server/read_file",
            "action_taken": "allow",
            "violations": [],
            "parameters": {},
            "metadata": {"violation_count": 0},
            "timestamp": "2026-03-30T12:00:00Z",
        }
        log_path.write_text(json.dumps(event) + "\n")

        with patch("agentsec_core.logger.AuditLogger") as mock_cls:
            mock_logger = MagicMock()
            mock_event = MagicMock()
            mock_event.timestamp = None
            mock_event.action_taken = MagicMock()
            mock_event.action_taken.value = "allow"
            mock_event.tool_name = "test-server/read_file"
            mock_event.metadata = {"violation_count": 0}
            mock_logger.tail.return_value = [mock_event]
            mock_cls.return_value = mock_logger

            # Need the file to exist for the early check
            result = runner.invoke(main, ["audit", "--log-path", str(log_path)])
            assert result.exit_code == 0
            assert "read_file" in result.output

    def test_audit_command_filter_by_server(self, runner: CliRunner, tmp_path: Path) -> None:
        """Audit --server should filter events."""
        log_path = tmp_path / "audit.jsonl"
        log_path.write_text("{}\n")

        with patch("agentsec_core.logger.AuditLogger") as mock_cls:
            mock_logger = MagicMock()
            event_a = MagicMock()
            event_a.tool_name = "server-a/tool1"
            event_a.timestamp = None
            event_a.action_taken = MagicMock(value="allow")
            event_a.metadata = {"violation_count": 0}

            event_b = MagicMock()
            event_b.tool_name = "server-b/tool2"
            event_b.timestamp = None
            event_b.action_taken = MagicMock(value="allow")
            event_b.metadata = {"violation_count": 0}

            mock_logger.tail.return_value = [event_a, event_b]
            mock_cls.return_value = mock_logger

            result = runner.invoke(main, ["audit", "--log-path", str(log_path), "--server", "server-a"])
            assert result.exit_code == 0
            assert "server-a" in result.output
            assert "server-b" not in result.output


class TestReportCommand:
    """Tests for the report CLI command."""

    def test_report_command(self, runner: CliRunner) -> None:
        """Report should output reputation and data flow reports."""
        with (
            patch("mcp_gateway.reputation.ReputationDB") as mock_rep_cls,
            patch("mcp_gateway.monitor.DataFlowMonitor") as mock_mon_cls,
        ):
            mock_rep = MagicMock()
            mock_rep.get_report.return_value = "Reputation: OK"
            mock_rep_cls.return_value = mock_rep

            mock_mon = MagicMock()
            mock_mon.get_data_flow_report.return_value = "Data Flow: OK"
            mock_mon.detect_anomalies.return_value = []
            mock_mon_cls.return_value = mock_mon

            result = runner.invoke(main, ["report"])
            assert result.exit_code == 0
            assert "Reputation: OK" in result.output
            assert "Data Flow: OK" in result.output

    def test_report_command_with_anomalies(self, runner: CliRunner) -> None:
        """Report should display anomalies when detected."""
        with (
            patch("mcp_gateway.reputation.ReputationDB") as mock_rep_cls,
            patch("mcp_gateway.monitor.DataFlowMonitor") as mock_mon_cls,
        ):
            mock_rep = MagicMock()
            mock_rep.get_report.return_value = "Reputation report"
            mock_rep_cls.return_value = mock_rep

            mock_mon = MagicMock()
            mock_mon.get_data_flow_report.return_value = "Data flow report"
            mock_mon.detect_anomalies.return_value = ["test-server: high violation rate"]
            mock_mon_cls.return_value = mock_mon

            result = runner.invoke(main, ["report"])
            assert result.exit_code == 0
            assert "Anomalies Detected" in result.output
            assert "high violation rate" in result.output
