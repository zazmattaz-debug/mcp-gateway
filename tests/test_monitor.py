"""Tests for DataFlowMonitor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_gateway.monitor import DataFlowMonitor, ServerMetrics


@pytest.fixture()
def monitor(tmp_path: Path) -> DataFlowMonitor:
    """Create a DataFlowMonitor with temp metrics path."""
    return DataFlowMonitor(metrics_path=tmp_path / "metrics.json")


class TestRecordCall:
    """Tests for record_call()."""

    def test_record_call_creates_server(self, monitor: DataFlowMonitor) -> None:
        """Recording a call should auto-create server metrics."""
        monitor.record_call("test-server", "read_file", inbound_bytes=100, outbound_bytes=200)

        stats = monitor.get_stats("test-server")
        assert stats["server_name"] == "test-server"
        assert stats["total_calls"] == 1
        assert stats["bytes_inbound"] == 100
        assert stats["bytes_outbound"] == 200
        assert stats["tools_used"]["read_file"] == 1
        assert stats["last_call"] is not None

    def test_record_call_accumulates(self, monitor: DataFlowMonitor) -> None:
        """Multiple calls should accumulate metrics."""
        monitor.record_call("srv", "tool_a", inbound_bytes=10, outbound_bytes=20)
        monitor.record_call("srv", "tool_a", inbound_bytes=30, outbound_bytes=40)
        monitor.record_call("srv", "tool_b", inbound_bytes=5, outbound_bytes=5)

        stats = monitor.get_stats("srv")
        assert stats["total_calls"] == 3
        assert stats["bytes_inbound"] == 45
        assert stats["bytes_outbound"] == 65
        assert stats["tools_used"]["tool_a"] == 2
        assert stats["tools_used"]["tool_b"] == 1


class TestRecordViolation:
    """Tests for record_violation()."""

    def test_record_violation(self, monitor: DataFlowMonitor) -> None:
        """Recording a violation should increment the counter."""
        monitor.record_violation("bad-server")
        monitor.record_violation("bad-server")

        stats = monitor.get_stats("bad-server")
        assert stats["total_violations"] == 2

    def test_record_violation_creates_server(self, monitor: DataFlowMonitor) -> None:
        """Violation on unknown server should create metrics entry."""
        monitor.record_violation("new-server")
        stats = monitor.get_stats("new-server")
        assert stats["server_name"] == "new-server"
        assert stats["total_violations"] == 1
        assert stats["total_calls"] == 0


class TestGetStats:
    """Tests for get_stats()."""

    def test_get_stats_all_servers(self, monitor: DataFlowMonitor) -> None:
        """get_stats() without args should return all servers."""
        monitor.record_call("srv-a", "tool1", 10, 20)
        monitor.record_call("srv-b", "tool2", 30, 40)

        all_stats = monitor.get_stats()
        assert "srv-a" in all_stats
        assert "srv-b" in all_stats
        assert all_stats["srv-a"]["total_calls"] == 1
        assert all_stats["srv-b"]["total_calls"] == 1

    def test_get_stats_specific_server(self, monitor: DataFlowMonitor) -> None:
        """get_stats(server) should return only that server's metrics."""
        monitor.record_call("srv-a", "tool1", 10, 20)
        monitor.record_call("srv-b", "tool2", 30, 40)

        stats = monitor.get_stats("srv-a")
        assert stats["server_name"] == "srv-a"
        assert "srv-b" not in str(stats)

    def test_get_stats_unknown_server(self, monitor: DataFlowMonitor) -> None:
        """get_stats for unknown server should return empty dict."""
        stats = monitor.get_stats("nonexistent")
        assert stats == {}

    def test_get_stats_empty(self, monitor: DataFlowMonitor) -> None:
        """get_stats on fresh monitor should return empty dict."""
        assert monitor.get_stats() == {}


class TestDataFlowReport:
    """Tests for get_data_flow_report()."""

    def test_data_flow_report_empty(self, monitor: DataFlowMonitor) -> None:
        """Empty monitor should return 'no data' message."""
        report = monitor.get_data_flow_report()
        assert "No data flow recorded" in report

    def test_data_flow_report_with_data(self, monitor: DataFlowMonitor) -> None:
        """Report should include server names and metrics."""
        monitor.record_call("my-server", "read_file", 100, 200)
        monitor.record_violation("my-server")

        report = monitor.get_data_flow_report()
        assert "MCP Data Flow Report" in report
        assert "my-server" in report
        assert "Total calls:" in report
        assert "Total violations:" in report
        assert "read_file" in report

    def test_data_flow_report_sorted(self, monitor: DataFlowMonitor) -> None:
        """Report should list servers in sorted order."""
        monitor.record_call("z-server", "tool", 10, 10)
        monitor.record_call("a-server", "tool", 10, 10)

        report = monitor.get_data_flow_report()
        a_pos = report.index("a-server")
        z_pos = report.index("z-server")
        assert a_pos < z_pos


class TestDetectAnomalies:
    """Tests for detect_anomalies()."""

    def test_detect_anomalies_rate_spike(self, monitor: DataFlowMonitor) -> None:
        """High violation rate should be flagged."""
        # 2 calls, 1 violation = 50% rate > 10% threshold
        monitor.record_call("bad-srv", "tool", 10, 10)
        monitor.record_call("bad-srv", "tool", 10, 10)
        monitor.record_violation("bad-srv")

        anomalies = monitor.detect_anomalies()
        assert len(anomalies) >= 1
        assert "bad-srv" in anomalies[0]
        assert "violation rate" in anomalies[0]

    def test_detect_anomalies_high_outbound(self, monitor: DataFlowMonitor) -> None:
        """High outbound volume should be flagged."""
        monitor.record_call("big-srv", "tool", 100, 15_000_000)

        anomalies = monitor.detect_anomalies()
        assert any("high outbound volume" in a for a in anomalies)

    def test_detect_anomalies_clean(self, monitor: DataFlowMonitor) -> None:
        """Clean metrics should produce no anomalies."""
        monitor.record_call("good-srv", "tool", 100, 200)
        anomalies = monitor.detect_anomalies()
        assert anomalies == []

    def test_detect_anomalies_empty(self, monitor: DataFlowMonitor) -> None:
        """No servers should produce no anomalies."""
        assert monitor.detect_anomalies() == []

    def test_detect_anomalies_low_rate_not_flagged(self, monitor: DataFlowMonitor) -> None:
        """Violation rate below threshold should not be flagged."""
        # 100 calls, 1 violation = 1% rate < 10% threshold
        for _ in range(100):
            monitor.record_call("ok-srv", "tool", 10, 10)
        monitor.record_violation("ok-srv")

        anomalies = monitor.detect_anomalies()
        assert not any("violation rate" in a for a in anomalies)


class TestSaveAndLoad:
    """Tests for save() and load() persistence."""

    def test_save_and_load(self, tmp_path: Path) -> None:
        """Metrics should survive save/load cycle."""
        metrics_path = tmp_path / "metrics.json"

        monitor1 = DataFlowMonitor(metrics_path=metrics_path)
        monitor1.record_call("srv", "tool_x", 100, 200)
        monitor1.record_violation("srv")
        monitor1.save()

        assert metrics_path.exists()

        monitor2 = DataFlowMonitor(metrics_path=metrics_path)
        stats = monitor2.get_stats("srv")
        assert stats["total_calls"] == 1
        assert stats["total_violations"] == 1
        assert stats["bytes_inbound"] == 100
        assert stats["tools_used"]["tool_x"] == 1

    def test_load_missing_file(self, tmp_path: Path) -> None:
        """Loading from nonexistent file should not crash."""
        monitor = DataFlowMonitor(metrics_path=tmp_path / "nope.json")
        assert monitor.get_stats() == {}

    def test_load_corrupt_file(self, tmp_path: Path) -> None:
        """Loading corrupt JSON should not crash."""
        metrics_path = tmp_path / "metrics.json"
        metrics_path.write_text("not valid json {{{")

        monitor = DataFlowMonitor(metrics_path=metrics_path)
        assert monitor.get_stats() == {}

    def test_save_creates_parent_dirs(self, tmp_path: Path) -> None:
        """Save should create parent directories if missing."""
        metrics_path = tmp_path / "deep" / "nested" / "metrics.json"
        monitor = DataFlowMonitor(metrics_path=metrics_path)
        monitor.record_call("srv", "tool", 10, 20)
        monitor.save()
        assert metrics_path.exists()
