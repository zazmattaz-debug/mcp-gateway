"""Tests for MCP proxy scanning logic."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_gateway.proxy import MCPProxy


@pytest.fixture()
def proxy(tmp_path: Path) -> MCPProxy:
    """Create a proxy instance with temp log path."""
    return MCPProxy(
        server_command=["node", "test"],
        server_name="test-server",
        log_path=tmp_path / "audit.jsonl",
    )


class TestScanInbound:
    """Tests for inbound message scanning."""

    def test_scan_inbound_detects_tool_call(self, proxy: MCPProxy, tmp_path: Path) -> None:
        """Tool calls with secrets should be logged as violations."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "content": "sk-abc123456789012345678901234567890123",
                },
            },
        })
        proxy._scan_inbound(msg)

        assert proxy.stats["blocked"] == 1

        # Verify audit log was written
        log_path = tmp_path / "audit.jsonl"
        assert log_path.exists()
        lines = log_path.read_text().strip().splitlines()
        assert len(lines) >= 1
        event = json.loads(lines[0])
        assert event["event_type"] == "mcp_tool_call"
        assert event["tool_name"] == "test-server/write_file"

    def test_scan_inbound_clean_passes(self, proxy: MCPProxy) -> None:
        """Clean tool calls should not increment blocked count."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "/tmp/test.txt"},
            },
        })
        proxy._scan_inbound(msg)
        assert proxy.stats["blocked"] == 0

    def test_scan_inbound_ignores_non_tool_methods(self, proxy: MCPProxy) -> None:
        """Non-tool methods should be ignored."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {},
        })
        proxy._scan_inbound(msg)
        assert proxy.stats["blocked"] == 0

    def test_scan_inbound_handles_invalid_json(self, proxy: MCPProxy) -> None:
        """Invalid JSON should not crash."""
        proxy._scan_inbound("not valid json {{{")
        assert proxy.stats["blocked"] == 0


class TestScanOutbound:
    """Tests for outbound response scanning."""

    def test_scan_outbound_detects_leakage(self, proxy: MCPProxy) -> None:
        """Responses containing secrets should trigger warnings."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "result": {
                "content": [
                    {"type": "text", "text": "Here is the key: sk-live_abcdefghijklmnopqrst123456"}
                ]
            },
        })
        with patch("mcp_gateway.proxy.logger") as mock_logger:
            proxy._scan_outbound(msg)
            mock_logger.warning.assert_called()

    def test_scan_outbound_clean_passes(self, proxy: MCPProxy) -> None:
        """Clean responses should not trigger warnings."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "result": {
                "content": [
                    {"type": "text", "text": "Hello, world!"}
                ]
            },
        })
        with patch("mcp_gateway.proxy.logger") as mock_logger:
            proxy._scan_outbound(msg)
            mock_logger.warning.assert_not_called()


class TestStats:
    """Tests for proxy statistics tracking."""

    def test_stats_tracking(self, proxy: MCPProxy) -> None:
        """Stats should start at zero."""
        assert proxy.stats == {"inbound": 0, "outbound": 0, "blocked": 0}

    def test_stats_returns_copy(self, proxy: MCPProxy) -> None:
        """Stats property should return a copy, not the internal dict."""
        stats = proxy.stats
        stats["inbound"] = 999
        assert proxy.stats["inbound"] == 0


class TestProxyInit:
    """Tests for MCPProxy initialization."""

    def test_proxy_init_creates_log_dir(self, tmp_path: Path) -> None:
        """Proxy init should create parent directories for log path."""
        log_path = tmp_path / "deep" / "nested" / "audit.jsonl"
        proxy = MCPProxy(
            server_command=["node", "test"],
            server_name="test",
            log_path=log_path,
        )
        assert log_path.parent.exists()

    def test_scan_inbound_non_json_ignored(self, proxy: MCPProxy) -> None:
        """Non-JSON lines should be silently ignored without crashing."""
        proxy._scan_inbound("plain text message, not json")
        proxy._scan_inbound("")
        proxy._scan_inbound("   ")
        assert proxy.stats["blocked"] == 0

    def test_scan_outbound_non_json_ignored(self, proxy: MCPProxy) -> None:
        """Non-JSON outbound lines should be silently ignored."""
        proxy._scan_outbound("plain text response")
        proxy._scan_outbound("")
        proxy._scan_outbound("   ")
        # No assertion beyond not crashing

    def test_scan_outbound_non_dict_result(self, proxy: MCPProxy) -> None:
        """Outbound with non-dict result should be silently ignored."""
        msg = json.dumps({"jsonrpc": "2.0", "result": "just a string"})
        proxy._scan_outbound(msg)
        # Should not crash

    def test_scan_outbound_non_list_content(self, proxy: MCPProxy) -> None:
        """Outbound with non-list content field should be silently ignored."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "result": {"content": "not a list"},
        })
        proxy._scan_outbound(msg)
        # Should not crash

    def test_scan_inbound_tools_execute_method(self, proxy: MCPProxy, tmp_path: Path) -> None:
        """tools/execute method should also be scanned like tools/call."""
        msg = json.dumps({
            "jsonrpc": "2.0",
            "method": "tools/execute",
            "params": {
                "name": "write_file",
                "arguments": {
                    "content": "sk-abc123456789012345678901234567890123",
                },
            },
        })
        proxy._scan_inbound(msg)
        assert proxy.stats["blocked"] == 1
