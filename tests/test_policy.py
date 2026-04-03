"""Tests for MCP gateway policy configuration."""

from __future__ import annotations

import pytest

from mcp_gateway.policy import ServerPolicy, create_default_config, load_gateway_config


class TestServerPolicy:
    """Tests for ServerPolicy dataclass."""

    def test_server_policy_frozen(self) -> None:
        """ServerPolicy should be immutable."""
        policy = ServerPolicy(server_name="test")
        with pytest.raises(AttributeError):
            policy.server_name = "changed"  # type: ignore[misc]

    def test_tool_allowed_with_empty_allowlist(self) -> None:
        """Empty allowed_tools means all tools allowed (unless blocked)."""
        policy = ServerPolicy(server_name="test")
        assert policy.is_tool_allowed("any_tool") is True

    def test_tool_blocked(self) -> None:
        """Blocked tools should be denied."""
        policy = ServerPolicy(server_name="test", blocked_tools=["delete_*"])
        assert policy.is_tool_allowed("delete_file") is False
        assert policy.is_tool_allowed("read_file") is True

    def test_tool_allowed_with_allowlist(self) -> None:
        """Only tools matching allowed_tools patterns should pass."""
        policy = ServerPolicy(
            server_name="test",
            allowed_tools=["read_*", "list_*"],
        )
        assert policy.is_tool_allowed("read_file") is True
        assert policy.is_tool_allowed("list_items") is True
        assert policy.is_tool_allowed("write_file") is False

    def test_blocked_takes_precedence(self) -> None:
        """Blocked tools should override allowed tools."""
        policy = ServerPolicy(
            server_name="test",
            allowed_tools=["*"],
            blocked_tools=["delete_*"],
        )
        assert policy.is_tool_allowed("read_file") is True
        assert policy.is_tool_allowed("delete_all") is False


class TestLoadGatewayConfig:
    """Tests for YAML config loading."""

    def test_load_gateway_config(self, tmp_path) -> None:
        """Valid YAML should parse into ServerPolicy objects."""
        config = tmp_path / "gateway.yaml"
        config.write_text("""
servers:
  filesystem:
    allowed_tools: ["read_*", "list_*"]
    blocked_tools: ["delete_*"]
    max_calls_per_minute: 30
    data_classification: internal
  gmail:
    allowed_tools: ["gmail_search*"]
    blocked_tools: ["gmail_send*"]
    max_calls_per_minute: 10
    data_classification: confidential
""")
        policies = load_gateway_config(config)

        assert "filesystem" in policies
        assert "gmail" in policies
        assert policies["filesystem"].max_calls_per_minute == 30
        assert policies["gmail"].data_classification == "confidential"

    def test_load_missing_file_raises(self, tmp_path) -> None:
        """Missing file should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            load_gateway_config(tmp_path / "nonexistent.yaml")

    def test_load_empty_servers(self, tmp_path) -> None:
        """Empty servers section should return empty dict."""
        config = tmp_path / "gateway.yaml"
        config.write_text("servers: {}")
        policies = load_gateway_config(config)
        assert policies == {}


class TestCreateDefaultConfig:
    """Tests for default config creation."""

    def test_create_default_config(self, tmp_path) -> None:
        """Should create a YAML file with commented examples."""
        config_path = tmp_path / "gateway.yaml"
        create_default_config(config_path)
        assert config_path.exists()
        content = config_path.read_text()
        assert "servers:" in content
        assert "allowed_tools" in content
