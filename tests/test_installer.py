"""Tests for .mcp.json auto-installer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_gateway.installer import install, is_installed, uninstall


@pytest.fixture()
def mcp_json(tmp_path: Path) -> Path:
    """Create a fake .mcp.json."""
    config = {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem"],
            },
            "stitch": {
                "command": "node",
                "args": ["stitch-server/index.js"],
            },
        }
    }
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(config, indent=2))
    return path


class TestInstall:
    """Tests for install()."""

    def test_install_patches_mcp_json(self, mcp_json: Path) -> None:
        """Install should wrap server commands with gateway proxy."""
        results = install(mcp_json)

        assert results["filesystem"] == "installed"
        assert results["stitch"] == "installed"

        config = json.loads(mcp_json.read_text())
        fs_cfg = config["mcpServers"]["filesystem"]

        assert fs_cfg["command"] == "mcp-gateway"
        assert fs_cfg["args"][0] == "proxy"
        assert "--server" in fs_cfg["args"]
        assert "filesystem" in fs_cfg["args"]
        assert "--" in fs_cfg["args"]
        assert "npx" in fs_cfg["args"]

    def test_install_creates_backup(self, mcp_json: Path) -> None:
        """Install should create .mcp.json.bak."""
        install(mcp_json)
        backup = Path(f"{mcp_json}.bak")
        assert backup.exists()

        # Backup should contain original config
        original = json.loads(backup.read_text())
        assert original["mcpServers"]["filesystem"]["command"] == "npx"

    def test_install_idempotent(self, mcp_json: Path) -> None:
        """Installing twice should not double-wrap."""
        install(mcp_json)
        results = install(mcp_json)

        assert results["filesystem"] == "already_installed"
        assert results["stitch"] == "already_installed"

    def test_install_missing_file_raises(self, tmp_path: Path) -> None:
        """Installing from nonexistent file should raise."""
        with pytest.raises(FileNotFoundError):
            install(tmp_path / "nonexistent.json")


class TestUninstall:
    """Tests for uninstall()."""

    def test_uninstall_restores(self, mcp_json: Path) -> None:
        """Uninstall should restore original commands."""
        install(mcp_json)
        results = uninstall(mcp_json)

        assert results["filesystem"] == "restored"
        assert results["stitch"] == "restored"

        config = json.loads(mcp_json.read_text())
        assert config["mcpServers"]["filesystem"]["command"] == "npx"
        assert config["mcpServers"]["stitch"]["command"] == "node"

    def test_uninstall_not_patched(self, mcp_json: Path) -> None:
        """Uninstalling unpatched config should report not_patched."""
        results = uninstall(mcp_json)
        assert results["filesystem"] == "not_patched"


class TestIsInstalled:
    """Tests for is_installed()."""

    def test_is_installed_check(self, mcp_json: Path) -> None:
        """Should correctly detect install state."""
        assert is_installed(mcp_json) is False
        install(mcp_json)
        assert is_installed(mcp_json) is True
        uninstall(mcp_json)
        assert is_installed(mcp_json) is False

    def test_is_installed_missing_file(self, tmp_path: Path) -> None:
        """Missing file should return False, not raise."""
        assert is_installed(tmp_path / "nope.json") is False

    def test_is_installed_corrupt_json(self, tmp_path: Path) -> None:
        """Corrupt JSON should return False, not crash."""
        path = tmp_path / ".mcp.json"
        path.write_text("not valid json {{{")
        assert is_installed(path) is False


class TestInstallEdgeCases:
    """Edge case tests for install/uninstall."""

    def test_install_no_mcp_json(self, tmp_path: Path) -> None:
        """Installing when .mcp.json doesn't exist should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError, match="MCP config not found"):
            install(tmp_path / "nonexistent.mcp.json")

    def test_uninstall_no_backup(self, tmp_path: Path) -> None:
        """Uninstalling unpatched config without backup should return not_patched."""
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
        backup = Path(f"{path}.bak")

        results = uninstall(path)
        assert results["filesystem"] == "not_patched"
        # No backup file should have been created
        assert not backup.exists()

    def test_uninstall_falls_back_to_backup(self, tmp_path: Path) -> None:
        """Uninstall with no _original_command but .bak should restore from backup."""
        config = {
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                },
            }
        }
        path = tmp_path / ".mcp.json"
        backup = Path(f"{path}.bak")
        # Write original to backup
        backup.write_text(json.dumps(config, indent=2))
        # Write a modified version (but without _original_command marker)
        modified = {"mcpServers": {"filesystem": {"command": "something-else", "args": []}}}
        path.write_text(json.dumps(modified, indent=2))

        results = uninstall(path)
        assert results["filesystem"] == "not_patched"
        assert results.get("_backup") == "restored_from_backup"

        # Config should now match the backup
        restored = json.loads(path.read_text())
        assert restored["mcpServers"]["filesystem"]["command"] == "npx"

    def test_install_already_installed(self, mcp_json: Path) -> None:
        """Installing twice should mark all servers as already_installed."""
        install(mcp_json)
        results = install(mcp_json)
        for name, status in results.items():
            assert status == "already_installed"

    def test_install_preserves_original_args(self, mcp_json: Path) -> None:
        """Patched config should store original args for restoration."""
        install(mcp_json)
        config = json.loads(mcp_json.read_text())
        fs_cfg = config["mcpServers"]["filesystem"]
        assert fs_cfg["_original_command"] == "npx"
        assert fs_cfg["_original_args"] == ["-y", "@modelcontextprotocol/server-filesystem"]

    def test_install_uninstall_roundtrip(self, mcp_json: Path) -> None:
        """Full install -> uninstall cycle should restore exact original config."""
        original = json.loads(mcp_json.read_text())
        install(mcp_json)
        uninstall(mcp_json)
        restored = json.loads(mcp_json.read_text())
        assert restored == original


class TestGetServerList:
    """Tests for get_server_list()."""

    def test_get_server_list_missing_file(self, tmp_path: Path) -> None:
        """Missing file should return empty list."""
        from mcp_gateway.installer import get_server_list
        assert get_server_list(tmp_path / "nope.json") == []

    def test_get_server_list_corrupt_json(self, tmp_path: Path) -> None:
        """Corrupt JSON should return empty list."""
        from mcp_gateway.installer import get_server_list
        path = tmp_path / ".mcp.json"
        path.write_text("bad json")
        assert get_server_list(path) == []

    def test_get_server_list_returns_details(self, mcp_json: Path) -> None:
        """Server list should include name, command, patched status."""
        from mcp_gateway.installer import get_server_list
        servers = get_server_list(mcp_json)
        assert len(servers) == 2
        names = {s["name"] for s in servers}
        assert "filesystem" in names
        assert "stitch" in names
        for srv in servers:
            assert srv["patched"] == "no"
