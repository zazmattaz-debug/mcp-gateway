"""Tests for MCP server reputation tracking."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_gateway.reputation import ReputationDB, ReputationEntry


@pytest.fixture()
def rep_db(tmp_path: Path) -> ReputationDB:
    """Create a ReputationDB with temp storage."""
    return ReputationDB(db_path=tmp_path / "reputation.json")


class TestReputationGet:
    """Tests for getting reputation entries."""

    def test_reputation_get_default(self, rep_db: ReputationDB) -> None:
        """Unknown servers should return default entry."""
        entry = rep_db.get("unknown-server")
        assert entry.server_name == "unknown-server"
        assert entry.trust_score == 100.0
        assert entry.total_violations == 0

    def test_reputation_get_after_update(self, rep_db: ReputationDB) -> None:
        """Should return updated entry after update."""
        rep_db.update("test-server", source="npm", total_calls=50)
        entry = rep_db.get("test-server")
        assert entry.source == "npm"
        assert entry.total_calls == 50


class TestReputationUpdate:
    """Tests for updating reputation entries."""

    def test_reputation_update(self, rep_db: ReputationDB) -> None:
        """Update should merge fields and recalculate score."""
        entry = rep_db.update("test", total_violations=2, total_calls=100)
        assert entry.total_violations == 2
        assert entry.total_calls == 100
        assert entry.trust_score == 80.0  # 100 - (2 * 10)

    def test_multiple_updates(self, rep_db: ReputationDB) -> None:
        """Sequential updates should accumulate."""
        rep_db.update("test", total_violations=1)
        entry = rep_db.update("test", anomaly_count=2)
        assert entry.total_violations == 1
        assert entry.anomaly_count == 2
        assert entry.trust_score == 80.0  # 100 - (1*10) - (2*5)


class TestTrustScore:
    """Tests for trust score calculation."""

    def test_trust_score_calculation(self, rep_db: ReputationDB) -> None:
        """Score = 100 - (violations * 10) - (anomalies * 5)."""
        entry = ReputationEntry(
            server_name="test",
            total_violations=3,
            anomaly_count=2,
        )
        score = rep_db.calculate_trust_score(entry)
        assert score == 60.0  # 100 - 30 - 10

    def test_trust_score_clamped_to_zero(self, rep_db: ReputationDB) -> None:
        """Score should not go below 0."""
        entry = ReputationEntry(
            server_name="test",
            total_violations=20,
            anomaly_count=10,
        )
        score = rep_db.calculate_trust_score(entry)
        assert score == 0.0

    def test_trust_score_perfect(self, rep_db: ReputationDB) -> None:
        """No violations = perfect score."""
        entry = ReputationEntry(server_name="test")
        score = rep_db.calculate_trust_score(entry)
        assert score == 100.0


class TestFlagSuspicious:
    """Tests for flagging servers."""

    def test_flag_suspicious(self, rep_db: ReputationDB) -> None:
        """Flagging should add reason and increment anomaly count."""
        rep_db.flag_suspicious("bad-server", "Excessive data exfiltration")
        entry = rep_db.get("bad-server")
        assert "Excessive data exfiltration" in entry.flags
        assert entry.anomaly_count == 1
        assert entry.trust_score == 95.0  # 100 - (0*10) - (1*5)

    def test_flag_duplicate_reason(self, rep_db: ReputationDB) -> None:
        """Same reason should not duplicate in flags list."""
        rep_db.flag_suspicious("bad-server", "reason1")
        rep_db.flag_suspicious("bad-server", "reason1")
        entry = rep_db.get("bad-server")
        assert entry.flags.count("reason1") == 1
        # But anomaly count still increments
        assert entry.anomaly_count == 2


class TestPersistence:
    """Tests for save/load."""

    def test_save_and_load(self, tmp_path: Path) -> None:
        """Data should survive save/load cycle."""
        db_path = tmp_path / "rep.json"
        db1 = ReputationDB(db_path=db_path)
        db1.update("server-a", total_calls=100, source="github")
        db1.save()

        db2 = ReputationDB(db_path=db_path)
        entry = db2.get("server-a")
        assert entry.total_calls == 100
        assert entry.source == "github"

    def test_report_output(self, rep_db: ReputationDB) -> None:
        """Report should contain server info."""
        rep_db.update("trusted-server", total_calls=500, total_violations=0)
        rep_db.update("shady-server", total_calls=10, total_violations=8)
        report = rep_db.get_report()
        assert "trusted-server" in report
        assert "shady-server" in report
        assert "UNTRUSTED" in report  # shady should be untrusted
