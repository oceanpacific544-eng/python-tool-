"""Automated unit tests for NumTrace-DF (with mocked HTTP responses)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from app import create_app, investigate_single_target
from core.cdr_engine import (
    analyze_cdr_records,
    batch_results_to_csv,
    extract_numbers_from_csv,
    run_batch_enrichment,
)
from core.forensics_report import ForensicAuditLedger, ForensicReportBuilder
from core.metadata_hlr import MetadataHlrEngine
from core.osint_pivot import OsintPivotEngine


class TestNumTraceDF(unittest.TestCase):
    def setUp(self) -> None:
        self.meta = MetadataHlrEngine(default_region="US")
        self.osint = OsintPivotEngine()

    def test_offline_metadata_and_risk_scoring(self) -> None:
        res = self.meta.analyze("+919876543210")
        self.assertTrue(res.valid_syntax)
        self.assertTrue(res.is_valid_number)
        self.assertEqual(res.iso_code, "IN")
        self.assertEqual(res.hlr_mnp.status_label, "OFFLINE_BASELINE")

        risky = self.meta.analyze("+252615550123")
        self.assertGreaterEqual(risky.risk.score, 25)

    @patch("core.metadata_hlr.requests.get")
    def test_hlr_mnp_portability_detection_mocked(self, mock_get: MagicMock) -> None:
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "live_status": "ACTIVE",
            "original_network_name": "Bharti Airtel",
            "current_network_name": "Reliance Jio",
            "is_ported": True,
            "is_roaming": False,
            "mccmnc": "405840",
        }
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        res = self.meta.analyze("+919876543210", enable_hlr=True, hlr_api_key="mock-hlr-key")
        self.assertEqual(res.hlr_mnp.status_label, "LIVE_HLR_VERIFIED")
        self.assertTrue(res.hlr_mnp.is_ported)
        self.assertEqual(res.hlr_mnp.current_carrier, "Reliance Jio")

    def test_osint_pivot_demo_breach_and_messaging(self) -> None:
        report = self.osint.run_pivot("+919876543210", is_valid=True, line_type="Mobile")
        self.assertEqual(report.breach_exposure.source, "local_demo_corpus")
        self.assertEqual(report.breach_exposure.exposure_count, 2)
        self.assertEqual(len(report.messaging_checks), 2)

    @patch("core.osint_pivot.requests.head")
    @patch("core.osint_pivot.requests.get")
    def test_osint_online_probes_mocked(self, mock_get: MagicMock, mock_head: MagicMock) -> None:
        tg_resp = MagicMock(status_code=200, text='<div class="tgme_page_title">Sample</div>')
        breach_resp = MagicMock(status_code=200)
        breach_resp.json.return_value = {"entries": [{"database_name": "SampleLeak2024"}]}
        breach_resp.raise_for_status.return_value = None
        mock_get.side_effect = [tg_resp, breach_resp]
        mock_head.return_value = MagicMock(status_code=200)

        pivot = self.osint.run_pivot(
            "+919876543210",
            is_valid=True,
            line_type="Mobile",
            enable_online_probes=True,
            breach_api_key="mock-breach-key",
        )
        self.assertEqual(pivot.breach_exposure.source, "external_breach_api")
        self.assertEqual(pivot.breach_exposure.exposure_count, 1)

    def test_cdr_night_activity_and_batch_enrichment(self) -> None:
        cdr_csv = (
            "caller,callee,timestamp,duration_sec,call_type\n"
            "+252615550123,+919876543210,2026-11-30T01:15:00Z,310,voice\n"
            "+252615550123,+919876543210,2026-11-30T02:42:00Z,245,voice\n"
            "+919876543210,+14155552671,2026-11-30T14:22:00Z,185,voice\n"
        )
        cdr = analyze_cdr_records(cdr_csv, metadata_engine=self.meta)
        self.assertEqual(cdr["total_cdr_records"], 3)
        self.assertGreaterEqual(len(cdr["night_activity_anomalies"]), 1)
        self.assertEqual(cdr["night_activity_anomalies"][0]["number"], "+252615550123")
        self.assertTrue(len(cdr["graph"]["nodes"]) >= 3)

        nums = extract_numbers_from_csv("number\n+919876543210\n+14155552671\n")
        batch = run_batch_enrichment(nums, self.meta, self.osint)
        self.assertEqual(batch["total_processed"], 2)
        self.assertIn("original_carrier", batch_results_to_csv(batch["results"]))

    def test_sqlite_hash_chain_and_pdf_json_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = ForensicAuditLedger(Path(tmp) / "forensic_audit.db")
            finding = investigate_single_target("+14155552671", self.meta, self.osint)
            ledger.append_event("CASE-1", "Examiner A", "SINGLE_INVESTIGATION", "+14155552671", {"ok": True})
            ledger.append_event("CASE-1", "Examiner A", "EXPORT_PDF", "+14155552671", {"ok": True})
            verification = ledger.verify_hash_chain()
            self.assertTrue(verification["chain_intact"])
            self.assertEqual(verification["total_entries"], 2)

            json_doc = json.loads(ForensicReportBuilder.to_json("CASE-1", "Examiner A", [finding]))
            self.assertEqual(len(json_doc["chain_of_custody"]["report_payload_sha256"]), 64)
            self.assertEqual(len(json_doc["section_hashes"]["target_findings_sha256"]), 64)

            pdf_bytes = ForensicReportBuilder.to_pdf_bytes("CASE-1", "Examiner A", [finding])
            self.assertTrue(pdf_bytes.startswith(b"%PDF"))

    def test_flask_dashboard_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(db_path=Path(tmp) / "audit.db")
            client = app.test_client()

            resp = client.post("/api/investigate", json={"number": "+14155552671", "case_id": "CASE-WEB"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["iso_code"], "US")

            audit_resp = client.get("/api/audit")
            self.assertEqual(audit_resp.status_code, 200)
            self.assertTrue(audit_resp.get_json()["integrity"]["chain_intact"])

    @patch("core.osint_pivot.requests.head")
    @patch("core.osint_pivot.requests.get")
    def test_social_footprint_scan_and_flask_route(self, mock_get: MagicMock, mock_head: MagicMock) -> None:
        def fake_get(url: str, **kwargs):  # type: ignore[no-untyped-def]
            if "api.github.com" in url:
                return MagicMock(status_code=200)
            if "gitlab.com" in url:
                m = MagicMock(status_code=200)
                m.json.return_value = [{"id": 1}]
                return m
            if "hacker-news" in url:
                m = MagicMock(status_code=200)
                m.json.return_value = {"id": "octocat"}
                return m
            if "gravatar.com" in url:
                return MagicMock(status_code=404)
            if "t.me" in url:
                return MagicMock(status_code=200, text="<html></html>")
            return MagicMock(status_code=404)

        mock_get.side_effect = fake_get
        mock_head.return_value = MagicMock(status_code=404)

        res = self.osint.scan_social_accounts(
            email="user@gmail.com",
            username="octocat",
            phone="+919876543210",
            enable_online=True,
        )
        self.assertGreaterEqual(res["summary"]["found_count"], 4)
        self.assertGreaterEqual(res["summary"]["manual_pivot_count"], 3)

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(db_path=Path(tmp) / "audit.db")
            client = app.test_client()
            resp = client.post(
                "/api/social-footprint",
                json={"email": "user@gmail.com", "username": "octocat"},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertGreaterEqual(resp.get_json()["summary"]["found_count"], 1)


if __name__ == "__main__":
    unittest.main()
