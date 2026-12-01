"""
NumTrace-DF: Forensic Chain-of-Custody & Court-Ready Reporting (core/forensics_report.py)
- Tamper-evident SQLite audit log (forensic_audit.db) linking current_hash -> prev_hash
- Structured JSON and PDF forensic reports stamped with overall & section-level SHA-256 hashes
- Supports ReportLab when installed, with a pure-Python PDF 1.4 fallback for Android Termux
"""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from reportlab.lib.pagesizes import LETTER
    from reportlab.pdfgen import canvas as rl_canvas

    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


def sha256_canonical(obj: Any) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON."""
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ForensicAuditLedger:
    """SQLite-backed hash-chained audit ledger (forensic_audit.db)."""

    def __init__(self, db_path: Path | str = "forensic_audit.db") -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS forensic_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    investigator_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target_query TEXT NOT NULL,
                    utc_timestamp TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    current_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def append_event(
        self,
        case_id: str,
        investigator_name: str,
        action_type: str,
        target_query: str,
        summary_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        utc_ts = datetime.now(timezone.utc).isoformat()
        summary_canonical = json.dumps(summary_data, sort_keys=True, separators=(",", ":"))

        with self._connect() as conn:
            last = conn.execute(
                "SELECT current_hash FROM forensic_audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["current_hash"] if last else ("0" * 64)

            hash_input = {
                "case_id": case_id,
                "investigator_name": investigator_name,
                "action_type": action_type,
                "target_query": target_query,
                "utc_timestamp": utc_ts,
                "summary_json": summary_canonical,
                "prev_hash": prev_hash,
            }
            current_hash = sha256_canonical(hash_input)

            cur = conn.execute(
                """
                INSERT INTO forensic_audit_log (
                    case_id, investigator_name, action_type, target_query,
                    utc_timestamp, summary_json, prev_hash, current_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    investigator_name,
                    action_type,
                    target_query,
                    utc_ts,
                    summary_canonical,
                    prev_hash,
                    current_hash,
                ),
            )
            conn.commit()
            row_id = cur.lastrowid

        return {
            "id": row_id,
            "case_id": case_id,
            "investigator_name": investigator_name,
            "action_type": action_type,
            "target_query": target_query,
            "utc_timestamp": utc_ts,
            "prev_hash": prev_hash,
            "current_hash": current_hash,
        }

    def list_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, case_id, investigator_name, action_type, target_query,
                       utc_timestamp, prev_hash, current_hash
                FROM forensic_audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def verify_hash_chain(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forensic_audit_log ORDER BY id ASC"
            ).fetchall()

        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {"chain_intact": False, "broken_at_id": row["id"], "total_entries": len(rows)}
            recomputed = sha256_canonical(
                {
                    "case_id": row["case_id"],
                    "investigator_name": row["investigator_name"],
                    "action_type": row["action_type"],
                    "target_query": row["target_query"],
                    "utc_timestamp": row["utc_timestamp"],
                    "summary_json": row["summary_json"],
                    "prev_hash": row["prev_hash"],
                }
            )
            if recomputed != row["current_hash"]:
                return {"chain_intact": False, "broken_at_id": row["id"], "total_entries": len(rows)}
            expected_prev = recomputed

        return {"chain_intact": True, "broken_at_id": None, "total_entries": len(rows)}


class ForensicReportBuilder:
    """Generates tamper-proof JSON & PDF reports with section-level and full SHA-256 hashes."""

    @staticmethod
    def build_report_payload(
        case_id: str,
        investigator_name: str,
        target_findings: List[Dict[str, Any]],
        cdr_summary: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        utc_ts = datetime.now(timezone.utc).isoformat()
        metadata_section = {
            "framework": "NumTrace-DF",
            "version": "1.0.0",
            "case_id": case_id,
            "investigator_name": investigator_name,
            "generated_at_utc": utc_ts,
        }
        findings_section = target_findings
        cdr_section = cdr_summary or {}

        section_hashes = {
            "case_metadata_sha256": sha256_canonical(metadata_section),
            "target_findings_sha256": sha256_canonical(findings_section),
            "cdr_analysis_sha256": sha256_canonical(cdr_section),
        }

        core_payload = {
            "metadata": metadata_section,
            "target_findings": findings_section,
            "cdr_summary": cdr_section,
            "section_hashes": section_hashes,
        }
        report_sha256 = sha256_canonical(core_payload)

        return {
            **core_payload,
            "chain_of_custody": {
                "hash_algorithm": "SHA-256",
                "report_payload_sha256": report_sha256,
                "verification_instruction": "Compute SHA-256 over canonical JSON of {metadata, target_findings, cdr_summary, section_hashes}.",
            },
        }

    @classmethod
    def to_json(
        cls,
        case_id: str,
        investigator_name: str,
        target_findings: List[Dict[str, Any]],
        cdr_summary: Optional[Dict[str, Any]] = None,
    ) -> str:
        bundle = cls.build_report_payload(case_id, investigator_name, target_findings, cdr_summary)
        return json.dumps(bundle, indent=2)

    @staticmethod
    def _pure_python_pdf_fallback(lines: List[str]) -> bytes:
        """Minimal zero-dependency PDF 1.4 writer when reportlab is unavailable (e.g., minimal Termux)."""
        cmds = []
        y = 755
        for line in lines[:52]:
            safe = line.encode("latin-1", "replace").decode("latin-1")
            safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            cmds.append(f"BT /F1 9 Tf 40 {y} Td ({safe}) Tj ET")
            y -= 13

        stream_bytes = "\n".join(cmds).encode("latin-1")
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
            f"4 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream endobj\n",
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
        ]
        buf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for obj in objs:
            offsets.append(len(buf))
            buf.extend(obj)
        xref = len(buf)
        buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("latin-1"))
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
        buf.extend(f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("latin-1"))
        return bytes(buf)

    @classmethod
    def to_pdf_bytes(
        cls,
        case_id: str,
        investigator_name: str,
        target_findings: List[Dict[str, Any]],
        cdr_summary: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        bundle = cls.build_report_payload(case_id, investigator_name, target_findings, cdr_summary)
        meta = bundle["metadata"]
        sec = bundle["section_hashes"]
        coc = bundle["chain_of_custody"]

        lines: List[str] = [
            "NUMTRACE-DF: COURT-READY TELECOM OSINT & FORENSICS REPORT",
            f"Case ID        : {meta['case_id']}",
            f"Investigator   : {meta['investigator_name']}",
            f"Generated UTC  : {meta['generated_at_utc']}",
            f"Report SHA-256 : {coc['report_payload_sha256']}",
            f"Sec1 Metadata  : {sec['case_metadata_sha256']}",
            f"Sec2 Findings  : {sec['target_findings_sha256']}",
            f"Sec3 CDR Graph : {sec['cdr_analysis_sha256']}",
            "-" * 78,
        ]

        for idx, rec in enumerate(target_findings, start=1):
            hlr = rec.get("hlr_mnp") or {}
            risk = rec.get("risk") or {}
            osint = rec.get("osint") or {}
            breach = osint.get("breach_exposure") or {}
            lines.extend(
                [
                    f"[{idx}] Target: {rec.get('e164') or rec.get('input_number')} | Valid: {rec.get('is_valid_number')}",
                    f"    Jurisdiction : {rec.get('country_name')} ({rec.get('iso_code')}) {rec.get('dial_code')} | {rec.get('telecom_circle')}",
                    f"    Orig Carrier : {rec.get('original_carrier')} | HLR Carrier: {hlr.get('current_carrier')} (Ported: {hlr.get('is_ported')})",
                    f"    Line & Risk  : {rec.get('line_type')} | Risk Score: {risk.get('score', 0)}/100 ({risk.get('tier', 'Low')})",
                    f"    OSINT Breach : Exposures={breach.get('exposure_count', 0)} ({breach.get('source', 'offline')})",
                ]
            )

        if cdr_summary:
            lines.extend(
                [
                    "-" * 78,
                    f"CDR SUMMARY: Records={cdr_summary.get('total_cdr_records')} | Entities={cdr_summary.get('unique_entities')} | Hub={cdr_summary.get('hub_entity')}",
                    f"Night Anomalies (00:00-04:59): {len(cdr_summary.get('night_activity_anomalies') or [])} flagged number(s)",
                ]
            )

        if not HAS_REPORTLAB:
            return cls._pure_python_pdf_fallback(lines)

        pdf_buf = io.BytesIO()
        c = rl_canvas.Canvas(pdf_buf, pagesize=LETTER)
        width, height = LETTER
        y = height - 45
        c.setFont("Helvetica-Bold", 12)
        c.drawString(40, y, lines[0])
        y -= 20
        c.setFont("Courier", 8.5)
        for line in lines[1:]:
            if y < 45:
                c.showPage()
                c.setFont("Courier", 8.5)
                y = height - 45
            c.drawString(40, y, line[:96])
            y -= 13
        c.save()
        return pdf_buf.getvalue()
