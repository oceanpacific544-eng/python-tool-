#!/usr/bin/env python3
"""
NumTrace-DF: Telecom OSINT, CDR Link Analysis & Digital Forensics Framework
Dual-Mode Entrypoint (Rich CLI + Flask Web Dashboard)

Examples:
  python app.py --number +919876543210 --case-id CASE-2026-01 --investigator "A. Sharma" --export pdf
  python app.py --batch sample_numbers.csv --export json
  python app.py --cdr sample_cdr.csv --export pdf
  python app.py --web --port 5000
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import Flask, Response, jsonify, render_template, request
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.cdr_engine import (
    analyze_cdr_records,
    batch_results_to_csv,
    extract_numbers_from_csv,
    extract_numbers_from_xlsx,
    run_batch_enrichment,
)
from core.forensics_report import ForensicAuditLedger, ForensicReportBuilder
from core.metadata_hlr import MetadataHlrEngine
from core.osint_pivot import OsintPivotEngine

BASE_DIR = Path(__file__).resolve().parent
console = Console()


def investigate_single_target(
    raw_number: str,
    metadata_engine: MetadataHlrEngine,
    osint_engine: OsintPivotEngine,
    region_hint: str = "US",
    enable_hlr: bool = False,
    hlr_provider: str = "auto",
    hlr_api_key: Optional[str] = None,
    enable_osint_online: bool = False,
    breach_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full metadata + HLR + OSINT pivot + integrated risk calculation."""
    intel = metadata_engine.analyze(
        raw_number=raw_number,
        region_hint=region_hint,
        enable_hlr=enable_hlr,
        hlr_provider=hlr_provider,
        hlr_api_key=hlr_api_key,
    )
    osint_report = osint_engine.run_pivot(
        e164=intel.e164,
        is_valid=intel.is_valid_number,
        line_type=intel.line_type,
        enable_online_probes=enable_osint_online,
        breach_api_key=breach_api_key,
    )

    if osint_report.breach_exposure.risk_contribution > 0 and intel.valid_syntax:
        intel.risk = metadata_engine.calculate_risk(
            e164=intel.e164,
            is_valid=intel.is_valid_number,
            is_possible=intel.is_possible_number,
            country_code=intel.country_code,
            line_type=intel.line_type,
            original_carrier=intel.original_carrier,
            hlr_mnp=intel.hlr_mnp,
            extra_breach_risk=osint_report.breach_exposure.risk_contribution,
        )

    payload = intel.to_dict()
    payload["osint"] = osint_report.to_dict()
    return payload


def create_app(db_path: Path | str | None = None) -> Flask:
    app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
    ledger = ForensicAuditLedger(db_path or (BASE_DIR / "forensic_audit.db"))
    metadata_engine = MetadataHlrEngine()
    osint_engine = OsintPivotEngine()

    @app.route("/", methods=["GET"])
    def dashboard() -> str:
        return render_template("dashboard.html")

    @app.route("/api/investigate", methods=["POST"])
    def api_investigate() -> Response:
        body: Dict[str, Any] = request.get_json(silent=True) or {}
        number = str(body.get("number", "")).strip()
        region = str(body.get("region", "US")).strip() or "US"
        case_id = str(body.get("case_id", "CASE-NTDF-2026")).strip() or "CASE-NTDF-2026"
        investigator = str(body.get("investigator_name", "Forensic Examiner")).strip() or "Forensic Examiner"

        result = investigate_single_target(
            raw_number=number,
            metadata_engine=metadata_engine,
            osint_engine=osint_engine,
            region_hint=region,
            enable_hlr=bool(body.get("enable_hlr", False)),
            hlr_provider=str(body.get("hlr_provider", "auto")),
            hlr_api_key=body.get("hlr_api_key"),
            enable_osint_online=bool(body.get("enable_osint_online", False)),
            breach_api_key=body.get("breach_api_key"),
        )

        audit_entry = ledger.append_event(
            case_id=case_id,
            investigator_name=investigator,
            action_type="SINGLE_TARGET_INVESTIGATION",
            target_query=result.get("e164") or number,
            summary_data={
                "valid": result.get("is_valid_number"),
                "risk_score": (result.get("risk") or {}).get("score"),
                "hlr_status": (result.get("hlr_mnp") or {}).get("status_label"),
            },
        )
        result["audit_entry"] = audit_entry
        status = 200 if not result.get("error") else 400
        return jsonify(result), status

    @app.route("/api/batch", methods=["POST"])
    def api_batch() -> Response:
        numbers: List[str] = []
        region = request.form.get("region") or "US"
        case_id = request.form.get("case_id") or "CASE-BATCH-2026"
        investigator = request.form.get("investigator_name") or "Forensic Examiner"

        if "file" in request.files:
            uploaded = request.files["file"]
            fname = (uploaded.filename or "").lower()
            raw_bytes = uploaded.read()
            if fname.endswith(".xlsx"):
                try:
                    numbers = extract_numbers_from_xlsx(raw_bytes)
                except RuntimeError as exc:
                    return jsonify({"error": str(exc)}), 400
            else:
                numbers = extract_numbers_from_csv(raw_bytes.decode("utf-8", errors="replace"))
        else:
            body = request.get_json(silent=True) or {}
            region = str(body.get("region", "US"))
            case_id = str(body.get("case_id", case_id))
            investigator = str(body.get("investigator_name", investigator))
            if isinstance(body.get("csv_text"), str):
                numbers = extract_numbers_from_csv(body["csv_text"])
            elif isinstance(body.get("numbers"), list):
                numbers = [str(x).strip() for x in body["numbers"] if str(x).strip()]

        if not numbers:
            return jsonify({"error": "No phone numbers found in uploaded CSV/XLSX payload."}), 400

        batch_summary = run_batch_enrichment(
            numbers[:2000],
            metadata_engine=metadata_engine,
            osint_engine=osint_engine,
            region_hint=region,
        )
        batch_summary["enriched_csv"] = batch_results_to_csv(batch_summary["results"])

        ledger.append_event(
            case_id=case_id,
            investigator_name=investigator,
            action_type="BATCH_ENRICHMENT",
            target_query=f"{batch_summary['total_processed']}_numbers",
            summary_data={
                "valid": batch_summary["valid_count"],
                "elevated_risk": batch_summary["elevated_risk_count"],
            },
        )
        return jsonify(batch_summary), 200

    @app.route("/api/cdr", methods=["POST"])
    def api_cdr() -> Response:
        case_id = request.form.get("case_id") or "CASE-CDR-2026"
        investigator = request.form.get("investigator_name") or "Forensic Examiner"

        if "file" in request.files:
            csv_text = request.files["file"].read().decode("utf-8", errors="replace")
        else:
            body = request.get_json(silent=True) or {}
            csv_text = str(body.get("csv_text", ""))
            case_id = str(body.get("case_id", case_id))
            investigator = str(body.get("investigator_name", investigator))

        if not csv_text.strip():
            return jsonify({"error": "CDR CSV payload is required."}), 400

        try:
            cdr_summary = analyze_cdr_records(csv_text, metadata_engine=metadata_engine)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        ledger.append_event(
            case_id=case_id,
            investigator_name=investigator,
            action_type="CDR_LINK_ANALYSIS",
            target_query=f"hub:{cdr_summary['hub_entity']}",
            summary_data={
                "records": cdr_summary["total_cdr_records"],
                "night_anomalies": len(cdr_summary["night_activity_anomalies"]),
            },
        )
        return jsonify(cdr_summary), 200

    @app.route("/api/social-footprint", methods=["POST"])
    def api_social_footprint() -> Response:
        body: Dict[str, Any] = request.get_json(silent=True) or {}
        email = str(body.get("email", "")).strip() or None
        username = str(body.get("username", "")).strip() or None
        phone = str(body.get("phone", "")).strip() or None
        region = str(body.get("region", "US")).strip() or "US"
        case_id = str(body.get("case_id", "CASE-NTDF-2026")).strip() or "CASE-NTDF-2026"
        investigator = str(body.get("investigator_name", "Forensic Examiner")).strip() or "Forensic Examiner"

        try:
            report = osint_engine.scan_social_accounts(
                email=email,
                username=username,
                phone=phone,
                region=region,
                enable_online=bool(body.get("enable_online", True)),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        ledger.append_event(
            case_id=case_id,
            investigator_name=investigator,
            action_type="SOCIAL_FOOTPRINT_SCAN",
            target_query=f"user:{bool(username)}|email:{bool(email)}|phone:{bool(phone)}",
            summary_data=report["summary"],
        )
        return jsonify(report), 200

    @app.route("/api/audit", methods=["GET"])
    def api_audit() -> Response:
        limit = request.args.get("limit", default=50, type=int)
        return jsonify(
            {
                "integrity": ledger.verify_hash_chain(),
                "events": ledger.list_events(limit=limit),
            }
        ), 200

    @app.route("/api/export", methods=["POST"])
    def api_export() -> Response:
        body: Dict[str, Any] = request.get_json(silent=True) or {}
        fmt = str(body.get("format", "json")).lower()
        case_id = str(body.get("case_id", "CASE-NTDF-2026")).strip() or "CASE-NTDF-2026"
        investigator = str(body.get("investigator_name", "Forensic Examiner")).strip() or "Forensic Examiner"
        findings = body.get("findings") or []
        cdr_summary = body.get("cdr_summary")

        ledger.append_event(
            case_id=case_id,
            investigator_name=investigator,
            action_type=f"EXPORT_REPORT_{fmt.upper()}",
            target_query=f"{len(findings)}_targets",
            summary_data={"has_cdr": bool(cdr_summary)},
        )

        if fmt == "pdf":
            pdf_bytes = ForensicReportBuilder.to_pdf_bytes(case_id, investigator, findings, cdr_summary)
            return Response(
                pdf_bytes,
                mimetype="application/pdf",
                headers={"Content-Disposition": f"attachment; filename={case_id}.pdf"},
            )

        json_doc = ForensicReportBuilder.to_json(case_id, investigator, findings, cdr_summary)
        return Response(
            json_doc,
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename={case_id}.json"},
        )

    @app.route("/api/samples/<sample_name>", methods=["GET"])
    def api_sample(sample_name: str) -> Response:
        allowed = {"sample_numbers.csv", "sample_cdr.csv"}
        if sample_name not in allowed:
            return jsonify({"error": "Unknown sample dataset."}), 404
        sample_path = BASE_DIR / sample_name
        if not sample_path.exists():
            return jsonify({"error": "Sample dataset missing."}), 404
        return Response(sample_path.read_text(encoding="utf-8"), mimetype="text/csv")

    return app


def render_cli_investigation(rec: Dict[str, Any]) -> None:
    if rec.get("error"):
        console.print(Panel(f"[bold red]{rec['error']}[/bold red]", title="Input Validation Error"))
        return

    hlr = rec.get("hlr_mnp") or {}
    risk = rec.get("risk") or {}
    osint = rec.get("osint") or {}
    breach = osint.get("breach_exposure") or {}
    msg_flags = osint.get("messaging_checks") or []

    table = Table(title="NumTrace-DF Investigation Dossier", header_style="bold cyan")
    table.add_column("Forensic Field", style="bold white", width=26)
    table.add_column("Extracted Value")

    risk_color = "red" if risk.get("score", 0) >= 75 else "yellow" if risk.get("score", 0) >= 35 else "green"
    rows = [
        ("E.164 Canonical", rec.get("e164")),
        ("Valid / Possible", f"{rec.get('is_valid_number')} / {rec.get('is_possible_number')}"),
        ("Country & Dial Code", f"{rec.get('country_name')} ({rec.get('iso_code')}) [{rec.get('dial_code')}]"),
        ("Telecom Circle / Region", rec.get("telecom_circle")),
        ("Original Carrier", rec.get("original_carrier")),
        ("HLR / Current Carrier", f"{hlr.get('current_carrier')} [{hlr.get('status_label')}]"),
        ("MNP Ported", str(hlr.get("is_ported"))),
        ("Line Type", rec.get("line_type")),
        ("Timezones", ", ".join(rec.get("timezones") or ["N/A"])),
        ("Risk Score", f"[{risk_color}]{risk.get('score')}/100 ({risk.get('tier')})[/{risk_color}]"),
        ("Messaging Pivots", "; ".join(f"{m['platform']}: {m['status']}" for m in msg_flags) or "None"),
        ("Breach Exposure", f"{breach.get('exposure_count', 0)} hit(s) via {breach.get('source')}"),
    ]
    for k, v in rows:
        table.add_row(k, str(v))
    console.print(table)


def render_cli_social_footprint(report: Dict[str, Any]) -> None:
    summary = report.get("summary") or {}
    table = Table(
        title=(
            f"Social Media & Account Presence ({summary.get('found_count', 0)} Found / "
            f"{summary.get('total_checked', 0)} Checked)"
        ),
        header_style="bold cyan",
    )
    table.add_column("Platform", style="bold white")
    table.add_column("Input")
    table.add_column("Status")
    table.add_column("Details")
    for row in report.get("results") or []:
        st = row.get("status", "")
        st_fmt = f"[green]{st}[/green]" if st == "found" else (f"[yellow]{st}[/yellow]" if st == "manual_pivot" else f"[dim]{st}[/dim]")
        table.add_row(str(row.get("platform")), str(row.get("input_type")), st_fmt, str(row.get("details")))
    console.print(table)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NumTrace-DF: Telecom OSINT, CDR Link Analysis & Digital Forensics Framework"
    )
    parser.add_argument("--number", help="Single phone number to investigate")
    parser.add_argument("--email", help="Email address for social/account footprint scan")
    parser.add_argument("--username", help="Username/handle for social media presence scan")
    parser.add_argument("--region", default="US", help="Default ISO region hint (e.g., IN, US, GB)")
    parser.add_argument("--case-id", default="CASE-NTDF-2026", help="Forensic Case ID")
    parser.add_argument("--investigator", default="Forensic Examiner", help="Investigator name for reports & audit log")
    parser.add_argument("--hlr", action="store_true", help="Enable HLR/MNP carrier portability lookup")
    parser.add_argument("--osint-online", action="store_true", help="Enable passive wa.me/t.me & online breach probes")
    parser.add_argument("--batch", help="Path to CSV or XLSX batch phone number list")
    parser.add_argument("--cdr", help="Path to Call Detail Record (CDR) CSV file")
    parser.add_argument("--export", choices=["pdf", "json", "csv"], help="Export report format")
    parser.add_argument("--out", help="Custom output file path")
    parser.add_argument("--db", default="forensic_audit.db", help="SQLite audit ledger path")
    parser.add_argument("--web", action="store_true", help="Launch Flask Dark-Mode Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Flask bind host")
    parser.add_argument("--port", type=int, default=5000, help="Flask port")
    args = parser.parse_args()

    if args.web:
        console.print(f"[bold cyan]NumTrace-DF Dashboard running at http://{args.host}:{args.port}[/bold cyan]")
        create_app(db_path=args.db).run(host=args.host, port=args.port, debug=False)
        return 0

    meta_engine = MetadataHlrEngine(default_region=args.region)
    osint_engine = OsintPivotEngine()
    ledger = ForensicAuditLedger(args.db)

    findings: List[Dict[str, Any]] = []
    cdr_summary: Optional[Dict[str, Any]] = None

    if args.number:
        res = investigate_single_target(
            raw_number=args.number,
            metadata_engine=meta_engine,
            osint_engine=osint_engine,
            region_hint=args.region,
            enable_hlr=args.hlr,
            enable_osint_online=args.osint_online,
        )
        findings.append(res)
        audit = ledger.append_event(
            args.case_id,
            args.investigator,
            "CLI_SINGLE_INVESTIGATION",
            res.get("e164") or args.number,
            {"risk": (res.get("risk") or {}).get("score")},
        )
        render_cli_investigation(res)
        console.print(f"[dim]Audit Hash ({args.db}): {audit['current_hash']}[/dim]")
        if args.email or args.username:
            social_rep = osint_engine.scan_social_accounts(
                email=args.email,
                username=args.username,
                phone=args.number,
                region=args.region,
                enable_online=args.osint_online,
            )
            render_cli_social_footprint(social_rep)

    elif args.email or args.username:
        try:
            social_rep = osint_engine.scan_social_accounts(
                email=args.email,
                username=args.username,
                phone=None,
                region=args.region,
                enable_online=True,
            )
        except ValueError as exc:
            console.print(f"[bold red]{exc}[/bold red]")
            return 1
        audit = ledger.append_event(
            args.case_id,
            args.investigator,
            "CLI_SOCIAL_FOOTPRINT",
            f"user:{bool(args.username)}|email:{bool(args.email)}",
            social_rep["summary"],
        )
        render_cli_social_footprint(social_rep)
        console.print(f"[dim]Audit Hash ({args.db}): {audit['current_hash']}[/dim]")

    elif args.batch:
        batch_path = Path(args.batch)
        if not batch_path.exists():
            console.print(f"[bold red]Batch file not found: {batch_path}[/bold red]")
            return 1
        if batch_path.suffix.lower() == ".xlsx":
            nums = extract_numbers_from_xlsx(batch_path.read_bytes())
        else:
            nums = extract_numbers_from_csv(batch_path.read_text(encoding="utf-8"))
        batch = run_batch_enrichment(nums, meta_engine, osint_engine, region_hint=args.region, enable_hlr=args.hlr)
        findings = batch["results"]
        ledger.append_event(
            args.case_id,
            args.investigator,
            "CLI_BATCH_ENRICHMENT",
            str(batch_path.name),
            {"total": batch["total_processed"], "valid": batch["valid_count"]},
        )
        console.print(
            Panel(
                f"Processed: {batch['total_processed']} | Valid: {batch['valid_count']} | "
                f"Elevated Risk: {batch['elevated_risk_count']} | Throughput: {batch['throughput_per_sec']} num/s",
                title="Batch Enrichment Complete",
            )
        )
        if args.export == "csv":
            out_path = Path(args.out or f"{args.case_id}_enriched.csv")
            out_path.write_text(batch_results_to_csv(findings), encoding="utf-8")
            console.print(f"[bold green]Saved enriched CSV to {out_path}[/bold green]")
            return 0

    elif args.cdr:
        cdr_path = Path(args.cdr)
        if not cdr_path.exists():
            console.print(f"[bold red]CDR file not found: {cdr_path}[/bold red]")
            return 1
        cdr_summary = analyze_cdr_records(cdr_path.read_text(encoding="utf-8"), metadata_engine=meta_engine)
        ledger.append_event(
            args.case_id,
            args.investigator,
            "CLI_CDR_ANALYSIS",
            str(cdr_path.name),
            {"records": cdr_summary["total_cdr_records"], "hub": cdr_summary["hub_entity"]},
        )
        console.print(
            Panel(
                f"CDR Records: {cdr_summary['total_cdr_records']} | Entities: {cdr_summary['unique_entities']} | "
                f"Hub: {cdr_summary['hub_entity']} | Night Anomalies: {len(cdr_summary['night_activity_anomalies'])}",
                title="CDR Link Analysis Summary",
            )
        )
        for anom in cdr_summary["night_activity_anomalies"]:
            console.print(
                f"[yellow]Night Activity Anomaly:[/yellow] {anom['number']} "
                f"({anom['night_events']}/{anom['total_events']} calls in 00:00–04:59)"
            )
    else:
        parser.print_help()
        return 0

    if args.export and (findings or cdr_summary):
        out_path = Path(args.out or f"{args.case_id}_report.{args.export}")
        if args.export == "pdf":
            out_path.write_bytes(
                ForensicReportBuilder.to_pdf_bytes(args.case_id, args.investigator, findings, cdr_summary)
            )
        else:
            out_path.write_text(
                ForensicReportBuilder.to_json(args.case_id, args.investigator, findings, cdr_summary),
                encoding="utf-8",
            )
        bundle = ForensicReportBuilder.build_report_payload(args.case_id, args.investigator, findings, cdr_summary)
        console.print(f"[bold green]Exported {args.export.upper()} report to {out_path}[/bold green]")
        console.print(f"[dim]Report SHA-256: {bundle['chain_of_custody']['report_payload_sha256']}[/dim]")

    return 0


app = create_app()

if __name__ == "__main__":
    if len(sys.argv) == 1:
        create_app().run(
            host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            port=int(os.environ.get("FLASK_PORT", "5000")),
            debug=False,
        )
    else:
        sys.exit(main())
