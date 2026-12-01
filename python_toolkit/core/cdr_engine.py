"""
NumTrace-DF: Batch Ingestion & CDR Link Analysis Engine (core/cdr_engine.py)
- Bulk CSV (and optional .xlsx via openpyxl) phone number batch enrichment
- Call Detail Record (CDR) analyzer:
  * Top callers/callees & call/SMS counts
  * Weighted communication edges (count + duration)
  * Night-Activity Anomaly Detection (00:00 to 04:59)
  * Vis.js / Cytoscape-ready node & edge graph payload
"""

from __future__ import annotations

import csv
import io
import re
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.metadata_hlr import MetadataHlrEngine
from core.osint_pivot import OsintPivotEngine

try:
    import openpyxl

    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False


def extract_numbers_from_csv(csv_text: str) -> List[str]:
    """Parse phone numbers from CSV text, skipping header row if present."""
    numbers: List[str] = []
    reader = csv.reader(io.StringIO(csv_text))
    for idx, row in enumerate(reader):
        if not row:
            continue
        cell = str(row[0]).strip()
        if idx == 0 and cell.lower() in ("number", "phone", "msisdn", "target", "caller"):
            continue
        if cell:
            numbers.append(cell)
    return numbers


def extract_numbers_from_xlsx(xlsx_bytes: bytes) -> List[str]:
    """Optional Excel (.xlsx) ingestion when openpyxl is installed."""
    if not HAS_OPENPYXL:
        raise RuntimeError("openpyxl is not installed; upload a .csv file or pip install openpyxl.")
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), read_only=True, data_only=True)
    ws = wb.active
    numbers: List[str] = []
    for idx, row in enumerate(ws.iter_rows(values_only=True)):
        if not row or row[0] is None:
            continue
        val = str(row[0]).strip()
        if idx == 0 and val.lower() in ("number", "phone", "msisdn", "target", "caller"):
            continue
        if val:
            numbers.append(val)
    return numbers


def run_batch_enrichment(
    numbers: Iterable[str],
    metadata_engine: MetadataHlrEngine,
    osint_engine: Optional[OsintPivotEngine] = None,
    region_hint: Optional[str] = None,
    enable_hlr: bool = False,
    max_workers: int = 8,
) -> Dict[str, Any]:
    """Concurrently validate and enrich a batch of phone numbers."""
    started = time.perf_counter()
    items = [str(n).strip() for n in numbers if str(n).strip()]
    enriched: List[Dict[str, Any]] = [{} for _ in range(len(items))]

    def _process_one(num: str) -> Dict[str, Any]:
        intel = metadata_engine.analyze(num, region_hint=region_hint, enable_hlr=enable_hlr)
        osint_res = (
            osint_engine.run_pivot(intel.e164, intel.is_valid_number, intel.line_type)
            if osint_engine is not None
            else None
        )
        if osint_res and osint_res.breach_exposure.risk_contribution > 0:
            intel.risk = metadata_engine.calculate_risk(
                e164=intel.e164,
                is_valid=intel.is_valid_number,
                is_possible=intel.is_possible_number,
                country_code=intel.country_code,
                line_type=intel.line_type,
                original_carrier=intel.original_carrier,
                hlr_mnp=intel.hlr_mnp,
                extra_breach_risk=osint_res.breach_exposure.risk_contribution,
            )
        record = intel.to_dict()
        if osint_res:
            record["osint"] = osint_res.to_dict()
        return record

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 16))) as pool:
        future_map = {pool.submit(_process_one, num): idx for idx, num in enumerate(items)}
        for fut in as_completed(future_map):
            enriched[future_map[fut]] = fut.result()

    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    valid_count = sum(1 for r in enriched if r.get("is_valid_number"))
    elevated_risk = sum(1 for r in enriched if (r.get("risk") or {}).get("score", 0) >= 45)
    throughput = round((len(items) / (duration_ms / 1000)), 1) if duration_ms > 0 else 0.0

    return {
        "total_processed": len(items),
        "valid_count": valid_count,
        "invalid_count": len(items) - valid_count,
        "elevated_risk_count": elevated_risk,
        "duration_ms": duration_ms,
        "throughput_per_sec": throughput,
        "results": enriched,
    }


def batch_results_to_csv(records: List[Dict[str, Any]]) -> str:
    """Serialize enriched batch records into a downloadable CSV string."""
    output = io.StringIO()
    fields = [
        "input_number",
        "is_valid_number",
        "e164",
        "country_name",
        "iso_code",
        "dial_code",
        "line_type",
        "original_carrier",
        "current_carrier",
        "hlr_status",
        "telecom_circle",
        "risk_score",
        "risk_tier",
    ]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for rec in records:
        hlr = rec.get("hlr_mnp") or {}
        risk = rec.get("risk") or {}
        writer.writerow(
            {
                "input_number": rec.get("input_number"),
                "is_valid_number": rec.get("is_valid_number"),
                "e164": rec.get("e164"),
                "country_name": rec.get("country_name"),
                "iso_code": rec.get("iso_code"),
                "dial_code": rec.get("dial_code"),
                "line_type": rec.get("line_type"),
                "original_carrier": rec.get("original_carrier"),
                "current_carrier": hlr.get("current_carrier"),
                "hlr_status": hlr.get("status_label"),
                "telecom_circle": rec.get("telecom_circle"),
                "risk_score": risk.get("score"),
                "risk_tier": risk.get("tier"),
            }
        )
    return output.getvalue()


def _extract_hour(ts_str: str) -> Optional[int]:
    """Parse hour (0-23) from ISO-8601 or 'YYYY-MM-DD HH:MM:SS' timestamps."""
    match = re.search(r"(?:T|\s)(\d{2}):\d{2}", ts_str.strip())
    if not match:
        return None
    hour = int(match.group(1))
    return hour if 0 <= hour <= 23 else None


def analyze_cdr_records(
    csv_text: str,
    metadata_engine: Optional[MetadataHlrEngine] = None,
) -> Dict[str, Any]:
    """
    Analyze Call Detail Records (CDR) CSV:
      Columns: caller, callee, timestamp, duration_sec, call_type (voice/sms)
    Computes:
      - Top frequent callers/callees & total voice/SMS counts
      - Communication edge weights (frequency & duration)
      - Night-Activity Anomaly Detection (00:00 - 04:59)
      - Vis.js / Cytoscape-ready node & edge link-graph payload
    """
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    if not reader.fieldnames:
        raise ValueError("CDR CSV is empty or missing headers.")

    cols = {c.strip().lower(): c for c in reader.fieldnames if c}
    caller_col = cols.get("caller") or cols.get("a_party") or cols.get("source")
    callee_col = cols.get("callee") or cols.get("b_party") or cols.get("target")
    ts_col = cols.get("timestamp") or cols.get("start_time")
    dur_col = cols.get("duration_sec") or cols.get("duration")
    type_col = cols.get("call_type") or cols.get("type")

    if not caller_col or not callee_col:
        raise ValueError("CDR CSV must include 'caller' and 'callee' columns.")

    total_records = 0
    total_duration_sec = 0
    edge_counts: Counter[Tuple[str, str]] = Counter()
    edge_durations: defaultdict[Tuple[str, str], int] = defaultdict(int)
    node_total: Counter[str] = Counter()
    node_outbound: Counter[str] = Counter()
    node_inbound: Counter[str] = Counter()
    node_night_events: Counter[str] = Counter()
    call_type_counts: Counter[str] = Counter()
    hour_counts: Counter[int] = Counter()

    for row in reader:
        caller = (row.get(caller_col) or "").strip()
        callee = (row.get(callee_col) or "").strip()
        if not caller or not callee:
            continue

        total_records += 1
        try:
            dur = max(0, int(float((row.get(dur_col) or "0").strip()))) if dur_col else 0
        except ValueError:
            dur = 0
        total_duration_sec += dur

        ctype = ((row.get(type_col) or "voice").strip().lower()) if type_col else "voice"
        call_type_counts[ctype] += 1

        hour = _extract_hour(row.get(ts_col) or "") if ts_col else None
        if hour is not None:
            hour_counts[hour] += 1
            if 0 <= hour <= 4:
                node_night_events[caller] += 1
                node_night_events[callee] += 1

        edge_counts[(caller, callee)] += 1
        edge_durations[(caller, callee)] += dur
        node_total[caller] += 1
        node_total[callee] += 1
        node_outbound[caller] += 1
        node_inbound[callee] += 1

    if total_records == 0:
        raise ValueError("CDR CSV contained zero valid caller/callee rows.")

    top_callers = [{"number": num, "outbound_count": cnt} for num, cnt in node_outbound.most_common(10)]
    top_callees = [{"number": num, "inbound_count": cnt} for num, cnt in node_inbound.most_common(10)]

    weighted_edges = [
        {
            "caller": src,
            "callee": dst,
            "interaction_count": cnt,
            "total_duration_sec": edge_durations[(src, dst)],
        }
        for (src, dst), cnt in edge_counts.most_common(25)
    ]

    night_anomalies = []
    for num, total_cnt in node_total.items():
        night_cnt = node_night_events[num]
        ratio = round(night_cnt / total_cnt, 2) if total_cnt > 0 else 0.0
        if night_cnt >= 2 or (night_cnt >= 1 and ratio >= 0.4):
            night_anomalies.append(
                {
                    "number": num,
                    "night_events": night_cnt,
                    "total_events": total_cnt,
                    "night_activity_ratio": ratio,
                    "flag_reason": "Elevated 00:00–04:59 nocturnal activity pattern",
                }
            )
    night_anomalies.sort(key=lambda x: (x["night_events"], x["night_activity_ratio"]), reverse=True)
    night_flagged_set = {a["number"] for a in night_anomalies}

    hub_entity = node_total.most_common(1)[0][0]
    graph_nodes = []
    for num, deg in node_total.most_common(25):
        intel = metadata_engine.analyze(num) if metadata_engine else None
        graph_nodes.append(
            {
                "id": num,
                "label": num,
                "group": "night_anomaly" if num in night_flagged_set else "hub" if num == hub_entity else "cdr_peer",
                "degree": deg,
                "outbound": node_outbound[num],
                "inbound": node_inbound[num],
                "night_events": node_night_events[num],
                "country": intel.country_name if intel else None,
                "carrier": intel.original_carrier if intel else None,
                "risk_score": intel.risk.score if intel else 0,
            }
        )

    visible_ids = {n["id"] for n in graph_nodes}
    graph_edges = [
        {
            "from": src,
            "to": dst,
            "value": cnt,
            "label": f"{cnt}x ({edge_durations[(src, dst)]}s)",
            "duration_sec": edge_durations[(src, dst)],
        }
        for (src, dst), cnt in edge_counts.items()
        if src in visible_ids and dst in visible_ids
    ]

    return {
        "total_cdr_records": total_records,
        "unique_entities": len(node_total),
        "total_duration_sec": total_duration_sec,
        "hub_entity": hub_entity,
        "call_type_counts": dict(call_type_counts),
        "hourly_distribution": {f"{h:02d}:00": hour_counts[h] for h in sorted(hour_counts)},
        "top_callers": top_callers,
        "top_callees": top_callees,
        "top_edges": weighted_edges,
        "night_activity_anomalies": night_anomalies,
        "graph": {
            "nodes": graph_nodes,
            "edges": graph_edges,
        },
    }
