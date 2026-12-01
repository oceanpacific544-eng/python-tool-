"""
NumTrace-DF: Offline Metadata & HLR/MNP Portability Engine (core/metadata_hlr.py)
- Offline phonenumbers parsing (country, ISO, dial code, line type, timezones, original carrier)
- Configurable HLR / Carrier API hook for MNP (Mobile Number Portability) & live network status
- Dynamic Risk Score (0-100) with transparent forensic signals
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote_plus

import phonenumbers
import requests
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone as pn_timezone

LINE_TYPE_LABELS: Dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "Fixed Line",
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "Universal Access Number (UAN)",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.UNKNOWN: "Unknown",
}

HIGH_RISK_COUNTRY_CODES: Dict[int, str] = {
    252: "Somalia (+252) — Elevated IRSF / Spoofing Telemetry",
    232: "Sierra Leone (+232) — Elevated Premium-Rate Fraud Risk",
    224: "Guinea (+224) — Elevated Wangiri Fraud Risk",
    371: "Latvia (+371) — Virtual / Travel SIM Block",
    372: "Estonia (+372) — Virtual / Travel SIM Block",
    674: "Nauru (+674) — High-Tariff Toll-Fraud Zone",
    882: "International Networks (+882) — Non-Geographic Virtual",
    883: "International Networks (+883) — Global Virtual Block",
}

REGION_CENTROIDS: Dict[str, Tuple[float, float, int]] = {
    "maharashtra": (19.7515, 75.7139, 240),
    "mumbai": (19.0760, 72.8777, 35),
    "delhi": (28.6139, 77.2090, 35),
    "karnataka": (15.3173, 75.7139, 220),
    "bengaluru": (12.9716, 77.5946, 35),
    "tamil nadu": (11.1271, 78.6569, 210),
    "chennai": (13.0827, 80.2707, 35),
    "hyderabad": (17.3850, 78.4867, 35),
    "telangana": (18.1124, 79.0193, 180),
    "gujarat": (22.2587, 71.1924, 210),
    "west bengal": (22.9868, 87.8550, 200),
    "kolkata": (22.5726, 88.3639, 35),
    "punjab": (31.1471, 75.3412, 140),
    "india": (20.5937, 78.9629, 1050),
    "california": (36.7783, -119.4179, 340),
    "san francisco": (37.7749, -122.4194, 30),
    "los angeles": (34.0522, -118.2437, 40),
    "new york": (40.7128, -74.0060, 45),
    "texas": (31.9686, -99.9018, 420),
    "united states": (39.8283, -98.5795, 1750),
    "london": (51.5072, -0.1276, 35),
    "united kingdom": (55.3781, -3.4360, 420),
    "germany": (51.1657, 10.4515, 380),
    "france": (46.2276, 2.2137, 420),
    "singapore": (1.3521, 103.8198, 25),
    "australia": (-25.2744, 133.7751, 1750),
    "japan": (36.2048, 138.2529, 550),
}

ISO_CENTROIDS: Dict[str, Tuple[float, float, int]] = {
    "IN": (20.5937, 78.9629, 1050),
    "US": (39.8283, -98.5795, 1750),
    "GB": (55.3781, -3.4360, 420),
    "CA": (56.1304, -106.3468, 1900),
    "DE": (51.1657, 10.4515, 380),
    "FR": (46.2276, 2.2137, 420),
    "SG": (1.3521, 103.8198, 25),
    "AE": (23.4241, 53.8478, 200),
    "AU": (-25.2744, 133.7751, 1750),
    "JP": (36.2048, 138.2529, 550),
}


@dataclass
class HlrPortabilityStatus:
    """Represents HLR / MNP live carrier portability state or offline baseline."""

    status_label: str  # LIVE_HLR_VERIFIED | NUMVERIFY_CARRIER | OFFLINE_BASELINE | FALLBACK_OFFLINE
    online_checked: bool
    original_carrier: str
    current_carrier: str
    is_ported: Optional[bool]
    line_status: str
    roaming_status: Optional[bool]
    mcc_mnc: Optional[str]
    note: str


@dataclass
class RiskScoreSummary:
    """Dynamic Risk Score (0-100) with additive forensic reasons."""

    score: int
    tier: str  # Low | Moderate | Elevated | Critical
    signals: List[str] = field(default_factory=list)


@dataclass
class NumberIntelligence:
    """Combined offline metadata, HLR/MNP state, geolocation, and risk assessment."""

    input_number: str
    valid_syntax: bool
    is_valid_number: bool
    is_possible_number: bool
    e164: Optional[str]
    international_format: Optional[str]
    national_format: Optional[str]
    dial_code: Optional[str]
    country_code: Optional[int]
    iso_code: Optional[str]
    country_name: Optional[str]
    line_type: str
    timezones: List[str]
    telecom_circle: str
    original_carrier: str
    latitude: Optional[float]
    longitude: Optional[float]
    precision_radius_km: Optional[int]
    osm_url: Optional[str]
    google_maps_url: Optional[str]
    hlr_mnp: HlrPortabilityStatus
    risk: RiskScoreSummary
    analyzed_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    latency_ms: float = 0.0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MetadataHlrEngine:
    """Hybrid telecom metadata & HLR/MNP portability analyzer."""

    def __init__(
        self,
        default_region: str = "US",
        hlr_api_key: Optional[str] = None,
        numverify_api_key: Optional[str] = None,
    ) -> None:
        self.default_region = default_region.upper()
        self.hlr_api_key = hlr_api_key or os.environ.get("HLR_API_KEY", "")
        self.numverify_api_key = numverify_api_key or os.environ.get("NUMVERIFY_API_KEY", "")

    @staticmethod
    def _resolve_coordinates(
        circle_desc: str, iso_code: Optional[str]
    ) -> Tuple[Optional[float], Optional[float], Optional[int]]:
        lowered = circle_desc.strip().lower()
        for key, coords in REGION_CENTROIDS.items():
            if key in lowered:
                return coords
        if iso_code and iso_code.upper() in ISO_CENTROIDS:
            return ISO_CENTROIDS[iso_code.upper()]
        return (None, None, None)

    def lookup_hlr_mnp(
        self,
        e164: str,
        original_carrier: str,
        provider: str = "auto",
        override_key: Optional[str] = None,
    ) -> HlrPortabilityStatus:
        """
        Query configured HLR/MNP provider to detect ported carrier, live line status,
        and roaming; falls back cleanly to offline libphonenumber baseline when unconfigured/offline.
        """
        hlr_key = (override_key if provider in ("auto", "hlr") else "") or self.hlr_api_key
        numverify_key = (override_key if provider == "numverify" else "") or self.numverify_api_key

        if provider in ("auto", "hlr") and hlr_key.strip():
            try:
                resp = requests.get(
                    "https://api.hlr-lookups.com/api/v2/hlr-lookup",
                    params={"msisdn": e164.lstrip("+"), "key": hlr_key.strip()},
                    timeout=8.0,
                )
                resp.raise_for_status()
                payload = resp.json()
                current_net = (
                    payload.get("current_network_name")
                    or payload.get("original_network_name")
                    or original_carrier
                )
                ported_flag = payload.get("is_ported")
                if ported_flag is None and original_carrier != "Unassigned / Unknown":
                    ported_flag = current_net.strip().lower() != original_carrier.strip().lower()

                return HlrPortabilityStatus(
                    status_label="LIVE_HLR_VERIFIED",
                    online_checked=True,
                    original_carrier=payload.get("original_network_name") or original_carrier,
                    current_carrier=current_net,
                    is_ported=bool(ported_flag) if ported_flag is not None else None,
                    line_status=str(payload.get("live_status") or "ACTIVE"),
                    roaming_status=payload.get("is_roaming"),
                    mcc_mnc=payload.get("mccmnc"),
                    note="Live HLR/MNP network query succeeded.",
                )
            except Exception as exc:
                return HlrPortabilityStatus(
                    status_label="FALLBACK_OFFLINE",
                    online_checked=False,
                    original_carrier=original_carrier,
                    current_carrier=original_carrier,
                    is_ported=None,
                    line_status="Unverified (Offline Fallback)",
                    roaming_status=None,
                    mcc_mnc=None,
                    note=f"HLR provider unreachable ({type(exc).__name__}); using offline baseline carrier.",
                )

        if provider in ("auto", "numverify") and numverify_key.strip():
            try:
                resp = requests.get(
                    "https://apilayer.net/api/validate",
                    params={
                        "access_key": numverify_key.strip(),
                        "number": e164.lstrip("+"),
                        "format": 1,
                    },
                    timeout=8.0,
                )
                resp.raise_for_status()
                payload = resp.json()
                detected = payload.get("carrier") or original_carrier
                ported_flag = (
                    detected.strip().lower() != original_carrier.strip().lower()
                    if original_carrier != "Unassigned / Unknown" and detected
                    else None
                )
                return HlrPortabilityStatus(
                    status_label="NUMVERIFY_CARRIER",
                    online_checked=True,
                    original_carrier=original_carrier,
                    current_carrier=detected,
                    is_ported=ported_flag,
                    line_status="VALID" if payload.get("valid") else "INVALID",
                    roaming_status=None,
                    mcc_mnc=None,
                    note="Carrier metadata verified via Numverify API.",
                )
            except Exception as exc:
                return HlrPortabilityStatus(
                    status_label="FALLBACK_OFFLINE",
                    online_checked=False,
                    original_carrier=original_carrier,
                    current_carrier=original_carrier,
                    is_ported=None,
                    line_status="Unverified (Offline Fallback)",
                    roaming_status=None,
                    mcc_mnc=None,
                    note=f"Numverify API failed ({type(exc).__name__}); using offline baseline.",
                )

        return HlrPortabilityStatus(
            status_label="OFFLINE_BASELINE",
            online_checked=False,
            original_carrier=original_carrier,
            current_carrier=original_carrier,
            is_ported=None,
            line_status="Offline Metadata Only",
            roaming_status=None,
            mcc_mnc=None,
            note="No HLR_API_KEY/NUMVERIFY_API_KEY configured; showing original allocated carrier block.",
        )

    @staticmethod
    def calculate_risk(
        e164: Optional[str],
        is_valid: bool,
        is_possible: bool,
        country_code: Optional[int],
        line_type: str,
        original_carrier: str,
        hlr_mnp: HlrPortabilityStatus,
        extra_breach_risk: int = 0,
    ) -> RiskScoreSummary:
        score = 0
        signals: List[str] = []

        if not is_valid:
            delta = 35 if is_possible else 50
            score += delta
            signals.append(f"Number fails strict ITU-T validation (+{delta})")

        if line_type == "VoIP":
            score += 28
            signals.append("VoIP/virtual number block — elevated anonymity/spoofing risk (+28)")
        elif line_type in ("Premium Rate", "Shared Cost", "Personal Number"):
            score += 24
            signals.append(f"High-tariff numbering class: {line_type} (+24)")
        elif line_type == "Unknown":
            score += 18
            signals.append("Unclassified line type in numbering registry (+18)")

        if country_code in HIGH_RISK_COUNTRY_CODES:
            score += 25
            signals.append(f"{HIGH_RISK_COUNTRY_CODES[country_code]} (+25)")

        if original_carrier == "Unassigned / Unknown":
            score += 12
            signals.append("Unassigned/unmapped carrier prefix block (+12)")

        if hlr_mnp.is_ported is True:
            score += 10
            signals.append("Ported MSISDN (MNP active — verify SIM-swap history) (+10)")

        if e164:
            digits = e164.lstrip("+")
            if re.search(r"(\d)\1{4,}", digits):
                score += 18
                signals.append("Synthetic repeating digit sequence detected (+18)")
            if any(seq in digits for seq in ("012345", "123456", "234567", "987654", "876543")):
                score += 14
                signals.append("Sequential digit pattern common in burner ranges (+14)")

        if extra_breach_risk > 0:
            score += extra_breach_risk
            signals.append(f"Public breach exposure indicator (+{extra_breach_risk})")

        bounded = max(0, min(100, score))
        if bounded >= 75:
            tier = "Critical"
        elif bounded >= 45:
            tier = "Elevated"
        elif bounded >= 20:
            tier = "Moderate"
        else:
            tier = "Low"
            if not signals:
                signals.append("Standard valid telecom allocation with no risk anomalies")

        return RiskScoreSummary(score=bounded, tier=tier, signals=signals)

    def analyze(
        self,
        raw_number: str,
        region_hint: Optional[str] = None,
        enable_hlr: bool = False,
        hlr_provider: str = "auto",
        hlr_api_key: Optional[str] = None,
    ) -> NumberIntelligence:
        started = time.perf_counter()
        cleaned = (raw_number or "").strip()

        if not cleaned:
            latency = round((time.perf_counter() - started) * 1000, 2)
            offline_hlr = HlrPortabilityStatus(
                status_label="OFFLINE_BASELINE",
                online_checked=False,
                original_carrier="Unknown",
                current_carrier="Unknown",
                is_ported=None,
                line_status="Invalid Input",
                roaming_status=None,
                mcc_mnc=None,
                note="Empty phone number input.",
            )
            return NumberIntelligence(
                input_number=raw_number,
                valid_syntax=False,
                is_valid_number=False,
                is_possible_number=False,
                e164=None,
                international_format=None,
                national_format=None,
                dial_code=None,
                country_code=None,
                iso_code=None,
                country_name=None,
                line_type="Unknown",
                timezones=[],
                telecom_circle="Empty Input",
                original_carrier="Unknown",
                latitude=None,
                longitude=None,
                precision_radius_km=None,
                osm_url=None,
                google_maps_url=None,
                hlr_mnp=offline_hlr,
                risk=RiskScoreSummary(score=100, tier="Critical", signals=["Empty input string"]),
                latency_ms=latency,
                error="Phone number input cannot be empty.",
            )

        try:
            parsed = phonenumbers.parse(cleaned, (region_hint or self.default_region).upper())
        except phonenumbers.NumberParseException as exc:
            latency = round((time.perf_counter() - started) * 1000, 2)
            offline_hlr = HlrPortabilityStatus(
                status_label="OFFLINE_BASELINE",
                online_checked=False,
                original_carrier="Unknown",
                current_carrier="Unknown",
                is_ported=None,
                line_status="Parse Error",
                roaming_status=None,
                mcc_mnc=None,
                note=str(exc),
            )
            return NumberIntelligence(
                input_number=cleaned,
                valid_syntax=False,
                is_valid_number=False,
                is_possible_number=False,
                e164=None,
                international_format=None,
                national_format=None,
                dial_code=None,
                country_code=None,
                iso_code=None,
                country_name=None,
                line_type="Unknown",
                timezones=[],
                telecom_circle="Unparseable Syntax",
                original_carrier="Unknown",
                latitude=None,
                longitude=None,
                precision_radius_km=None,
                osm_url=None,
                google_maps_url=None,
                hlr_mnp=offline_hlr,
                risk=RiskScoreSummary(score=85, tier="Critical", signals=[f"Syntax failure: {exc}"]),
                latency_ms=latency,
                error=f"Parse error: {exc}",
            )

        is_possible = phonenumbers.is_possible_number(parsed)
        is_valid = phonenumbers.is_valid_number(parsed)
        iso_code = phonenumbers.region_code_for_number(parsed)
        e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
        natl = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
        line_type = LINE_TYPE_LABELS.get(phonenumbers.number_type(parsed), "Unknown")
        original_carrier = carrier.name_for_number(parsed, "en") or "Unassigned / Unknown"
        telecom_circle = geocoder.description_for_number(parsed, "en") or (iso_code or "Unknown Circle")
        country_name = geocoder.country_name_for_number(parsed, "en") or (iso_code or "Unknown Country")
        tz_list = list(pn_timezone.time_zones_for_number(parsed))
        lat, lon, radius = self._resolve_coordinates(telecom_circle, iso_code)

        osm_url = (
            f"https://www.openstreetmap.org/?mlat={lat:.4f}&mlon={lon:.4f}#map=7/{lat:.4f}/{lon:.4f}"
            if lat is not None and lon is not None
            else None
        )
        gmaps_url = (
            f"https://www.google.com/maps/search/?api=1&query={quote_plus(f'{lat:.4f},{lon:.4f}')}"
            if lat is not None and lon is not None
            else None
        )

        hlr_mnp = (
            self.lookup_hlr_mnp(e164, original_carrier, provider=hlr_provider, override_key=hlr_api_key)
            if enable_hlr
            else HlrPortabilityStatus(
                status_label="OFFLINE_BASELINE",
                online_checked=False,
                original_carrier=original_carrier,
                current_carrier=original_carrier,
                is_ported=None,
                line_status="Offline Metadata Only",
                roaming_status=None,
                mcc_mnc=None,
                note="Offline mode active; enable HLR lookup for live MNP portability.",
            )
        )

        risk = self.calculate_risk(
            e164=e164,
            is_valid=is_valid,
            is_possible=is_possible,
            country_code=parsed.country_code,
            line_type=line_type,
            original_carrier=original_carrier,
            hlr_mnp=hlr_mnp,
        )

        latency = round((time.perf_counter() - started) * 1000, 2)
        return NumberIntelligence(
            input_number=cleaned,
            valid_syntax=True,
            is_valid_number=is_valid,
            is_possible_number=is_possible,
            e164=e164,
            international_format=intl,
            national_format=natl,
            dial_code=f"+{parsed.country_code}",
            country_code=parsed.country_code,
            iso_code=iso_code,
            country_name=country_name,
            line_type=line_type,
            timezones=tz_list,
            telecom_circle=telecom_circle,
            original_carrier=original_carrier,
            latitude=lat,
            longitude=lon,
            precision_radius_km=radius,
            osm_url=osm_url,
            google_maps_url=gmaps_url,
            hlr_mnp=hlr_mnp,
            risk=risk,
            latency_ms=latency,
        )
