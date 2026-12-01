"""
NumTrace-DF: Non-Intrusive Social Media & Breach Exposure OSINT Pivot (core/osint_pivot.py)
- Safe, zero-OTP / zero-brute-force messaging presence checks (WhatsApp wa.me & Telegram t.me)
- Modular public data breach exposure check (external breach API hook + local demo corpus)
"""

from __future__ import annotations

import hashlib
import os
import re
import socket
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import phonenumbers
import requests

# Local academic demonstration breach corpus (SHA-256 hashes of sample synthetic test numbers)
# Allows offline viva demonstration without exposing real PII or requiring paid API keys.
DEMO_BREACH_REGISTRY: Dict[str, Dict[str, Any]] = {
    hashlib.sha256(b"+919876543210").hexdigest(): {
        "exposure_count": 2,
        "categories": ["E-Commerce Order Leak (Demo 2021)", "Marketing Lead Aggregator (Demo 2023)"],
        "severity": "Moderate",
    },
    hashlib.sha256(b"+14155552671").hexdigest(): {
        "exposure_count": 1,
        "categories": ["Public Directory Scrape (Demo 2022)"],
        "severity": "Low",
    },
    hashlib.sha256(b"+252615550123").hexdigest(): {
        "exposure_count": 4,
        "categories": ["IRSF Fraud Watchlist (Demo)", "Credential Combo List (Demo)", "VoIP Abuse Feed (Demo)"],
        "severity": "High",
    },
}


@dataclass
class MessagingPresenceFlag:
    platform: str
    status: str  # reachable_surface | private_or_unverified | offline_heuristic | not_applicable
    pivot_url: Optional[str]
    details: str


@dataclass
class BreachExposureResult:
    source: str  # external_breach_api | local_demo_corpus | clean_or_unlisted | offline_fallback
    checked_online: bool
    exposure_count: int
    categories: List[str] = field(default_factory=list)
    risk_contribution: int = 0
    sha256_token: str = ""
    note: str = ""


@dataclass
class SocialAccountMatch:
    platform: str
    category: str
    input_type: str  # username | email | phone
    status: str  # found | not_found | manual_pivot | error
    confidence: str
    profile_url: Optional[str]
    details: str


@dataclass
class OsintPivotReport:
    e164: str
    sha256_token: str
    messaging_checks: List[MessagingPresenceFlag] = field(default_factory=list)
    breach_exposure: BreachExposureResult = field(
        default_factory=lambda: BreachExposureResult(source="offline_fallback", checked_online=False, exposure_count=0)
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9._-]{2,32}$")
EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class OsintPivotEngine:
    """Non-intrusive messaging platform, social login footprint & breach-exposure OSINT pivot."""

    def __init__(self, breach_api_key: Optional[str] = None) -> None:
        self.breach_api_key = breach_api_key or os.environ.get("OSINT_BREACH_API_KEY", "")

    @staticmethod
    def check_messaging_presence(
        e164: str,
        is_valid: bool,
        line_type: str,
        probe_public_urls: bool = False,
    ) -> List[MessagingPresenceFlag]:
        """
        Evaluate public messaging presence safely without triggering OTPs or scraping.
        When probe_public_urls=True, issues a single passive HEAD/GET on public t.me/wa.me
        resolver endpoints with strict 5s timeout; otherwise returns safe offline pivot surfaces.
        """
        digits = e164.lstrip("+")
        mobile_capable = is_valid and line_type in ("Mobile", "Fixed Line or Mobile", "VoIP")

        if not mobile_capable:
            return [
                MessagingPresenceFlag(
                    platform="WhatsApp / Telegram",
                    status="not_applicable",
                    pivot_url=None,
                    details="Non-mobile line type; consumer messaging presence unlikely.",
                )
            ]

        wa_url = f"https://wa.me/{digits}"
        tg_url = f"https://t.me/+{digits}"
        flags: List[MessagingPresenceFlag] = []

        if probe_public_urls:
            headers = {"User-Agent": "NumTrace-DF-Academic-OSINT/1.0"}
            # Passive Telegram public resolver check
            try:
                tg_resp = requests.get(tg_url, headers=headers, timeout=5.0, allow_redirects=True)
                has_profile = tg_resp.status_code == 200 and "tgme_page_title" in tg_resp.text
                flags.append(
                    MessagingPresenceFlag(
                        platform="Telegram",
                        status="reachable_surface" if has_profile else "private_or_unverified",
                        pivot_url=tg_url,
                        details=(
                            "Public Telegram t.me resolver returned profile metadata."
                            if has_profile
                            else "No public Telegram username exposed (may exist with privacy restrictions)."
                        ),
                    )
                )
            except Exception as exc:
                flags.append(
                    MessagingPresenceFlag(
                        platform="Telegram",
                        status="offline_heuristic",
                        pivot_url=tg_url,
                        details=f"Passive probe unavailable ({type(exc).__name__}); pivot URL generated.",
                    )
                )

            # Passive WhatsApp deep-link reachability check (HTTP status only, zero OTP)
            try:
                wa_resp = requests.head(wa_url, headers=headers, timeout=5.0, allow_redirects=True)
                flags.append(
                    MessagingPresenceFlag(
                        platform="WhatsApp",
                        status="reachable_surface" if wa_resp.status_code < 400 else "private_or_unverified",
                        pivot_url=wa_url,
                        details=f"Public wa.me deep-link responded HTTP {wa_resp.status_code} (passive check only).",
                    )
                )
            except Exception as exc:
                flags.append(
                    MessagingPresenceFlag(
                        platform="WhatsApp",
                        status="offline_heuristic",
                        pivot_url=wa_url,
                        details=f"Passive probe unavailable ({type(exc).__name__}); deep-link generated.",
                    )
                )
        else:
            flags.append(
                MessagingPresenceFlag(
                    platform="WhatsApp",
                    status="offline_heuristic",
                    pivot_url=wa_url,
                    details="Non-intrusive deep-link surface ready for manual investigator verification.",
                )
            )
            flags.append(
                MessagingPresenceFlag(
                    platform="Telegram",
                    status="offline_heuristic",
                    pivot_url=tg_url,
                    details="Non-intrusive t.me resolver ready (enable online probe for passive HTML check).",
                )
            )

        return flags

    def check_breach_exposure(
        self,
        e164: str,
        enable_online: bool = False,
        override_key: Optional[str] = None,
    ) -> BreachExposureResult:
        """
        Check external breach API if configured & enabled; otherwise check the
        local/offline sample breach-indicator corpus for academic demonstration.
        """
        sha256_token = hashlib.sha256(e164.encode("utf-8")).hexdigest()
        api_key = (override_key or self.breach_api_key or "").strip()

        if enable_online and api_key:
            try:
                resp = requests.get(
                    "https://api.dehashed.com/search",
                    params={"query": f'phone:"{e164}"'},
                    headers={"Accept": "application/json", "Authorization": f"Bearer {api_key}"},
                    timeout=8.0,
                )
                if resp.status_code in (401, 403):
                    return self._check_local_corpus(
                        sha256_token,
                        fallback_note="External breach API rejected credentials; fell back to local corpus.",
                    )
                resp.raise_for_status()
                data = resp.json()
                entries = data.get("entries") or []
                categories = sorted({str(e.get("database_name", "Public Breach")) for e in entries})[:10]
                count = len(entries)
                risk_pts = min(25, count * 6) if count > 0 else 0
                return BreachExposureResult(
                    source="external_breach_api",
                    checked_online=True,
                    exposure_count=count,
                    categories=categories,
                    risk_contribution=risk_pts,
                    sha256_token=sha256_token,
                    note="Live breach intelligence query completed.",
                )
            except Exception as exc:
                return self._check_local_corpus(
                    sha256_token,
                    fallback_note=f"External breach API failed ({type(exc).__name__}); using local demo corpus.",
                )

        return self._check_local_corpus(sha256_token)

    @staticmethod
    def _check_local_corpus(sha256_token: str, fallback_note: str = "") -> BreachExposureResult:
        hit = DEMO_BREACH_REGISTRY.get(sha256_token)
        if hit:
            count = int(hit["exposure_count"])
            return BreachExposureResult(
                source="local_demo_corpus",
                checked_online=False,
                exposure_count=count,
                categories=list(hit["categories"]),
                risk_contribution=min(25, count * 6),
                sha256_token=sha256_token,
                note=fallback_note or "Matched local academic breach-indicator corpus (SHA-256 token).",
            )
        return BreachExposureResult(
            source="clean_or_unlisted",
            checked_online=False,
            exposure_count=0,
            categories=[],
            risk_contribution=0,
            sha256_token=sha256_token,
            note=fallback_note or "No match in local breach-indicator corpus; configure OSINT_BREACH_API_KEY for live lookup.",
        )

    def run_pivot(
        self,
        e164: Optional[str],
        is_valid: bool,
        line_type: str,
        enable_online_probes: bool = False,
        breach_api_key: Optional[str] = None,
    ) -> OsintPivotReport:
        if not e164:
            return OsintPivotReport(e164="N/A", sha256_token="")

        sha_token = hashlib.sha256(e164.encode("utf-8")).hexdigest()
        messaging = self.check_messaging_presence(
            e164=e164,
            is_valid=is_valid,
            line_type=line_type,
            probe_public_urls=enable_online_probes,
        )
        breach = self.check_breach_exposure(
            e164=e164,
            enable_online=enable_online_probes,
            override_key=breach_api_key,
        )
        return OsintPivotReport(
            e164=e164,
            sha256_token=sha_token,
            messaging_checks=messaging,
            breach_exposure=breach,
        )

    def scan_social_accounts(
        self,
        email: Optional[str] = None,
        username: Optional[str] = None,
        phone: Optional[str] = None,
        region: str = "US",
        enable_online: bool = True,
    ) -> Dict[str, Any]:
        """
        Check social media and online app login/account presence across Email, Username,
        and Phone Number using non-intrusive allowlisted public APIs and offline heuristics.
        """
        norm_email = (email or "").strip().lower() or None
        norm_user = (username or "").strip() or None
        norm_phone = (phone or "").strip() or None

        if not norm_email and not norm_user and not norm_phone:
            raise ValueError("Provide at least one identifier: email, username, or phone.")

        if norm_user and not USERNAME_REGEX.match(norm_user):
            raise ValueError("Username must be 2-32 characters using letters, numbers, '.', '_', or '-'.")

        if norm_email and not EMAIL_REGEX.match(norm_email):
            raise ValueError("Invalid email address syntax.")

        matches: List[SocialAccountMatch] = []
        headers = {"User-Agent": "NumTrace-DF-Academic-OSINT/1.0", "Accept": "application/json, text/html;q=0.9"}

        if norm_user:
            safe_u = quote(norm_user, safe="")
            if enable_online:
                # 1. GitHub
                try:
                    gh = requests.get(f"https://api.github.com/users/{safe_u}", headers=headers, timeout=5.0)
                    if gh.status_code == 200:
                        matches.append(
                            SocialAccountMatch("GitHub", "Developer & Tech", "username", "found", "Verified Public API", f"https://github.com/{safe_u}", "Public GitHub account exists.")
                        )
                    elif gh.status_code == 404:
                        matches.append(
                            SocialAccountMatch("GitHub", "Developer & Tech", "username", "not_found", "Verified Public API", None, "No GitHub account registered.")
                        )
                    else:
                        matches.append(
                            SocialAccountMatch("GitHub", "Developer & Tech", "username", "manual_pivot", "HTTP Status", f"https://github.com/{safe_u}", f"API returned HTTP {gh.status_code}.")
                        )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("GitHub", "Developer & Tech", "username", "error", "Verified Public API", f"https://github.com/{safe_u}", f"Probe error: {type(exc).__name__}")
                    )

                # 2. GitLab
                try:
                    gl = requests.get(f"https://gitlab.com/api/v4/users?username={safe_u}", headers=headers, timeout=5.0)
                    if gl.status_code == 200 and isinstance(gl.json(), list) and len(gl.json()) > 0:
                        matches.append(
                            SocialAccountMatch("GitLab", "Developer & Tech", "username", "found", "Verified Public API", f"https://gitlab.com/{safe_u}", "Public GitLab user matched.")
                        )
                    elif gl.status_code == 200:
                        matches.append(
                            SocialAccountMatch("GitLab", "Developer & Tech", "username", "not_found", "Verified Public API", None, "Username not found on GitLab.")
                        )
                    else:
                        matches.append(
                            SocialAccountMatch("GitLab", "Developer & Tech", "username", "manual_pivot", "HTTP Status", f"https://gitlab.com/{safe_u}", f"Returned HTTP {gl.status_code}.")
                        )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("GitLab", "Developer & Tech", "username", "error", "Verified Public API", f"https://gitlab.com/{safe_u}", f"Probe error: {type(exc).__name__}")
                    )

                # 3. Reddit
                try:
                    rd = requests.get(f"https://www.reddit.com/user/{safe_u}/about.json", headers=headers, timeout=5.0)
                    if rd.status_code == 200:
                        matches.append(
                            SocialAccountMatch("Reddit", "Community & Media", "username", "found", "Verified Public API", f"https://www.reddit.com/user/{safe_u}", "Public Reddit profile found.")
                        )
                    elif rd.status_code == 404:
                        matches.append(
                            SocialAccountMatch("Reddit", "Community & Media", "username", "not_found", "Verified Public API", None, "No Reddit profile registered.")
                        )
                    else:
                        matches.append(
                            SocialAccountMatch("Reddit", "Community & Media", "username", "manual_pivot", "HTTP Status", f"https://www.reddit.com/user/{safe_u}", f"Returned HTTP {rd.status_code}.")
                        )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("Reddit", "Community & Media", "username", "error", "Verified Public API", f"https://www.reddit.com/user/{safe_u}", f"Probe error: {type(exc).__name__}")
                    )

                # 4. DEV Community
                try:
                    dv = requests.get(f"https://dev.to/api/users/by_username?url={safe_u}", headers=headers, timeout=5.0)
                    matches.append(
                        SocialAccountMatch(
                            "DEV Community",
                            "Developer & Tech",
                            "username",
                            "found" if dv.status_code == 200 else ("not_found" if dv.status_code == 404 else "manual_pivot"),
                            "Verified Public API",
                            f"https://dev.to/{safe_u}" if dv.status_code == 200 else None,
                            "DEV.to profile verified." if dv.status_code == 200 else "No DEV.to profile found.",
                        )
                    )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("DEV Community", "Developer & Tech", "username", "error", "Verified Public API", f"https://dev.to/{safe_u}", f"Probe error: {type(exc).__name__}")
                    )

                # 5. Hacker News
                try:
                    hn = requests.get(f"https://hacker-news.firebaseio.com/v0/user/{safe_u}.json", headers=headers, timeout=5.0)
                    hn_found = hn.status_code == 200 and bool(hn.json())
                    matches.append(
                        SocialAccountMatch(
                            "Hacker News",
                            "Community & Media",
                            "username",
                            "found" if hn_found else ("not_found" if hn.status_code == 200 else "manual_pivot"),
                            "Verified Public API",
                            f"https://news.ycombinator.com/user?id={safe_u}" if hn_found else None,
                            "Hacker News user record found." if hn_found else "No Hacker News user record.",
                        )
                    )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("Hacker News", "Community & Media", "username", "error", "Verified Public API", f"https://news.ycombinator.com/user?id={safe_u}", f"Probe error: {type(exc).__name__}")
                    )

                # 6. Docker Hub & 7. PyPI & 8. Telegram
                for plat, cat, api_url, prof_url, use_head in [
                    ("Docker Hub", "Developer & Tech", f"https://hub.docker.com/v2/users/{safe_u}/", f"https://hub.docker.com/u/{safe_u}", False),
                    ("PyPI", "Developer & Tech", f"https://pypi.org/user/{safe_u}/", f"https://pypi.org/user/{safe_u}/", True),
                ]:
                    try:
                        resp = requests.head(api_url, headers=headers, timeout=5.0, allow_redirects=True) if use_head else requests.get(api_url, headers=headers, timeout=5.0)
                        st = "found" if resp.status_code == 200 else ("not_found" if resp.status_code == 404 else "manual_pivot")
                        matches.append(
                            SocialAccountMatch(plat, cat, "username", st, "HTTP Status", prof_url if st != "not_found" else None, f"{plat} returned HTTP {resp.status_code}.")
                        )
                    except Exception as exc:
                        matches.append(
                            SocialAccountMatch(plat, cat, "username", "error", "HTTP Status", prof_url, f"Probe error: {type(exc).__name__}")
                        )

                try:
                    tg = requests.get(f"https://t.me/{safe_u}", headers=headers, timeout=5.0)
                    has_tg = tg.status_code == 200 and "tgme_page_title" in tg.text
                    matches.append(
                        SocialAccountMatch(
                            "Telegram (Username)",
                            "Social & Messaging",
                            "username",
                            "found" if has_tg else "not_found",
                            "HTTP Status",
                            f"https://t.me/{safe_u}" if has_tg else None,
                            "Public Telegram username profile resolved." if has_tg else "No public Telegram username resolved.",
                        )
                    )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("Telegram (Username)", "Social & Messaging", "username", "error", "HTTP Status", f"https://t.me/{safe_u}", f"Probe error: {type(exc).__name__}")
                    )

            # Anti-bot protected social apps: always surface ethical manual pivot links
            matches.extend(
                [
                    SocialAccountMatch("Instagram", "Social & Messaging", "username", "manual_pivot", "Deep-Link Surface", f"https://www.instagram.com/{safe_u}/", "Login wall prevents unauthenticated checks; open manually."),
                    SocialAccountMatch("X (Twitter)", "Social & Messaging", "username", "manual_pivot", "Deep-Link Surface", f"https://x.com/{safe_u}", "Requires authenticated X session or API token."),
                    SocialAccountMatch("LinkedIn", "Social & Messaging", "username", "manual_pivot", "Deep-Link Surface", f"https://www.linkedin.com/in/{safe_u}", "Blocks automated scraping; open link for manual review."),
                ]
            )

        if norm_email:
            domain = norm_email.split("@", 1)[1]
            md5_hex = hashlib.md5(norm_email.encode("utf-8")).hexdigest()

            if enable_online:
                try:
                    grav = requests.get(f"https://en.gravatar.com/{md5_hex}.json", headers=headers, timeout=5.0)
                    if grav.status_code == 200:
                        matches.append(
                            SocialAccountMatch("Gravatar / WordPress.com", "Identity & Profile", "email", "found", "Verified Public API", f"https://en.gravatar.com/{md5_hex}", "Public Gravatar profile matched via email MD5.")
                        )
                    elif grav.status_code == 404:
                        matches.append(
                            SocialAccountMatch("Gravatar / WordPress.com", "Identity & Profile", "email", "not_found", "Verified Public API", None, "No public Gravatar profile linked to email.")
                        )
                    else:
                        matches.append(
                            SocialAccountMatch("Gravatar / WordPress.com", "Identity & Profile", "email", "manual_pivot", "HTTP Status", f"https://en.gravatar.com/{md5_hex}", f"Returned HTTP {grav.status_code}.")
                        )
                except Exception as exc:
                    matches.append(
                        SocialAccountMatch("Gravatar / WordPress.com", "Identity & Profile", "email", "error", "Verified Public API", f"https://en.gravatar.com/{md5_hex}", f"Probe error: {type(exc).__name__}")
                    )

            # Domain ecosystem check via pure-stdlib DNS resolution
            domain_resolves = False
            try:
                socket.getaddrinfo(domain, None)
                domain_resolves = True
            except OSError:
                domain_resolves = False

            known_ecosystems = {
                "gmail.com": ("Google Account Ecosystem", "Gmail domain confirms Google login ecosystem compatibility."),
                "googlemail.com": ("Google Account Ecosystem", "Googlemail alias confirms Google login ecosystem compatibility."),
                "outlook.com": ("Microsoft 365 / Entra ID", "Outlook domain indicates Microsoft Account login ecosystem."),
                "hotmail.com": ("Microsoft 365 / Entra ID", "Hotmail domain indicates Microsoft Account login ecosystem."),
                "live.com": ("Microsoft 365 / Entra ID", "Live.com domain indicates Microsoft Account login ecosystem."),
                "proton.me": ("Proton Account Ecosystem", "Proton domain indicates Proton ecosystem login."),
                "protonmail.com": ("Proton Account Ecosystem", "ProtonMail domain indicates Proton ecosystem login."),
                "icloud.com": ("Apple Account Ecosystem", "iCloud domain indicates Apple ID login ecosystem."),
            }
            if domain in known_ecosystems:
                plat_name, msg = known_ecosystems[domain]
                matches.append(SocialAccountMatch(plat_name, "Identity & Profile", "email", "found", "Domain Heuristic", None, msg))
            else:
                matches.append(
                    SocialAccountMatch(
                        f"Email Domain ({domain})",
                        "Identity & Profile",
                        "email",
                        "found" if domain_resolves else "not_found",
                        "DNS Resolution",
                        None,
                        f"Domain {domain} resolves in DNS." if domain_resolves else f"Domain {domain} failed DNS resolution.",
                    )
                )

            matches.append(
                SocialAccountMatch(
                    "Breach & Account Recovery Pivot",
                    "Identity & Profile",
                    "email",
                    "manual_pivot",
                    "Deep-Link Surface",
                    "https://haveibeenpwned.com/",
                    "Avoids password-reset enumeration; use authorized HIBP API for breach-linked apps.",
                )
            )

        if norm_phone:
            try:
                parsed = phonenumbers.parse(norm_phone, region or "US")
                e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
                is_valid = phonenumbers.is_valid_number(parsed)
                ntype = phonenumbers.number_type(parsed)
                type_map = {
                    phonenumbers.PhoneNumberType.MOBILE: "Mobile",
                    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
                    phonenumbers.PhoneNumberType.VOIP: "VoIP",
                }
                line_label = type_map.get(ntype, "Other")
                msg_flags = self.check_messaging_presence(
                    e164=e164,
                    is_valid=is_valid,
                    line_type=line_label,
                    probe_public_urls=enable_online,
                )
                for mf in msg_flags:
                    st = "found" if mf.status == "reachable_surface" else ("not_found" if mf.status == "not_applicable" else "manual_pivot")
                    matches.append(
                        SocialAccountMatch(
                            f"{mf.platform} (Phone)",
                            "Social & Messaging",
                            "phone",
                            st,
                            "HTTP Status" if enable_online else "Deep-Link Surface",
                            mf.pivot_url,
                            mf.details,
                        )
                    )
                if is_valid and line_label in ("Mobile", "Fixed Line or Mobile", "VoIP"):
                    matches.append(
                        SocialAccountMatch(
                            "Signal / Viber / Snapchat / Truecaller",
                            "Social & Messaging",
                            "phone",
                            "manual_pivot",
                            "Deep-Link Surface",
                            None,
                            f"Mobile-capable E.164 line ({e164}); verify via authorized contact-sync or partner API.",
                        )
                    )
            except Exception:
                matches.append(
                    SocialAccountMatch(
                        "Phone Parsing Check",
                        "Social & Messaging",
                        "phone",
                        "error",
                        "Deep-Link Surface",
                        None,
                        "Invalid phone number format; provide E.164 (e.g., +919876543210).",
                    )
                )

        found_count = sum(1 for m in matches if m.status == "found")
        not_found_count = sum(1 for m in matches if m.status == "not_found")
        manual_count = sum(1 for m in matches if m.status == "manual_pivot")

        return {
            "query": {"email": norm_email, "username": norm_user, "phone": norm_phone},
            "summary": {
                "total_checked": len(matches),
                "found_count": found_count,
                "not_found_count": not_found_count,
                "manual_pivot_count": manual_count,
            },
            "results": [asdict(m) for m in matches],
        }
