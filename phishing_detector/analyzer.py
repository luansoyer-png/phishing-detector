"""Static phishing indicator detection engine."""

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Dict, List
from urllib.parse import urlparse

from .parser import ParsedEmail, extract_domain, parse_eml_file

LIMITATION_DISCLAIMER = (
    "Disclaimer: This tool performs static heuristic analysis for triage and educational purposes. "
    "It CANNOT guarantee detection of all phishing attacks (such as zero-day social engineering, "
    "compromised legitimate accounts, or image-only lures). Never open suspicious attachments or "
    "visit unverified links."
)

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".ps1", ".hta", ".iso", ".img", ".lnk", ".msi",
    ".docm", ".xlsm", ".pptm", ".jar", ".dll",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz"}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip", ".mov"}

PHISHING_PHRASES = [
    "verify your account",
    "confirm your password",
    "account suspended",
    "account will be closed",
    "urgent action required",
    "immediate action required",
    "unusual sign-in activity",
    "click here immediately",
    "update your billing",
    "reset your password immediately",
    "conta suspensa",
    "conta sera bloqueada",
    "conta será bloqueada",
    "atualize seus dados",
    "confirme sua senha",
    "acao urgente",
    "ação urgente",
    "clique aqui imediatamente",
    "acesso bloqueado",
    "fatura em atraso",
    "evite o bloqueio",
]


@dataclass
class IndicatorAlert:
    code: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    points: int
    title: str
    explanation: str
    evidence: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class PhishingReport:
    file_path: str
    analyzed_at: str
    subject: str
    from_display: str
    from_address: str
    reply_to_address: str
    return_path_address: str
    risk_score: int
    risk_level: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    alerts: List[IndicatorAlert] = field(default_factory=list)
    urls_found: List[str] = field(default_factory=list)
    attachments_found: List[Dict] = field(default_factory=list)
    disclaimer: str = LIMITATION_DISCLAIMER

    def to_dict(self) -> Dict:
        return {
            "file_path": self.file_path,
            "analyzed_at": self.analyzed_at,
            "subject": self.subject,
            "from_display": self.from_display,
            "from_address": self.from_address,
            "reply_to_address": self.reply_to_address,
            "return_path_address": self.return_path_address,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "alerts": [a.to_dict() for a in self.alerts],
            "urls_found": self.urls_found,
            "attachments_found": self.attachments_found,
            "disclaimer": self.disclaimer,
        }


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_base(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def _inspect_url(url: str, alerts: List[IndicatorAlert]) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return

    if _is_ip_host(host):
        alerts.append(
            IndicatorAlert(
                code="URL_RAW_IP",
                severity="HIGH",
                points=20,
                title="URL Uses Raw IP Address",
                explanation="Legitimate organizations rarely send login or billing links pointing directly to raw IP addresses.",
                evidence=url,
            )
        )

    if "@" in parsed.netloc:
        alerts.append(
            IndicatorAlert(
                code="URL_CREDENTIAL_TRICK",
                severity="HIGH",
                points=20,
                title="URL Contains '@' Authority Obfuscation",
                explanation="An '@' symbol in the URL authority can disguise the true destination host.",
                evidence=url,
            )
        )

    if "xn--" in host:
        alerts.append(
            IndicatorAlert(
                code="URL_PUNYCODE",
                severity="HIGH",
                points=18,
                title="Punycode (IDN Homograph) Domain Detected",
                explanation="Punycode domains ('xn--') are frequently abused to visually imitate trusted brands.",
                evidence=url,
            )
        )

    if host in URL_SHORTENERS:
        alerts.append(
            IndicatorAlert(
                code="URL_SHORTENER",
                severity="MEDIUM",
                points=12,
                title="URL Shortener Used",
                explanation="Shortened URLs obscure the final destination domain from the recipient.",
                evidence=url,
            )
        )

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        alerts.append(
            IndicatorAlert(
                code="URL_SUSPICIOUS_TLD",
                severity="MEDIUM",
                points=10,
                title="URL Uses High-Abuse TLD",
                explanation="The destination domain uses a top-level domain commonly associated with disposable phishing infrastructure.",
                evidence=url,
            )
        )

    if parsed.scheme.lower() == "http" and any(k in url.lower() for k in ("login", "signin", "verify", "account", "senha", "acesso")):
        alerts.append(
            IndicatorAlert(
                code="URL_INSECURE_AUTH",
                severity="MEDIUM",
                points=10,
                title="Unencrypted HTTP Link Referencing Authentication",
                explanation="Sensitive authentication links should use HTTPS rather than plain HTTP.",
                evidence=url,
            )
        )


def analyze_parsed_email(parsed: ParsedEmail) -> PhishingReport:
    """Run static phishing heuristics on a ParsedEmail."""
    alerts: List[IndicatorAlert] = []
    from_domain = extract_domain(parsed.from_address)
    reply_domain = extract_domain(parsed.reply_to_address)
    return_domain = extract_domain(parsed.return_path_address)

    # 1. Sender vs Reply-To / Return-Path domain mismatch
    if reply_domain and from_domain and _domain_base(reply_domain) != _domain_base(from_domain):
        alerts.append(
            IndicatorAlert(
                code="REPLY_TO_MISMATCH",
                severity="HIGH",
                points=20,
                title="Reply-To Domain Differs From Sender Domain",
                explanation="Replies are routed to a different domain than the visible From address, a classic credential-harvesting technique.",
                evidence=f"From: {parsed.from_address} | Reply-To: {parsed.reply_to_address}",
            )
        )

    if return_domain and from_domain and _domain_base(return_domain) != _domain_base(from_domain):
        alerts.append(
            IndicatorAlert(
                code="RETURN_PATH_MISMATCH",
                severity="MEDIUM",
                points=12,
                title="Return-Path Domain Differs From Sender Domain",
                explanation="The envelope sender domain does not match the From header domain.",
                evidence=f"From: {parsed.from_address} | Return-Path: {parsed.return_path_address}",
            )
        )

    # 2. Display name contains a different email/domain
    display_email_match = re.search(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})", parsed.from_display)
    if display_email_match and from_domain:
        claimed_domain = display_email_match.group(1).lower()
        if _domain_base(claimed_domain) != _domain_base(from_domain):
            alerts.append(
                IndicatorAlert(
                    code="DISPLAY_NAME_SPOOF",
                    severity="HIGH",
                    points=20,
                    title="Sender Display Name Impersonates Another Domain",
                    explanation="The display name embeds an email address belonging to a different domain than the actual sender.",
                    evidence=f"Display: '{parsed.from_display}' | Actual: {parsed.from_address}",
                )
            )

    # 3. Authentication-Results failures (SPF/DKIM/DMARC)
    auth_lower = parsed.authentication_results.lower()
    if any(tok in auth_lower for tok in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail")):
        alerts.append(
            IndicatorAlert(
                code="EMAIL_AUTH_FAILURE",
                severity="HIGH",
                points=18,
                title="Email Authentication Check Failed (SPF/DKIM/DMARC)",
                explanation="The Authentication-Results header reports a failure validating sender authenticity.",
                evidence=parsed.authentication_results.strip()[:160],
            )
        )

    # 4. Inspect HTML link mismatches (visible text URL vs actual href)
    all_urls = set(parsed.plain_urls)
    for visible_text, href in parsed.html_links:
        if href.lower().startswith(("http://", "https://")):
            all_urls.add(href)
            href_host = (urlparse(href).hostname or "").lower()
            text_url_match = re.search(r"(?:https?://)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", visible_text)
            if text_url_match and href_host:
                visible_host = text_url_match.group(1).lower()
                if _domain_base(visible_host) != _domain_base(href_host):
                    alerts.append(
                        IndicatorAlert(
                            code="LINK_TEXT_MISMATCH",
                            severity="CRITICAL",
                            points=25,
                            title="Link Text Disguises Actual Destination URL",
                            explanation="The clickable link text displays one domain while pointing to a completely different destination.",
                            evidence=f"Text: '{visible_text}' -> Href: {href}",
                        )
                    )

    # 5. Inspect all extracted URLs statically (never fetched!)
    for url in sorted(all_urls):
        _inspect_url(url, alerts)

    # 6. Phishing urgency / social-engineering phrases
    combined_text = f"{parsed.subject}\n{parsed.text_body}\n{parsed.html_body}".lower()
    matched_phrases = [p for p in PHISHING_PHRASES if p in combined_text]
    if matched_phrases:
        pts = min(20, 6 * len(matched_phrases))
        alerts.append(
            IndicatorAlert(
                code="URGENCY_PHISHING_LANGUAGE",
                severity="MEDIUM" if len(matched_phrases) < 3 else "HIGH",
                points=pts,
                title="Phishing / Urgency Language Detected",
                explanation="Message contains phrases commonly used in social engineering to pressure immediate credential disclosure.",
                evidence=", ".join(matched_phrases[:6]),
            )
        )

    # 7. Attachments inspection (metadata only — never opened or executed!)
    for att in parsed.attachments:
        fname_lower = att.filename.lower()
        parts = fname_lower.split(".")
        ext = f".{parts[-1]}" if len(parts) > 1 else ""
        has_double_ext = len(parts) >= 3 and ext in DANGEROUS_EXTENSIONS

        if has_double_ext:
            alerts.append(
                IndicatorAlert(
                    code="DOUBLE_EXTENSION_ATTACHMENT",
                    severity="CRITICAL",
                    points=30,
                    title="Suspicious Double-Extension Attachment",
                    explanation="Attachment uses a deceptive double extension to masquerade as a harmless document while being executable.",
                    evidence=f"{att.filename} ({att.content_type}, {att.size_bytes} bytes)",
                )
            )
        elif ext in DANGEROUS_EXTENSIONS:
            alerts.append(
                IndicatorAlert(
                    code="DANGEROUS_ATTACHMENT",
                    severity="HIGH",
                    points=25,
                    title="Potentially Dangerous Attachment Extension",
                    explanation=f"Attachment has a high-risk executable/script/macro extension ({ext}).",
                    evidence=f"{att.filename} ({att.content_type}, {att.size_bytes} bytes)",
                )
            )
        elif ext in ARCHIVE_EXTENSIONS:
            alerts.append(
                IndicatorAlert(
                    code="ARCHIVE_ATTACHMENT",
                    severity="LOW",
                    points=8,
                    title="Compressed Archive Attachment",
                    explanation="Compressed archives are sometimes used to bypass email gateway content filters.",
                    evidence=f"{att.filename} ({att.content_type}, {att.size_bytes} bytes)",
                )
            )

    total_score = min(100, sum(a.points for a in alerts))
    if total_score >= 70:
        risk_level = "CRITICAL"
    elif total_score >= 45:
        risk_level = "HIGH"
    elif total_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: (severity_rank.get(a.severity, 99), -a.points))

    return PhishingReport(
        file_path=parsed.file_path,
        analyzed_at=datetime.now().isoformat(timespec="seconds"),
        subject=parsed.subject,
        from_display=parsed.from_display,
        from_address=parsed.from_address,
        reply_to_address=parsed.reply_to_address,
        return_path_address=parsed.return_path_address,
        risk_score=total_score,
        risk_level=risk_level,
        alerts=alerts,
        urls_found=sorted(all_urls),
        attachments_found=[asdict(a) for a in parsed.attachments],
    )


def analyze_eml_file(file_path: str) -> PhishingReport:
    return analyze_parsed_email(parse_eml_file(file_path))
