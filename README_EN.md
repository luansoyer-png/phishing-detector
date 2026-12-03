# Phishing Detector

A defensive **Python** tool for static triage of `.eml` email files, helping SOC analysts identify phishing indicators: sender/domain mismatches, suspicious URLs, disguised HTML anchor links, urgency/social-engineering phrases, and risky attachment extensions.

> **Safety & Limitations:** Strictly offline static analysis. The tool **never opens attachments, never executes files, and never visits links**. It **cannot guarantee detection of all phishing attacks** (e.g., targeted spear-phishing from compromised legitimate accounts or image-only lures).

---

## Screenshot

![Phishing Detector Report](docs/screenshots/phishing-detector-report.png)

---

## Features

- **Safe `.eml` parsing** via Python standard library (`email` + `HTMLParser`).
- **Sender & header analysis:** `From` vs `Reply-To`/`Return-Path` mismatches, display-name spoofing, and `Authentication-Results` (`SPF`/`DKIM`/`DMARC`) failures.
- **Static URL inspection:** raw IP links, `@` obfuscation, Punycode (`xn--`), URL shorteners, high-abuse TLDs, and unencrypted HTTP login links.
- **Link text vs destination mismatch detection** in HTML emails.
- **Bilingual (PT/EN) urgency & credential-harvesting phrase detection**.
- **Attachment metadata inspection** for dangerous and double extensions (e.g., `.pdf.exe`) without extracting or opening files.
- **Explainable risk score (`0–100`) & classification** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) + Rich terminal and JSON export.

---

## Installation & Usage

```bash
git clone https://github.com/luansoyer-png/phishing-detector.git
cd phishing-detector
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python main.py sample_emails/suspicious_phishing.eml --json-out reports/phish_report.json
python main.py sample_emails/legitimate_newsletter.eml
```

---

## Automated Tests

```bash
pytest -v
```

---

## Known Limitations

- Heuristic static analysis only; **cannot guarantee detection of all phishing attacks**.
- Does not perform external DNS/WHOIS lookups or dynamic sandbox detonation.
- Does not inspect text embedded inside images or QR codes.

---

## Future Improvements

- In-memory SHA-256 hashing of attachments for offline IOC matching.
- SMTP `Received` hop-chain inspection.
- Quarantine folder batch triage mode.

---

## License

MIT — see [LICENSE](LICENSE).
