"""Automated tests for Phishing Detector."""

import json
from pathlib import Path

from phishing_detector.analyzer import analyze_eml_file
from phishing_detector.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "sample_emails"


def test_detects_multiple_indicators_in_suspicious_eml():
    report = analyze_eml_file(str(SAMPLES / "suspicious_phishing.eml"))
    codes = {a.code for a in report.alerts}

    assert report.risk_level == "CRITICAL"
    assert report.risk_score >= 70
    assert "REPLY_TO_MISMATCH" in codes
    assert "DISPLAY_NAME_SPOOF" in codes
    assert "EMAIL_AUTH_FAILURE" in codes
    assert "LINK_TEXT_MISMATCH" in codes
    assert "URL_RAW_IP" in codes
    assert "URL_SHORTENER" in codes
    assert "URGENCY_PHISHING_LANGUAGE" in codes
    assert "DOUBLE_EXTENSION_ATTACHMENT" in codes
    assert "CANNOT guarantee detection of all phishing attacks" in report.disclaimer


def test_legitimate_eml_scores_low():
    report = analyze_eml_file(str(SAMPLES / "legitimate_newsletter.eml"))
    assert report.risk_level == "LOW"
    assert report.risk_score == 0
    assert report.alerts == []


def test_cli_exports_json_report(tmp_path: Path):
    out_json = tmp_path / "phish_report.json"
    rc = main([str(SAMPLES / "suspicious_phishing.eml"), "--json-out", str(out_json)])
    assert rc == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["risk_level"] == "CRITICAL"
    assert len(data["attachments_found"]) == 1
    assert data["attachments_found"][0]["filename"] == "comprovante_fatura.pdf.exe"


def test_missing_eml_returns_nonzero():
    assert main(["nonexistent.eml"]) == 1
