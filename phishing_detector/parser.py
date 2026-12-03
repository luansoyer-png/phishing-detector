"""Safe static EML parser. Never opens attachments or fetches remote links."""

import email
import re
from dataclasses import dataclass, field
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import List, Tuple

URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)


class _AnchorExtractor(HTMLParser):
    """Extract (visible_text, href) pairs from HTML email bodies without executing anything."""

    def __init__(self) -> None:
        super().__init__()
        self.links: List[Tuple[str, str]] = []
        self._current_href: str = ""
        self._current_text: List[str] = []

    def handle_starttag(self, tag: str, attrs):
        if tag.lower() == "a":
            attr_map = dict(attrs)
            self._current_href = (attr_map.get("href") or "").strip()
            self._current_text = []

    def handle_data(self, data: str):
        if self._current_href:
            self._current_text.append(data)

    def handle_endtag(self, tag: str):
        if tag.lower() == "a" and self._current_href:
            visible = " ".join("".join(self._current_text).split())
            self.links.append((visible, self._current_href))
            self._current_href = ""
            self._current_text = []


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int


@dataclass
class ParsedEmail:
    file_path: str
    subject: str
    from_display: str
    from_address: str
    reply_to_address: str
    return_path_address: str
    authentication_results: str
    text_body: str
    html_body: str
    plain_urls: List[str] = field(default_factory=list)
    html_links: List[Tuple[str, str]] = field(default_factory=list)
    attachments: List[AttachmentInfo] = field(default_factory=list)


def extract_domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").lower()


def parse_eml_file(file_path: str) -> ParsedEmail:
    """Statically parse an EML file without executing or writing attachments."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"EML file not found: {file_path}")

    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "")))
    auth_results = str(msg.get("Authentication-Results", ""))
    subject = str(msg.get("Subject", ""))

    text_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[AttachmentInfo] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()

            if filename or disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    AttachmentInfo(
                        filename=filename or "(unnamed_attachment)",
                        content_type=content_type,
                        size_bytes=len(payload),
                    )
                )
            elif content_type == "text/plain":
                try:
                    text_parts.append(part.get_content())
                except Exception:
                    pass
            elif content_type == "text/html":
                try:
                    html_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        ctype = msg.get_content_type()
        try:
            body = msg.get_content()
        except Exception:
            body = ""
        if ctype == "text/html":
            html_parts.append(body)
        else:
            text_parts.append(body)

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)

    anchor_parser = _AnchorExtractor()
    if html_body:
        anchor_parser.feed(html_body)

    plain_urls = sorted(set(URL_REGEX.findall(text_body)))

    return ParsedEmail(
        file_path=str(path),
        subject=subject,
        from_display=from_display,
        from_address=from_addr.lower(),
        reply_to_address=reply_to_addr.lower(),
        return_path_address=return_path_addr.lower(),
        authentication_results=auth_results,
        text_body=text_body,
        html_body=html_body,
        plain_urls=plain_urls,
        html_links=anchor_parser.links,
        attachments=attachments,
    )
