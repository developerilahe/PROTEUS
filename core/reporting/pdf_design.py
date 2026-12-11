"""Professional threat-intelligence PDF design system (PEEP-05C-PDF).

A reusable, deterministic, local-only layout engine based on the PROTEUS brand
identity. Reuses reportlab; no network I/O, no external fonts, no AI layout.
"""
from __future__ import annotations

import io
import os
import re
import textwrap
import unicodedata
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

PAGE_W, PAGE_H = A4
MARGIN_X = 44
MARGIN_TOP = 62
MARGIN_BOTTOM = 54
CONTENT_W = PAGE_W - 2 * MARGIN_X
BODY_TOP = PAGE_H - MARGIN_TOP
BODY_BOTTOM = MARGIN_BOTTOM

# PROTEUS-aligned print palette (derived from frontend/src/styles/tokens.css).
NAVY = HexColor("#0B1220")
INK = HexColor("#1E293B")
MUTED = HexColor("#64748B")
ACCENT = HexColor("#0EA5E9")
ACCENT_DARK = HexColor("#0369A1")
CYAN = HexColor("#38BDF8")
LIGHT = HexColor("#F8FAFC")
LIGHT2 = HexColor("#EFF6FF")
BORDER = HexColor("#CBD5E1")
WHITE = HexColor("#FFFFFF")
CRIT = HexColor("#DC2626")
HIGH = HexColor("#D97706")
WATCH = HexColor("#6366F1")
LOW = HexColor("#059669")
UNKNOWN = HexColor("#94A3B8")

RISK_COLORS = {
    "CRITICAL": CRIT, "HIGH": HIGH, "WATCH": WATCH, "UNKNOWN": UNKNOWN,
    "LOW": LOW, "INFO": ACCENT,
}

_FONT_REG = "ProteusSans"
_FONT_BOLD = "ProteusSans-Bold"
_FONT_MONO = "ProteusSans"


def _register_fonts() -> None:
    """Bundle and embed licensed DejaVu fonts identically on Windows and CI."""
    assets = Path(__file__).with_name("assets")
    pdfmetrics.registerFont(TTFont(_FONT_REG, str(assets / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont(_FONT_BOLD, str(assets / "DejaVuSans-Bold.ttf")))


_register_fonts()
_GLYPHS = set(pdfmetrics.getFont(_FONT_REG).face.charToGlyph)


def supported_character(char: str) -> bool:
    # This canvas renderer does not implement RTL shaping.
    return (ord(char) in _GLYPHS or char.isspace()) and unicodedata.bidirectional(char) not in {"R", "AL"}


def _clean(text: Any) -> str:
    """Escape/normalize untrusted text for safe PDF rendering."""
    s = str(text or "")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", s)
    s = "".join(c if supported_character(c) else f"[U+{ord(c):04X}]" for c in s)
    return s.strip()


def _wrap(text: str, width: int) -> list[str]:
    return textwrap.wrap(text, width=width, break_long_words=True,
                         break_on_hyphens=False, replace_whitespace=True) or [""]


def _fit_lines(text: Any, width: float, font: str, size: float) -> list[str]:
    """Wrap by actual glyph widths, including unbroken URLs and identifiers.

    REL-01: long tokens (domains, identifiers) first break at [-.] segment
    boundaries so e.g. a domain wraps at a dot/hyphen instead of mid-label
    ("pic09-alpha.example" -> "pic09-alpha." / "example"); character-level
    splitting is only a fallback for a single over-wide segment.
    """
    lines, current = [], ""
    segments: list[tuple[str, bool]] = []
    for word in _clean(text).split():
        # Split keeping separators attached to the preceding segment.
        parts, buf = [], ""
        for ch in word:
            buf += ch
            if ch in "-.":
                parts.append(buf)
                buf = ""
        if buf:
            parts.append(buf)
        for index, part in enumerate(parts):
            segments.append((part, index == 0))
    for segment, starts_new_word in segments:
        candidate = f"{current} {segment}" if current and starts_new_word else current + segment
        if pdfmetrics.stringWidth(candidate, font, size) <= width:
            current = candidate
            continue
        if current:
            lines.append(current)
        current = ""
        for char in segment:
            if current and pdfmetrics.stringWidth(current + char, font, size) > width:
                lines.append(current)
                current = ""
            current += char
    if current:
        lines.append(current)
    return lines or [""]


@dataclass
class Table:
    headers: Sequence[str]
    rows: Sequence[Sequence[Any]]
    widths: Sequence[float] | None = None
    header_repeat: bool = True
    keep_rows_together: bool = False

    def col_widths(self) -> list[float]:
        if self.widths and len(self.widths) == len(self.headers):
            return list(self.widths)
        n = max(1, len(self.headers))
        return [CONTENT_W / n] * n


class DocumentRenderer:
    """Page layout engine with automatic pagination and reusable components."""

    def __init__(self, *, title: str = "Threat Intelligence Report",
                 confidentiality: str = "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY",
                 report_id: str = "", version: str = "",
                 generated_at: str = "", total_pages: int | None = None) -> None:
        self.buffer = io.BytesIO()
        self.canvas = Canvas(self.buffer, pagesize=A4, invariant=1, pageCompression=1)
        self.canvas.setTitle(title)
        self.title = _clean(title)
        self.confidentiality = _clean(confidentiality)
        self.report_id = _clean(report_id)
        self.version = _clean(version)
        self.generated_at = _clean(generated_at)
        self.total_pages = total_pages
        self.y = BODY_TOP
        self.page = 0
        self.pages: list[int] = []
        self._new_page(first=True)

    # -- page management --------------------------------------------------
    def _new_page(self, first: bool = False) -> None:
        if self.page:
            self._draw_footer()
            self.canvas.showPage()
        self.page += 1
        self.pages.append(self.page)
        self.y = BODY_TOP
        self._draw_header(first=first)

    def _draw_header(self, first: bool = False) -> None:
        c = self.canvas
        c.setFillColor(NAVY)
        c.setFont(_FONT_BOLD, 9)
        c.drawString(MARGIN_X, PAGE_H - 30, "PROTEUS")
        c.setFillColor(ACCENT)
        c.setFont(_FONT_REG, 8)
        c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 30, _clean(self.confidentiality))
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.6)
        c.line(MARGIN_X, PAGE_H - 36, PAGE_W - MARGIN_X, PAGE_H - 36)
        if not first:
            c.setFillColor(MUTED)
            c.setFont(_FONT_REG, 7.5)
            c.drawString(MARGIN_X, PAGE_H - 48, _clean(self.title))
            if self.report_id:
                c.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 48,
                                  f"Ref {self.report_id}  v{self.version}")

    def _draw_footer(self) -> None:
        c = self.canvas
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.6)
        c.line(MARGIN_X, MARGIN_BOTTOM - 10, PAGE_W - MARGIN_X, MARGIN_BOTTOM - 10)
        c.setFillColor(MUTED)
        c.setFont(_FONT_REG, 7.5)
        c.drawString(MARGIN_X, MARGIN_BOTTOM - 22, "PROTEUS Threat Intelligence — Advisory")
        if self.generated_at:
            c.drawCentredString(PAGE_W / 2, MARGIN_BOTTOM - 22, _clean(self.generated_at)[:24])
        total = f" of {self.total_pages}" if self.total_pages else ""
        c.drawRightString(PAGE_W - MARGIN_X, MARGIN_BOTTOM - 22, f"Page {self.page}{total}")

    def ensure(self, height: float) -> None:
        if self.y - height < BODY_BOTTOM:
            self._new_page()

    def ensure_section(self, heading_height: float, min_content: float = 28) -> None:
        """Ensure a section heading plus at least min_content of body fits.

        Prevents orphaned headings at the bottom of a page.
        """
        needed = heading_height + min_content
        if self.y - needed < BODY_BOTTOM:
            self._new_page()

    # -- components -------------------------------------------------------
    def primary_title(self, title: str, subtitle: str = "") -> None:
        self.ensure(78)
        c = self.canvas
        c.setFillColor(NAVY)
        c.setFont(_FONT_BOLD, 26)
        for line in _fit_lines(title, CONTENT_W, _FONT_BOLD, 26):
            self.ensure(34)
            c.drawString(MARGIN_X, self.y, line)
            self.y -= 32
        if subtitle:
            self.ensure(24)
            c.setFillColor(ACCENT_DARK)
            c.setFont(_FONT_REG, 12)
            c.drawString(MARGIN_X, self.y, _clean(subtitle))
            self.y -= 22
        self.y -= 6
        c.setStrokeColor(ACCENT)
        c.setLineWidth(2)
        c.line(MARGIN_X, self.y, MARGIN_X + 70, self.y)
        self.y -= 16

    def section(self, heading: str) -> None:
        # Heading ~34 px; ensure at least three body lines fit below it.
        self.ensure_section(34, min_content=42)
        self.y -= 8
        c = self.canvas
        c.setFillColor(NAVY)
        c.setFont(_FONT_BOLD, 15)
        c.drawString(MARGIN_X, self.y, _clean(heading))
        self.y -= 8
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.6)
        c.line(MARGIN_X, self.y, PAGE_W - MARGIN_X, self.y)
        self.y -= 16

    def subheading(self, text: str) -> None:
        self.ensure(28)
        self.y -= 4
        c = self.canvas
        c.setFillColor(ACCENT_DARK)
        c.setFont(_FONT_BOLD, 10.5)
        c.drawString(MARGIN_X, self.y, _clean(text))
        self.y -= 16

    def paragraph(self, text: Any, *, size: float = 10.5, bold: bool = False,
                  color=None, indent: float = 0, leading: float = 14) -> None:
        color = color or INK
        for line in _fit_lines(text, CONTENT_W - indent,
                               _FONT_BOLD if bold else _FONT_REG, size):
            self.ensure(leading)
            c = self.canvas
            c.setFillColor(color)
            c.setFont(_FONT_BOLD if bold else _FONT_REG, size)
            c.drawString(MARGIN_X + indent, self.y, line)
            self.y -= leading

    def bullet(self, text: Any, *, marker: str = "•", color=None) -> None:
        self.paragraph(f"{marker} {_clean(text)}", size=10, indent=8, color=color)

    def key_value_panel(self, pairs: Sequence[tuple[str, Any]], *, columns: int = 2) -> None:
        rows = (len(pairs) + columns - 1) // columns
        colw = CONTENT_W / columns
        lines = [_fit_lines(v, colw - 20, _FONT_BOLD, 9.5) for _, v in pairs]
        heights = [max(30, 18 + 12 * max(len(v) for v in lines[i:i + columns]))
                   for i in range(0, len(lines), columns)]
        self.ensure(sum(heights) + 10)
        c = self.canvas
        panel_h = sum(heights)
        c.setFillColor(LIGHT)
        c.setFillColor(HexColor("#F8FAFC"))
        c.rect(MARGIN_X, self.y - panel_h + 8, CONTENT_W, panel_h, stroke=0, fill=1)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.rect(MARGIN_X, self.y - panel_h + 8, CONTENT_W, panel_h, stroke=1, fill=0)
        for i, (k, v) in enumerate(pairs):
            col = i % columns
            row = i // columns
            x = MARGIN_X + 10 + col * colw
            yy = self.y - 8 - sum(heights[:row])
            c.setFillColor(MUTED)
            c.setFont(_FONT_REG, 7.5)
            c.drawString(x, yy, _clean(k).upper())
            c.setFillColor(NAVY)
            c.setFont(_FONT_BOLD, 9.5)
            for line_number, line in enumerate(lines[i]):
                c.drawString(x, yy - 13 - line_number * 12, line)
        self.y -= panel_h + 12

    def assessment_panel(self, *, classification: str, priority: str,
                         confidence: str, brand: str, impact: str,
                         confirmed: str) -> None:
        """Compact 2-column x 3-row assessment indicator strip."""
        color = RISK_COLORS.get(str(classification).upper(), UNKNOWN)
        row_h = 22
        cols = 2
        rows = 3
        h = rows * row_h
        self.ensure(h + 14)
        c = self.canvas
        ytop = self.y + 4
        c.setFillColor(HexColor("#F8FAFC"))
        c.rect(MARGIN_X, ytop - h, CONTENT_W, h, stroke=0, fill=1)
        c.setFillColor(color)
        c.rect(MARGIN_X, ytop - h, 4, h, stroke=0, fill=1)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.rect(MARGIN_X, ytop - h, CONTENT_W, h, stroke=1, fill=0)
        col_w = CONTENT_W / cols
        entries = [
            ("Reported classification", classification, color),
            ("Investigation priority", priority, None),
            ("Evidence confidence", confidence, None),
            ("Brand association", brand, None),
            ("Potential business impact", impact, None),
            ("Confirmed malicious activity", confirmed, None),
        ]
        for i, (k, v, entry_color) in enumerate(entries):
            row = i // cols
            col = i % cols
            x = MARGIN_X + 10 + col * col_w
            yy = ytop - 12 - row * row_h
            c.setFillColor(MUTED)
            c.setFont(_FONT_REG, 7.5)
            c.drawString(x, yy, k.upper())
            val = _clean(v)
            max_chars = int((col_w - 24) / 4.7)
            if len(val) > max_chars:
                val = val[:max_chars - 1] + "…"
            c.setFillColor(entry_color or NAVY)
            c.setFont(_FONT_BOLD, 8.5)
            c.drawString(x, yy - 11, val)
        self.y = ytop - h - 12

    def table(self, table: Table, *, font_size: float = 10, row_h: float = 20) -> None:
        raw_widths = table.col_widths()
        widths = [w * CONTENT_W / sum(raw_widths) for w in raw_widths]
        leading = font_size + 3
        c = self.canvas
        header_lines = [_fit_lines(h, w - 10, _FONT_BOLD, font_size)
                        for h, w in zip(table.headers, widths)]
        header_h = max(map(len, header_lines)) * leading + 10
        row_h_min = leading + 10  # minimum height for one row
        def draw_header():
            self.ensure(header_h + row_h_min)
            c.setFillColor(NAVY)
            c.rect(MARGIN_X, self.y - header_h + 4, CONTENT_W, header_h, stroke=0, fill=1)
            x = MARGIN_X + 5
            c.setFillColor(WHITE)
            c.setFont(_FONT_BOLD, font_size)
            for lines, w in zip(header_lines, widths):
                for j, line in enumerate(lines):
                    c.drawString(x, self.y - 9 - j * leading, line)
                x += w
            self.y -= header_h
        for ridx, row in enumerate(table.rows):
            cells = [_fit_lines(v, w - 10, _FONT_REG, font_size)
                     for v, w in zip(row, widths)]
            offset, count = 0, max(map(len, cells))
            # Draw header before the first row of this table entry, ensuring
            # at least one row can follow it on the same page. DEMO-02: this
            # must be ridx==0 only — offset==0 is true for every row and
            # previously repeated the header before every single row.
            if ridx == 0 and offset == 0:
                # Need room for header + at least one row line
                needed = header_h + row_h_min
                if self.y - needed < BODY_BOTTOM:
                    self._new_page()
                draw_header()
            elif table.keep_rows_together and offset == 0:
                # REL-01: move a whole row to the next page instead of
                # splitting it across pages (recommendation rows).
                row_height = count * leading + 10
                capacity = int((self.y - BODY_BOTTOM - 10) // leading)
                page_capacity = int((BODY_TOP - BODY_BOTTOM - 10 - header_h) // leading)
                if count > capacity and count <= page_capacity:
                    self._new_page()
                    draw_header()
            while offset < count:
                capacity = int((self.y - BODY_BOTTOM - 10) // leading)
                if capacity < 1:
                    self._new_page()
                    draw_header()
                    capacity = int((self.y - BODY_BOTTOM - 10) // leading)
                take = min(count - offset, capacity)
                height = take * leading + 10
                if ridx % 2:
                    c.setFillColor(HexColor("#F1F5F9"))
                    c.rect(MARGIN_X, self.y - height + 4, CONTENT_W, height, stroke=0, fill=1)
                x = MARGIN_X + 5
                c.setFillColor(INK)
                c.setFont(_FONT_REG, font_size)
                for lines, w in zip(cells, widths):
                    for j, line in enumerate(lines[offset:offset + take]):
                        c.drawString(x, self.y - 9 - j * leading, line)
                    x += w
                self.y -= height
                offset += take
                c.setStrokeColor(BORDER)
                c.setLineWidth(0.3)
                c.line(MARGIN_X, self.y + 4, PAGE_W - MARGIN_X, self.y + 4)
        self.y -= 8

    def callout(self, text: Any, *, label: str = "NOTE", color=None) -> None:
        color = color or ACCENT
        lines = _fit_lines(text, CONTENT_W - 20, _FONT_REG, 9.5)
        h = len(lines) * 13 + 18
        self.ensure(h + 8)
        c = self.canvas
        c.setFillColor(LIGHT2)
        c.rect(MARGIN_X, self.y - h, CONTENT_W, h, stroke=0, fill=1)
        c.setFillColor(color)
        c.rect(MARGIN_X, self.y - h, 3, h, stroke=0, fill=1)
        c.setFillColor(ACCENT_DARK)
        c.setFont(_FONT_BOLD, 8)
        c.drawString(MARGIN_X + 10, self.y - 12, _clean(label).upper())
        c.setFillColor(INK)
        c.setFont(_FONT_REG, 9.5)
        yy = self.y - 26
        for line in lines:
            c.drawString(MARGIN_X + 10, yy, line)
            yy -= 13
        self.y -= h + 12

    def evidence_block(self, ref: str, description: str, source: str,
                       timestamp: str, freshness: str) -> None:
        self.ensure(56)
        self.paragraph(ref, size=10, bold=True)
        self.paragraph(f"{source} · {timestamp} · {freshness}", size=10, color=MUTED)
        self.paragraph(description, size=10, indent=8)
        self.y -= 8

    def ai_disclosure(self, *, provider: str, requested: str, returned: str,
                      generated_at: str) -> None:
        self.ensure(70)
        for text in (
            f"Provider provenance: {provider}",
            f"Requested: {requested or 'Not recorded'}",
            f"Returned: {returned or 'Not recorded'}",
            f"Generated: {generated_at}",
            "AI text is advisory interpretation; analyst review is required.",
        ):
            self.paragraph(text, size=10, color=MUTED)
        if requested and returned and returned != "Not recorded" and requested != returned:
            self.paragraph("Model metadata mismatch: requested and returned identifiers differ.",
                           size=10, bold=True)
        self.y -= 8

    def screenshot(self, content: bytes | None, caption: str, *, max_w: float = CONTENT_W,
                   max_h: float = 240) -> None:
        """Only authorized bytes, never paths or URLs."""
        if not isinstance(content, bytes) or len(content) > 8_000_000:
            self.callout(f"Screenshot unavailable: {caption}", label="Evidence gap")
            return
        try:
            from PIL import Image
            from reportlab.lib.utils import ImageReader
            img = Image.open(io.BytesIO(content))
            iw, ih = img.size
            if iw <= 0 or ih <= 0 or iw * ih > 20_000_000 or img.format not in ("PNG", "JPEG"):
                raise ValueError("Unsupported image")
            img.load()
            scale = min(max_w / iw, max_h / ih, 1.0)
            w, h = iw * scale, ih * scale
            self.ensure(h + 28)
            self.canvas.drawImage(ImageReader(img), MARGIN_X, self.y - h, width=w, height=h)
            self.y -= h + 4
        except Exception:
            self.callout(f"Screenshot could not be rendered: {caption}", label="Evidence gap")
            return
        self.paragraph(caption, size=8, color=MUTED, leading=11)
        self.y -= 6

    def save(self) -> bytes:
        self._draw_footer()
        self.canvas.save()
        return self.buffer.getvalue()


def status_label(state: str) -> str:
    return {
        "AVAILABLE": "Available", "STALE": "Stale", "MISSING": "Missing",
        "UNAVAILABLE": "Unavailable", "CONTRADICTORY": "Contradictory",
        "NEGATIVE": "Negative / no match",
    }.get(str(state).upper(), str(state))
