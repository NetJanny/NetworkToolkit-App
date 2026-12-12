"""Builds the site report: one HTML page, which is also what the PDF is made from.

Never give this passwords, logins or pictures: it is meant to be handed over.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from html import escape

COLORS = {"online": "#1e7e34", "warning": "#b36b00", "error": "#c62828", "muted": "#5f6368"}


@dataclass
class Section:
    key: str
    title: str
    collected_at: datetime | None = None  # None: there is nothing to report
    intro: str = ""
    headers: list = field(default_factory=list)  # none for a name / value list
    rows: list = field(default_factory=list)  # texts; (text, colour) to colour one; (title, None) for a heading


def _cell(value, background, extra=""):
    color = ""
    if isinstance(value, tuple):
        value, name = value
        color = f' style="color:{COLORS[name]}"' if name in COLORS else ""
    return f'<td bgcolor="{background}"{extra}{color}>{escape(str(value)) or "&nbsp;"}</td>'


def _table(section):
    """Striped rows instead of lines: Qt doesn't print thin borders evenly."""
    bold = ' style="font-weight:bold"'
    columns = len(section.headers) or 2
    parts = ['<table width="100%" border="0" cellspacing="0" cellpadding="5">']
    if section.headers:
        head = "".join(_cell(header, "#dde5ed", f' align="left"{bold}') for header in section.headers)
        parts.append(f"<thead><tr>{head}</tr></thead>")
    striped = False
    for row in section.rows:
        if len(row) == 2 and row[1] is None:
            parts.append(f"<tr>{_cell(row[0], '#dde5ed', f' colspan={columns}{bold}')}</tr>")
            striped = False
            continue
        background = "#f3f5f8" if striped else "#ffffff"
        striped = not striped
        if section.headers:
            parts.append(f"<tr>{''.join(_cell(value, background) for value in row)}</tr>")
        else:
            parts.append(f"<tr>{_cell(row[0], background, ' width=220')}{_cell(row[1], background)}</tr>")
    return "".join(parts) + "</table>"


def build_html(site, engineer, notes, sections, version, now=None):
    now = now or datetime.now()
    title = f"Network report: {site}" if site else "Network report"
    about = [f"Date: {now:%d %B %Y}"] + ([f"Engineer: {engineer}"] if engineer else [])
    parts = [
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>"
        "body { font-family: 'Segoe UI', sans-serif; font-size: 10pt; color: #1b1b1f; }"
        "h1 { font-size: 18pt; } h2 { font-size: 13pt; margin-top: 22px; } p.small { font-size: 9pt; color: #5f6368; margin-bottom: 8px; }"
        "</style></head><body>",
        f"<h1>{escape(title)}</h1><p>{escape('  |  '.join(about))}</p>",
    ]
    if notes.strip():
        parts.append(f"<h2>Notes</h2><p>{escape(notes.strip()).replace(chr(10), '<br>')}</p>")
    for section in sections:
        when = section.collected_at
        day = "" if when.date() == now.date() else f"{when:%d %B %Y}, "
        parts.append(f'<h2>{escape(section.title)}</h2><p class="small">Checked: {day}{when:%H:%M}</p>')
        if section.intro:
            parts.append(f"<p>{escape(section.intro)}</p>")
        if section.rows:
            parts.append(_table(section))
    parts.append(f'<p class="small">Made with Network Toolkit {escape(version)}</p></body></html>')
    return "\n".join(parts)


def file_name(site, extension, now=None):
    safe = re.sub(r'[<>:"/\\|?*\x00-\x1f\s]+', " ", site).strip(" .")[:60]
    return f"Network report{' - ' + safe if safe else ''} {now or datetime.now():%Y-%m-%d}.{extension}"


def to_pdf(html, title):
    """PDF bytes, A4 landscape."""
    from PyQt6.QtCore import QBuffer, QIODevice, QMarginsF
    from PyQt6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    writer = QPdfWriter(buffer)
    writer.setTitle(title)
    writer.setPageLayout(QPageLayout(
        QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Landscape, QMarginsF(0, 0, 0, 0),
    ))
    document = QTextDocument()
    document.setHtml(html)
    document.print(writer)  # adds margins and page numbers
    del writer  # finishes the file
    return bytes(buffer.data())
