"""Builds the site report: one HTML page, which is also what the PDF is made from.

Never give this passwords, logins or pictures: it is meant to be handed over.
"""

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime
from html import escape

COLORS = {"online": "#1e7e34", "warning": "#b36b00", "error": "#c62828", "muted": "#5f6368"}
DEFAULT_FILE_PATTERN = "Network report - {site} {date}"
_LOGO_RE = re.compile(r'src="data:image/png;base64,([A-Za-z0-9+/=]+)"')
_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


@dataclass
class Style:
    """How the report looks: set in Settings > Site Report."""
    company: str = ""
    footer: str = ""  # contact details or a disclaimer, above the last line
    heading_color: str = ""  # "#rrggbb", or "" for the text colour
    date_format: str = "%d %B %Y"
    logo_png: bytes = b""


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


def build_html(site, engineer, notes, sections, version, now=None, style=None):
    now = now or datetime.now()
    style = style or Style()
    title = f"Network report: {site}" if site else "Network report"
    about = [f"Date: {now.strftime(style.date_format)}"] + ([f"Engineer: {engineer}"] if engineer else [])
    heading = f" color: {style.heading_color};" if _COLOR_RE.match(style.heading_color or "") else ""
    parts = [
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>"
        "body { font-family: 'Segoe UI', sans-serif; font-size: 10pt; color: #1b1b1f; }"
        f"h1 {{ font-size: 18pt;{heading} }} h2 {{ font-size: 13pt; margin-top: 22px;{heading} }}"
        " p.small { font-size: 9pt; color: #5f6368; margin-bottom: 8px; }"
        " p.company { font-size: 12pt; font-weight: bold; margin-bottom: 0; }"
        "</style></head><body>",
    ]
    if style.logo_png:
        logo = base64.b64encode(style.logo_png).decode("ascii")
        parts.append(f'<p><img src="data:image/png;base64,{logo}" height="60" alt="Logo"></p>')
    if style.company.strip():
        parts.append(f'<p class="company">{escape(style.company.strip())}</p>')
    parts.append(f"<h1>{escape(title)}</h1><p>{escape('  |  '.join(about))}</p>")
    if notes.strip():
        parts.append(f"<h2>Notes</h2><p>{escape(notes.strip()).replace(chr(10), '<br>')}</p>")
    for section in sections:
        when = section.collected_at
        day = "" if when.date() == now.date() else f"{when.strftime(style.date_format)}, "
        parts.append(f'<h2>{escape(section.title)}</h2><p class="small">Checked: {day}{when:%H:%M}</p>')
        if section.intro:
            parts.append(f"<p>{escape(section.intro)}</p>")
        if section.rows:
            parts.append(_table(section))
    if style.footer.strip():
        parts.append(f"<p>{escape(style.footer.strip()).replace(chr(10), '<br>')}</p>")
    parts.append(f'<p class="small">Made with Network Toolkit {escape(version)}</p></body></html>')
    return "\n".join(parts)


def _safe(text, limit=60):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f\s]+', " ", str(text)).strip(" .")[:limit]


def file_name(site, extension, now=None, pattern=DEFAULT_FILE_PATTERN, engineer=""):
    """pattern may use {site}, {date} and {engineer}. An empty one is left out with the dash before it."""
    values = {"site": _safe(site), "engineer": _safe(engineer), "date": f"{now or datetime.now():%Y-%m-%d}"}
    name = pattern or DEFAULT_FILE_PATTERN
    for token, value in values.items():
        if not value:
            name = re.sub(r"\s*[-_]?\s*\{" + token + r"\}", "", name)
    for token, value in values.items():
        name = name.replace("{" + token + "}", value)
    name = re.sub(r"\s+", " ", _safe(name, 120)).strip(" -_.")
    return f"{name or 'Network report'}.{extension}"


def page_layout(page_size="A4", orientation="landscape"):
    """The QPageLayout of the PDF: the margins and page numbers are added by QTextDocument.print."""
    from PyQt6.QtCore import QMarginsF
    from PyQt6.QtGui import QPageLayout, QPageSize

    size = QPageSize.PageSizeId.Letter if page_size == "Letter" else QPageSize.PageSizeId.A4
    turn = QPageLayout.Orientation.Portrait if orientation == "portrait" else QPageLayout.Orientation.Landscape
    return QPageLayout(QPageSize(size), turn, QMarginsF(0, 0, 0, 0))


def text_document(html):
    """The QTextDocument the PDF is printed from (and the preview shows).
    A logo embedded in the HTML is handed to Qt as an image of its own."""
    from PyQt6.QtCore import QUrl
    from PyQt6.QtGui import QImage, QTextDocument

    document = QTextDocument()
    match = _LOGO_RE.search(html)
    if match:
        image = QImage.fromData(base64.b64decode(match.group(1)), "PNG")
        if not image.isNull():
            document.addResource(QTextDocument.ResourceType.ImageResource, QUrl("report-logo"), image)
            html = html.replace(match.group(0), 'src="report-logo"')
    document.setHtml(html)
    return document


def to_pdf(html, title, page_size="A4", orientation="landscape"):
    """PDF bytes."""
    from PyQt6.QtCore import QBuffer, QIODevice
    from PyQt6.QtGui import QPdfWriter

    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    writer = QPdfWriter(buffer)
    writer.setTitle(title)
    writer.setPageLayout(page_layout(page_size, orientation))
    text_document(html).print(writer)  # adds margins and page numbers
    del writer  # finishes the file
    return bytes(buffer.data())
