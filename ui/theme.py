"""Application themes: light, dark, or following the Windows light/dark setting.

Themes use the Fusion style (fully stylable and identical on every PC)
plus a QPalette and one generated Qt style sheet. Nothing here depends on extra
packages.

Buttons can opt into an accent ("primary") look with `mark_primary(button)`.
"""

import os
import tempfile

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont, QPalette
from PyQt6.QtWidgets import QApplication

THEMES = ("system", "light", "dark")
DEFAULT_THEME = "system"

_PALETTES = {
    "light": {
        "window": "#f3f3f3",
        "surface": "#ffffff",
        "surface_alt": "#f7f7f8",
        "input": "#ffffff",
        "border": "#e1e1e3",
        "border_strong": "#c9c9cc",
        "text": "#1b1b1f",
        "muted": "#5f6368",
        "accent": "#0067c0",
        "accent_hover": "#1975c5",
        "accent_pressed": "#005a9e",
        "accent_text": "#ffffff",
        "selection": "#d6e7f7",
        "hover": "#ececee",
        "console": "#fbfbfc",
        "online": "#1e8e3e",
        "warning": "#c77700",
        "error": "#c62828",
    },
    "dark": {
        "window": "#1c1c1e",
        "surface": "#27272a",
        "surface_alt": "#2c2c30",
        "input": "#1f1f22",
        "border": "#3a3a3f",
        "border_strong": "#4a4a50",
        "text": "#ececef",
        "muted": "#a1a1aa",
        "accent": "#4cc2ff",
        "accent_hover": "#6dcdff",
        "accent_pressed": "#3aa8e0",
        "accent_text": "#0b1b26",
        "selection": "#1f3a4d",
        "hover": "#323236",
        "console": "#1a1a1d",
        "online": "#4ade80",
        "warning": "#fbbf24",
        "error": "#f87171",
    },
}

# Graph/series colours chosen to sit well with the UI (same saturation family as the
# status colours). The accent colour is always series #1; these follow it.
_SERIES = {
    "light": ["#e8590c", "#2f9e44", "#ae3ec9", "#1098ad", "#f59f00", "#e03131", "#4263eb",
              "#d6336c", "#66a80f", "#7048e8", "#0b7285"],
    "dark": ["#ff922b", "#51cf66", "#da77f2", "#3bc9db", "#fcc419", "#ff6b6b", "#748ffc",
             "#f783ac", "#94d82d", "#9775fa", "#66d9e8"],
}

_current_theme = "light"  # the look in use: always "light" or "dark"
_theme_choice = DEFAULT_THEME  # what the user picked
_applying = False
_use_system_accent = True
_resolved = {}  # theme -> palette with the accent actually in use


def current_theme():
    """The look in use: "light" or "dark"."""
    return _current_theme


def theme_choice():
    """The user's choice: "system", "light" or "dark"."""
    return _theme_choice


def is_applying():
    """True while apply_theme runs (it can itself trigger Qt's scheme-changed signal)."""
    return _applying


def using_system_accent():
    return _use_system_accent


def colors(theme=None):
    """Semantic colours for code that paints things itself (status dots, graphs)."""
    theme = theme or _current_theme
    if theme not in _PALETTES:
        theme = "light"
    if theme not in _resolved:
        _resolved[theme] = _resolve_palette(theme)
    return dict(_resolved[theme])


def series_colors(count, theme=None):
    """`count` distinct line colours for graphs, starting with the accent colour."""
    theme = theme or _current_theme
    base = "dark" if theme == "dark" else "light"
    accent = QColor(colors(theme)["accent"])
    result = [accent.name()]
    for name in _SERIES[base]:
        hue = QColor(name).hsvHue()
        distance = abs(hue - accent.hsvHue()) % 360
        # Skip colours that would look like a second copy of the accent.
        if accent.hsvHue() >= 0 and hue >= 0 and min(distance, 360 - distance) < 22:
            continue
        result.append(name)
    while len(result) < count:
        result.extend(result[: count - len(result)])
    return result[:count]


# ---------------------------------------------------------------------------
# Windows accent colour
# ---------------------------------------------------------------------------

def _windows_accent_palette():
    """Windows' accent shades [Light3, Light2, Light1, Base, Dark1, Dark2, Dark3], or None."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent") as key:
            data, _ = winreg.QueryValueEx(key, "AccentPalette")
        if isinstance(data, (bytes, bytearray)) and len(data) >= 28:
            return [QColor(data[i], data[i + 1], data[i + 2]) for i in range(0, 28, 4)]
    except OSError:
        pass
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\DWM") as key:
            value, _ = winreg.QueryValueEx(key, "AccentColor")  # 0xAABBGGRR
        base = QColor(value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF)
        return [base.lighter(160), base.lighter(140), base.lighter(120), base,
                base.darker(115), base.darker(135), base.darker(160)]
    except OSError:
        return None


def _luminance(color):
    def channel(v):
        v = v / 255.0
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * channel(color.red()) + 0.7152 * channel(color.green()) + 0.0722 * channel(color.blue())


def _contrast(a, b):
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _blend(top, bottom, amount):
    return QColor(
        round(top.red() * amount + bottom.red() * (1 - amount)),
        round(top.green() * amount + bottom.green() * (1 - amount)),
        round(top.blue() * amount + bottom.blue() * (1 - amount)),
    )


def _resolve_palette(theme):
    c = dict(_PALETTES[theme])
    shades = _windows_accent_palette() if _use_system_accent else None
    if not shades:
        return c

    surface = QColor(c["surface"])
    if theme == "dark":
        # Windows uses the light shades of the accent on dark backgrounds.
        accent = shades[1]
        while _contrast(accent, surface) < 4.5 and accent.lightness() < 235:
            accent = accent.lighter(110)
        c["accent_hover"] = accent.lighter(110).name()
        c["accent_pressed"] = accent.darker(112).name()
        c["selection"] = _blend(accent, surface, 0.28).name()
    else:
        accent = shades[4]
        while _contrast(accent, surface) < 4.5 and accent.lightness() > 25:
            accent = accent.darker(110)
        c["accent_hover"] = accent.lighter(115).name()
        c["accent_pressed"] = accent.darker(112).name()
        c["selection"] = _blend(accent, surface, 0.16).name()
    c["accent"] = accent.name()
    # White or near-black text on accent buttons, whichever reads better.
    white, dark = QColor("#ffffff"), QColor("#111114")
    c["accent_text"] = "#ffffff" if _contrast(white, accent) >= _contrast(dark, accent) else "#111114"
    return c


def mark_primary(*buttons):
    """Give buttons the accent style used for the main action on each panel."""
    for button in buttons:
        button.setProperty("primary", True)
        style = button.style()
        style.unpolish(button)
        style.polish(button)


def mark_toggle(*buttons):
    """Checkable buttons that pick one of a few modes: the one in use is shown selected, like the CCTV filters."""
    for button in buttons:
        button.setCheckable(True)
        button.setProperty("toggle", True)
        style = button.style()
        style.unpolish(button)
        style.polish(button)


def _windows_theme(app):
    """"dark" or "light", as set in Windows Settings > Personalisation > Colours."""
    scheme = app.styleHints().colorScheme()
    if scheme == Qt.ColorScheme.Unknown:
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            ) as key:
                return "light" if winreg.QueryValueEx(key, "AppsUseLightTheme")[0] else "dark"
        except OSError:
            return "light"
    return "dark" if scheme == Qt.ColorScheme.Dark else "light"


def _build_palette(c):
    pal = QPalette()
    role = QPalette.ColorRole
    pal.setColor(role.Window, QColor(c["window"]))
    pal.setColor(role.WindowText, QColor(c["text"]))
    pal.setColor(role.Base, QColor(c["input"]))
    pal.setColor(role.AlternateBase, QColor(c["surface_alt"]))
    pal.setColor(role.Text, QColor(c["text"]))
    pal.setColor(role.Button, QColor(c["surface"]))
    pal.setColor(role.ButtonText, QColor(c["text"]))
    pal.setColor(role.Highlight, QColor(c["accent"]))
    pal.setColor(role.HighlightedText, QColor(c["accent_text"]))
    pal.setColor(role.ToolTipBase, QColor(c["surface"]))
    pal.setColor(role.ToolTipText, QColor(c["text"]))
    pal.setColor(role.PlaceholderText, QColor(c["muted"]))
    pal.setColor(role.Link, QColor(c["accent"]))
    pal.setColor(role.Mid, QColor(c["border"]))
    pal.setColor(role.Dark, QColor(c["border_strong"]))
    disabled = QPalette.ColorGroup.Disabled
    for r in (role.WindowText, role.Text, role.ButtonText):
        pal.setColor(disabled, r, QColor(c["muted"]))
    return pal


_SVG_TEMPLATES = {
    "check": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M3.5 8.5l3 3 6-7" '
             'fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "down": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M3.5 6l4.5 4.5L12.5 6" '
            'fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "right": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M6 3.5l4.5 4.5L6 12.5" '
             'fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "up": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M3.5 10l4.5-4.5L12.5 10" '
          'fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
}


def _write_icons(theme, c):
    """Qt style sheets can only draw glyphs from image files, so write tiny SVGs once."""
    folder = os.path.join(tempfile.gettempdir(), "NetworkToolkit_theme")
    os.makedirs(folder, exist_ok=True)
    colours = {"check": c["accent_text"], "down": c["muted"], "up": c["muted"], "right": c["muted"]}
    paths = {}
    for name, template in _SVG_TEMPLATES.items():
        # Colour in the file name: the check mark follows the (possibly system) accent.
        path = os.path.join(folder, f"{theme}_{name}_{colours[name].lstrip('#')}.svg")
        content = template.format(color=colours[name])
        try:
            with open(path, "r", encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            current = None
        if current != content:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content)
        paths[name] = path.replace("\\", "/")
    return paths


def _build_stylesheet(c, icons):
    return f"""
    QWidget {{
        color: {c["text"]};
    }}
    QMainWindow, QWidget#tabPage {{
        background: {c["window"]};
    }}
    QToolTip {{
        background: {c["surface"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        padding: 4px 8px;
    }}

    /* ---- Tabs: underline style ---- */
    QTabWidget::pane {{
        border: none;
        border-top: 1px solid {c["border"]};
        top: -1px;
    }}
    QTabBar {{
        qproperty-drawBase: 0;
    }}
    QTabBar::tab {{
        background: transparent;
        color: {c["muted"]};
        padding: 9px 18px;
        margin-right: 2px;
        border: none;
        border-bottom: 2px solid transparent;
        font-weight: 600;
    }}
    QTabBar::tab:hover {{
        color: {c["text"]};
    }}
    QTabBar::tab:selected {{
        color: {c["text"]};
        border-bottom: 2px solid {c["accent"]};
    }}

    /* ---- Cards ---- */
    QGroupBox {{
        background: {c["surface"]};
        border: 1px solid {c["border"]};
        border-radius: 10px;
        margin-top: 0px;
        padding: 30px 8px 8px 8px;
        font-weight: 600;
        font-size: 10.5pt;
    }}
    QGroupBox::title {{
        subcontrol-origin: padding;
        subcontrol-position: top left;
        left: 14px;
        top: 10px;
        color: {c["text"]};
    }}
    QGroupBox QWidget {{
        font-weight: normal;
        font-size: 9.5pt;
    }}

    /* ---- Check boxes ---- */
    QCheckBox {{
        spacing: 8px;
    }}
    QCheckBox::indicator, QTableWidget#cctvTable::indicator, QTableWidget#unifiTable::indicator {{
        width: 16px;
        height: 16px;
        border: 1px solid {c["border_strong"]};
        border-radius: 4px;
        background: {c["input"]};
    }}
    QCheckBox::indicator:hover, QTableWidget#cctvTable::indicator:hover, QTableWidget#unifiTable::indicator:hover {{
        border-color: {c["accent"]};
    }}
    QCheckBox::indicator:checked, QTableWidget#cctvTable::indicator:checked, QTableWidget#unifiTable::indicator:checked {{
        background: {c["accent"]};
        border-color: {c["accent"]};
        image: url({icons["check"]});
    }}
    QCheckBox::indicator:disabled {{
        background: {c["surface_alt"]};
        border-color: {c["border"]};
    }}

    /* ---- Buttons ---- */
    QPushButton {{
        background: {c["surface"]};
        border: 1px solid {c["border_strong"]};
        border-radius: 6px;
        padding: 5px 14px;
        min-height: 20px;
    }}
    QPushButton:hover {{
        background: {c["hover"]};
    }}
    QPushButton:pressed {{
        background: {c["border"]};
    }}
    QPushButton:disabled {{
        color: {c["muted"]};
        background: {c["surface_alt"]};
        border-color: {c["border"]};
    }}
    QPushButton[primary="true"] {{
        background: {c["accent"]};
        color: {c["accent_text"]};
        border: 1px solid {c["accent"]};
        font-weight: 600;
    }}
    QPushButton[primary="true"]:hover {{
        background: {c["accent_hover"]};
        border-color: {c["accent_hover"]};
    }}
    QPushButton[primary="true"]:pressed {{
        background: {c["accent_pressed"]};
    }}
    QPushButton[primary="true"]:disabled {{
        background: {c["border"]};
        border-color: {c["border"]};
        color: {c["muted"]};
    }}
    QPushButton[toggle="true"]:checked {{
        background: {c["selection"]};
        border: 1px solid {c["accent"]};
    }}
    QToolButton {{
        background: transparent;
        border: none;
        border-radius: 4px;
    }}
    QToolButton:hover {{
        background: {c["hover"]};
    }}
    QToolButton[toolbar="true"] {{
        background: {c["surface"]};
        border: 1px solid {c["border_strong"]};
        border-radius: 6px;
    }}
    QToolButton[toolbar="true"]:hover {{
        background: {c["hover"]};
    }}
    QToolButton[toolbar="true"]:checked {{
        background: {c["selection"]};
        border: 1px solid {c["accent"]};
    }}
    QToolButton[toolbar="true"]:disabled {{
        background: {c["surface_alt"]};
        border-color: {c["border"]};
    }}
    QLabel#mutedLabel {{
        color: {c["muted"]};
    }}
    QLabel#sectionHeading {{
        font-size: 12pt;
        font-weight: 600;
    }}

    /* ---- Menus ---- */
    QMenu {{
        background: {c["surface"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        padding: 5px;
    }}
    QMenu::item {{
        padding: 6px 28px 6px 10px;
        border-radius: 5px;
        background: transparent;
    }}
    QMenu::item:selected {{
        background: {c["hover"]};
        color: {c["text"]};
    }}
    QMenu::item:disabled {{
        color: {c["muted"]};
    }}
    QMenu::icon {{
        padding-left: 8px;
    }}
    QMenu::separator {{
        height: 1px;
        background: {c["border"]};
        margin: 4px 6px;
    }}
    QMenu::right-arrow {{
        image: url({icons["right"]});
        width: 10px;
        height: 10px;
        margin-right: 6px;
    }}

    /* ---- Inputs ---- */
    QLineEdit, QComboBox, QSpinBox {{
        background: {c["input"]};
        border: 1px solid {c["border_strong"]};
        border-radius: 6px;
        padding: 4px 8px;
        selection-background-color: {c["accent"]};
        selection-color: {c["accent_text"]};
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{
        border: 1px solid {c["accent"]};
    }}
    QLineEdit:disabled, QComboBox:disabled {{
        color: {c["muted"]};
        background: {c["surface_alt"]};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}
    QComboBox::down-arrow {{
        image: url({icons["down"]});
        width: 10px;
        height: 10px;
    }}
    QSpinBox {{
        padding-right: 22px;
    }}
    QSpinBox::up-button, QSpinBox::down-button {{
        subcontrol-origin: border;
        width: 20px;
        border: none;
        background: transparent;
    }}
    QSpinBox::up-button {{
        subcontrol-position: top right;
    }}
    QSpinBox::down-button {{
        subcontrol-position: bottom right;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
        background: {c["hover"]};
    }}
    QSpinBox::up-arrow {{
        image: url({icons["up"]});
        width: 9px;
        height: 9px;
    }}
    QSpinBox::down-arrow {{
        image: url({icons["down"]});
        width: 9px;
        height: 9px;
    }}
    QComboBox QAbstractItemView {{
        background: {c["surface"]};
        border: 1px solid {c["border"]};
        selection-background-color: {c["selection"]};
        selection-color: {c["text"]};
        outline: 0;
    }}

    /* ---- Text panels ---- */
    QPlainTextEdit, QTreeWidget {{
        background: {c["console"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        padding: 4px;
        selection-background-color: {c["selection"]};
        selection-color: {c["text"]};
    }}
    QTreeWidget::item {{
        padding: 4px 4px;
    }}
    QTreeWidget::item:hover {{
        background: {c["hover"]};
    }}
    QTreeWidget::item:selected {{
        background: {c["selection"]};
        color: {c["text"]};
    }}
    QTreeView::branch {{
        background: transparent;
    }}
    QTreeView::branch:has-children:closed {{
        image: url({icons["right"]});
    }}
    QTreeView::branch:has-children:open {{
        image: url({icons["down"]});
    }}
    QTreeWidget QLineEdit {{
        padding: 0 4px;
        border-radius: 3px;
    }}

    /* ---- Tables ---- */
    QTableWidget {{
        background: {c["surface"]};
        alternate-background-color: {c["surface_alt"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        gridline-color: transparent;
        selection-background-color: {c["selection"]};
        selection-color: {c["text"]};
    }}
    QTableWidget::item {{
        padding: 0 6px;
        border: none;
    }}
    QHeaderView::section {{
        background: {c["surface"]};
        color: {c["muted"]};
        border: none;
        border-bottom: 1px solid {c["border"]};
        padding: 6px 6px;
        font-weight: 600;
    }}
    QHeaderView::section:hover {{
        color: {c["text"]};
    }}
    QTableCornerButton::section {{
        background: {c["surface"]};
        border: none;
    }}

    /* ---- Scrollbars: thin, rounded ---- */
    QScrollBar:vertical {{
        background: transparent;
        width: 10px;
        margin: 2px;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 10px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
        background: {c["border_strong"]};
        border-radius: 3px;
        min-height: 24px;
        min-width: 24px;
    }}
    QScrollBar::handle:hover {{
        background: {c["muted"]};
    }}
    QScrollBar::add-line, QScrollBar::sub-line,
    QScrollBar::add-page, QScrollBar::sub-page {{
        background: none;
        border: none;
        width: 0;
        height: 0;
    }}
    QScrollArea {{
        background: transparent;
        border: none;
    }}
    QScrollArea > QWidget > QWidget {{
        background: transparent;
    }}

    /* ---- Progress, sliders, status bar ---- */
    QProgressBar {{
        background: {c["border"]};
        border: none;
        border-radius: 4px;
        height: 8px;
        text-align: center;
        color: transparent;
    }}
    QProgressBar::chunk {{
        background: {c["accent"]};
        border-radius: 4px;
    }}
    QSlider::groove:horizontal {{
        height: 4px;
        background: {c["border"]};
        border-radius: 2px;
    }}
    QSlider::sub-page:horizontal {{
        background: {c["accent"]};
        border-radius: 2px;
    }}
    QSlider::handle:horizontal {{
        background: {c["surface"]};
        border: 4px solid {c["accent"]};
        width: 10px;
        height: 10px;
        margin: -7px 0;
        border-radius: 9px;
    }}
    QStatusBar {{
        background: {c["surface"]};
        border-top: 1px solid {c["border"]};
        color: {c["muted"]};
    }}
    QStatusBar::item {{
        border: none;
    }}
    QSplitter::handle {{
        background: transparent;
    }}
    """


def apply_theme(theme, app=None, use_system_accent=None):
    """Apply "system", "light" or "dark" to the whole application.

    use_system_accent: True/False to change whether the Windows accent colour is
    used (None keeps the current choice).
    """
    global _current_theme, _theme_choice, _use_system_accent, _applying
    app = app or QApplication.instance()
    if use_system_accent is not None:
        _use_system_accent = bool(use_system_accent)
    _resolved.clear()
    # Unknown names include "native", a choice that older versions offered.
    _theme_choice = theme if theme in THEMES else DEFAULT_THEME

    _applying = True
    try:
        # Also colours the window title bars. Unknown = follow Windows.
        app.styleHints().setColorScheme({
            "light": Qt.ColorScheme.Light, "dark": Qt.ColorScheme.Dark,
        }.get(_theme_choice, Qt.ColorScheme.Unknown))
        _current_theme = _windows_theme(app) if _theme_choice == "system" else _theme_choice

        c = colors()
        app.setStyle("Fusion")
        app.setPalette(_build_palette(c))
        font = QFont("Segoe UI Variable Text")
        if not font.exactMatch():
            font = QFont("Segoe UI")
        font.setPointSizeF(9.5)
        app.setFont(font)
        app.setStyleSheet(_build_stylesheet(c, _write_icons(_current_theme, c)))
    finally:
        _applying = False
