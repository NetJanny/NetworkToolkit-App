"""Small helpers for XML received from the network."""

from xml.etree import ElementTree


def parse_xml(data):
    """Root element, or None. Anything with a DTD is refused (entity-expansion attacks)."""
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return None
    try:
        return ElementTree.fromstring(data.strip(b"\x00\r\n\t "))
    except (ElementTree.ParseError, ValueError, LookupError):
        return None


def local_name(element):
    return element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else ""


def texts(root):
    """{tag name without namespace: text}, keeping the first of any repeated tag."""
    found = {}
    for element in root.iter():
        if element.text and element.text.strip():
            found.setdefault(local_name(element), element.text.strip())
    return found
