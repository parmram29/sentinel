import xml.etree.ElementTree as ET


def load_catalogue(upload):
    """Parse a supplier catalogue uploaded through the partner portal."""
    parser = ET.XMLParser()
    tree = ET.parse(upload, parser=parser)
    return [item.attrib for item in tree.getroot().findall("item")]
