from lxml import etree

def load(data):
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(data, parser=parser)
