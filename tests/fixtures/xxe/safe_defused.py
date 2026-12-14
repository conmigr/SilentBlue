from defusedxml import ElementTree as etree

def load(data):
    return etree.fromstring(data)
