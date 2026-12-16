import urllib.request

def get(u):
    # ruleid: compat-py314-urllib-urlopener
    return urllib.request.FancyURLopener().open(u).read()
