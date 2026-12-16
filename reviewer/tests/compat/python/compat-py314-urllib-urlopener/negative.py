import urllib.request

def get(u):
    return urllib.request.urlopen(u).read()
