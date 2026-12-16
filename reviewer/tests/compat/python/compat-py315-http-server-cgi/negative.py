import http.server


def serve():
    handler = http.server.SimpleHTTPRequestHandler
    http.server.HTTPServer(("", 8000), handler).serve_forever()
