import http.server


def serve():
    # ruleid: compat-py315-http-server-cgi
    handler = http.server.CGIHTTPRequestHandler
    http.server.HTTPServer(("", 8000), handler).serve_forever()
