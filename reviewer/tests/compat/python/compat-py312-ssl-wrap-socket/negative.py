import socket
import ssl

def connect(host):
    ctx = ssl.create_default_context()
    s = socket.create_connection((host, 443))
    return ctx.wrap_socket(s, server_hostname=host)
