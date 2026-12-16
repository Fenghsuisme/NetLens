import socket
import ssl

def connect(host):
    s = socket.create_connection((host, 443))
    # ruleid: compat-py312-ssl-wrap-socket
    return ssl.wrap_socket(s)
