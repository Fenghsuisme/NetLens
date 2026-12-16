import sqlite3


def open_db(path):
    return sqlite3.connect(path, timeout=10.0)
