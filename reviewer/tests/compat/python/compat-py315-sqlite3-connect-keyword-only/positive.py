import sqlite3


def open_db(path):
    # ruleid: compat-py315-sqlite3-connect-keyword-only
    return sqlite3.connect(path, 10.0)
