import sqlite3

def info():
    return sqlite3.sqlite_version, sqlite3.sqlite_version_info
