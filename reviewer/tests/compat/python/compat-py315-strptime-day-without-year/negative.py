from datetime import datetime


def birthday(s):
    return datetime.strptime(s, "%Y-%m-%d")
