from datetime import datetime


def birthday(s):
    # ruleid: compat-py315-strptime-day-without-year
    return datetime.strptime(s, "%m-%d")
