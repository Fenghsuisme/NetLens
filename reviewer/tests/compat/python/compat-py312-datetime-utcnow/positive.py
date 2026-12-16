from datetime import datetime

def stamp():
    # ruleid: compat-py312-datetime-utcnow
    return datetime.utcnow().isoformat()
