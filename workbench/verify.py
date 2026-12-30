import json
import os
from datetime import datetime, timezone


def _log_path():
    return os.getenv("SECFLOW_LOG", "findings_log.jsonl")


def record(result_id, proposal, decision, note=""):
    entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "result_id": result_id,
        "decision": decision,
        "note": note,
        "proposal": proposal,
    }
    with open(_log_path(), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def entries(path=None):
    path = path or _log_path()
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def accepted_findings(path=None):
    return [row for row in entries(path) if row.get("decision") == "accept"]
