import csv, json
from pathlib import Path
from .models import AuditResult

def export_json(result: AuditResult, path: str):
    Path(path).write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

def export_csv(result: AuditResult, path: str):
    fields = ["endpoint", "computer_name", "status", "identity_type", "name", "sid", "domain", "last_logon", "path"]
    with Path(path).open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for item in result.users + result.groups + result.unresolved:
            writer.writerow({"endpoint": result.endpoint, "computer_name": result.computer_name or "", "status": result.status,
                "identity_type": item.identity_type, "name": item.name, "sid": item.sid, "domain": item.domain or "",
                "last_logon": item.last_logon or "No disponible", "path": " -> ".join(item.path)})
