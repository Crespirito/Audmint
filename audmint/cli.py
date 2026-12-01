from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path

from .windows.native import WindowsNativeCollector
from .export import export_csv, export_json


def main():
    parser = argparse.ArgumentParser(
        prog="audmint",
        description="Audmint - auditoría remota de Administrators mediante APIs nativas de Windows",
    )
    parser.add_argument("target", help="Nombre DNS o IP del equipo Windows")
    parser.add_argument("-u", "--username", required=True, help="Usuario de consulta")
    parser.add_argument("-d", "--domain", default="", help="Dominio/autoridad (vacío para cuenta local del equipo remoto)")
    parser.add_argument("--json", dest="json_path", default="audmint_result.json")
    parser.add_argument("--csv", dest="csv_path", default="audmint_result.csv")
    args = parser.parse_args()

    password = getpass.getpass("Contraseña (no se almacena): ")
    result = WindowsNativeCollector(args.target, args.username, password, args.domain).collect()
    export_json(result, args.json_path)
    export_csv(result, args.csv_path)
    print(json.dumps({
        "equipo": result.endpoint,
        "estado": result.status,
        "usuarios": len(result.users),
        "grupos": len(result.groups),
        "sin_resolver": len(result.unresolved),
        "metodo": result.transport_used,
        "json": str(Path(args.json_path).resolve()),
        "csv": str(Path(args.csv_path).resolve()),
        "limitaciones": result.limitations,
        "errores": result.errors,
    }, ensure_ascii=False, indent=2))
    return 0 if result.status == "complete" else 2 if result.status == "partial" else 1


if __name__ == "__main__":
    raise SystemExit(main())
