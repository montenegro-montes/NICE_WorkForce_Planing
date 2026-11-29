"""Operator-only commands. No command publishes data or creates external resources."""
import argparse
import getpass
import json
import os
from pathlib import Path
import sys
import tomllib

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
from src.data_loader import load_dataset
from src.security import password_hash, identity
from src.database import admin_snapshot, api_headers, DatabaseError
from src.reports import reports, private_archive, public_release


def config():
    candidates = [Path.cwd() / ".streamlit/secrets.toml", WEB / ".streamlit/secrets.toml"]
    values = {}
    for p in candidates:
        if p.exists():
            values.update(tomllib.loads(p.read_text()))
    values.update(os.environ)
    return values


def rpc(cfg, name, body):
    import httpx
    if not cfg["SUPABASE_URL"].startswith("https://"):
        raise DatabaseError("Supabase requires an HTTPS URL.")
    try:
        response = httpx.post(cfg["SUPABASE_URL"].rstrip("/") + "/rest/v1/rpc/" + name,
            headers=api_headers(cfg["SUPABASE_SECRET_KEY"]), json=body, timeout=120)
        response.raise_for_status()
        if response.status_code == 204:
            return None
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise DatabaseError("Administrative operation failed. Check the migration and configuration in the operator console.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inspect", "password-hash", "oidc-identifier", "seed", "export-private", "prepare-release"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "password-hash":
        password = getpass.getpass("New administrator password: ")
        if len(password) < 14 or password != getpass.getpass("Confirm password: "):
            parser.error("Passwords must match and contain at least 14 characters.")
        print(password_hash(password))
        return
    if args.command == "inspect":
        data = load_dataset()
        from collections import Counter
        print(json.dumps({**data["manifest"], "pairs": len(data["pairs"]), "tasks": len(data["tasks"]),
                          "prelabels": dict(Counter(p["prelabel"] for p in data["pairs"]))}, indent=2))
        return
    cfg = config()
    if args.command == "oidc-identifier":
        if not cfg.get("ANONYMIZATION_SECRET"):
            parser.error("ANONYMIZATION_SECRET is required.")
        issuer = input("OIDC issuer: ")
        subject = getpass.getpass("OIDC subject (not stored): ")
        print(identity(cfg["ANONYMIZATION_SECRET"], issuer=issuer, subject=subject))
        return
    needed = ["SUPABASE_URL", "SUPABASE_SECRET_KEY"]
    if args.command == "seed":
        needed.append("ANONYMIZATION_SECRET")
    if any(not cfg.get(key) for key in needed):
        parser.error("Required operator secrets are missing: " + ", ".join(needed))
    if args.command == "seed":
        data = load_dataset()
        rpc(cfg, "configure_study", {"secret": cfg["ANONYMIZATION_SECRET"]})
        print(json.dumps(rpc(cfg, "bootstrap_study", {"payload": data})))
        return
    snapshot = admin_snapshot(cfg["SUPABASE_URL"], cfg["SUPABASE_SECRET_KEY"])
    output = args.output or WEB / ("exports" if args.command == "export-private" else "release")
    output.mkdir(parents=True, exist_ok=True)
    if args.command == "export-private":
        for group in ("all", "community", "verified"):
            target = output / f"private-{group}.zip"
            with target.open("wb") as handle:
                os.chmod(target, 0o600)
                handle.write(private_archive(reports(snapshot, group)))
        print("Private research archives written. Do not publish them.")
    else:
        # Refuse stale or unexpected files that might otherwise get uploaded with a release.
        if any(output.iterdir()):
            parser.error("Use an empty output directory for a public release.")
        for name, content in public_release(snapshot).items():
            (output / name).write_text(content, encoding="utf-8")
        (output / "README.md").write_text((WEB / "dataset_card/README.md").read_text(), encoding="utf-8")
        print("Aggregate release files prepared locally. Review provenance, licensing, and the dataset card before publishing.")


if __name__ == "__main__":
    try:
        main()
    except (DatabaseError, OSError, ValueError) as exc:
        print("Operation failed: " + str(exc) if isinstance(exc, DatabaseError) else "Operation failed. Check local input files and configuration.", file=sys.stderr)
        raise SystemExit(1)
