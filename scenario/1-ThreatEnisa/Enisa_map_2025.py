import csv
import re
from pathlib import Path

import fitz
import argparse

PDF = Path("ENISA Threat Landscape 2025_v1.2.pdf")
OUTPUT = Path("enisa_attack_mapping_2025.csv")

# Human PDF pages containing the Enterprise ATT&CK appendix tables.
START_PAGE = 65
END_PAGE = 81

SECTION_HEADERS = {
    "MITRE ATT&CK Enterprise TTPs identified for loaders reportedly seen in the EU": "Loaders",
    "MITRE ATT&CK Enterprise TTPs identified for RATs reportedly seen in the EU": "RATs",
    "MITRE ATT&CK Enterprise TTPs identified for ransomware reportedly seen in the EU": "Ransomware",
}

STOP_HEADER = "MITRE ATT&CK Mobile TTPs identified for RATs reportedly seen in the EU"

TACTIC_RE = re.compile(r"^(TA(?:\d{4}|-OTHER)):\s*(.*)$")
TECHNIQUE_RE = re.compile(r"^(T\d{4}(?:\.\d{3})?):?\s*(.*)$")
MITIGATION_START_RE = re.compile(r"^M\d{4}:")
MITIGATION_ITEM_RE = re.compile(
    r"(M\d{4}):\s*(.*?)(?=,\s*M\d{4}:|$)"
)

TACTIC_ORDER = {
    "TA0043": 1,   # Reconnaissance
    "TA0042": 2,   # Resource Development
    "TA0001": 3,   # Initial Access
    "TA0002": 4,   # Execution
    "TA0003": 5,   # Persistence
    "TA0004": 6,   # Privilege Escalation
    "TA0005": 7,   # Defense Evasion
    "TA0006": 8,   # Credential Access
    "TA0007": 9,   # Discovery
    "TA0008": 10,  # Lateral Movement
    "TA0009": 11,  # Collection
    "TA0011": 12,  # Command and Control
    "TA0010": 13,  # Exfiltration
    "TA0040": 14,  # Impact
    "TA-OTHER": 99,
}

THREAT_ORDER = {"Loaders": 1, "RATs": 2, "Ransomware": 3}


def clean_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def is_noise(line: str) -> bool:
    return (
        line in {
            "Tactic", "Technique", "Mitigation", "APPENDIX",
            "TACTICS, TECHNIQUES & PROCEDURES (TTPS)"
        }
        or line == "12.1"
        or line == "12."
        or line == "ENISA THREAT LANDSCAPE 2025"
        or line.startswith("TLP:CLEAR")
        or line.isdigit()
    )


def normalize_wrapped_text(text: str) -> str:
    text = " ".join(text.split()).strip()
    # Repair words split by PDF line wrapping, e.g. "Web- Based".
    text = re.sub(r"(?<=\w)-\s+(?=\w)", "-", text)
    return text


def parse_mitigations(text: str) -> tuple[str, str, int, str]:
    text = normalize_wrapped_text(text)
    items = []
    for match in MITIGATION_ITEM_RE.finditer(text):
        mitigation_id = match.group(1)
        mitigation_name = normalize_wrapped_text(match.group(2)).strip(" ,")
        items.append((mitigation_id, mitigation_name))

    # Preserve order while removing duplicate mitigation IDs in the same row.
    unique = {}
    for mitigation_id, mitigation_name in items:
        unique.setdefault(mitigation_id, mitigation_name)

    mitigation_ids = ";".join(unique.keys())
    mitigation_names = ";".join(unique.values())
    mitigation_text = "; ".join(
        f"{mid}: {name}" if name else mid for mid, name in unique.items()
    )
    return mitigation_ids, mitigation_names, len(unique), mitigation_text


def parse_pdf(pdf_path: Path) -> list[dict]:
    doc = fitz.open(pdf_path)
    rows: list[dict] = []

    current_threat = None
    current_tactic_id = None
    current_tactic_name = None
    pending_row = None
    stop = False
    in_mitigation = False

    def flush_pending() -> None:
        nonlocal pending_row, in_mitigation
        if pending_row is not None:
            pending_row["technique_name"] = normalize_wrapped_text(
                pending_row["technique_name"]
            )
            (
                pending_row["mitigation_ids"],
                pending_row["mitigation_names"],
                pending_row["mitigation_count"],
                pending_row["mitigations"],
            ) = parse_mitigations(pending_row.pop("_mitigation_raw", ""))
            rows.append(pending_row)
            pending_row = None
            in_mitigation = False

    for page_num in range(START_PAGE - 1, END_PAGE):
        lines = clean_lines(doc[page_num].get_text("text") or "")

        for line in lines:
            if line == STOP_HEADER:
                flush_pending()
                stop = True
                break

            if line in SECTION_HEADERS:
                flush_pending()
                current_threat = SECTION_HEADERS[line]
                current_tactic_id = None
                current_tactic_name = None
                continue

            # Mitigation text may continue at the beginning of the next page.
            if pending_row is not None and in_mitigation:
                if not TACTIC_RE.match(line) and not TECHNIQUE_RE.match(line):
                    if not is_noise(line):
                        pending_row["_mitigation_raw"] += " " + line
                    continue

            if current_threat is None or is_noise(line):
                continue

            tactic_match = TACTIC_RE.match(line)
            if tactic_match:
                flush_pending()
                current_tactic_id = tactic_match.group(1)
                current_tactic_name = tactic_match.group(2).strip()
                continue

            technique_match = TECHNIQUE_RE.match(line)
            if technique_match:
                flush_pending()
                pending_row = {
                    "threat": current_threat,
                    "tactic_id": current_tactic_id,
                    "tactic_name": current_tactic_name,
                    "technique_id": technique_match.group(1),
                    "technique_name": technique_match.group(2).strip(),
                    "mitigation_ids": "",
                    "mitigation_names": "",
                    "mitigation_count": 0,
                    "mitigations": "",
                    "_mitigation_raw": "",
                    "page": page_num + 1,
                    "source": "ENISA Threat Landscape 2025",
                }
                continue

            if pending_row is not None:
                if MITIGATION_START_RE.match(line):
                    in_mitigation = True
                    pending_row["_mitigation_raw"] += " " + line
                elif in_mitigation:
                    pending_row["_mitigation_raw"] += " " + line
                else:
                    pending_row["technique_name"] += " " + line

        if stop:
            break

    flush_pending()
    doc.close()

    # Remove exact duplicates while preserving the first occurrence.
    unique = {}
    for row in rows:
        key = (
            row["threat"], row["tactic_id"], row["technique_id"],
            row["technique_name"], row["page"]
        )
        unique.setdefault(key, row)

    rows = list(unique.values())
    rows.sort(key=lambda r: (
        THREAT_ORDER.get(r["threat"], 99),
        TACTIC_ORDER.get(r["tactic_id"], 98),
        r["technique_id"],
        r["page"],
    ))

    for index, row in enumerate(rows, start=1):
        row["order"] = index

    return rows


def write_csv(rows: list[dict], output_path: Path) -> None:
    fieldnames = [
        "order", "threat", "tactic_id", "tactic_name",
        "technique_id", "technique_name",
        "mitigation_ids", "mitigation_names", "mitigation_count", "mitigations",
        "page", "source"
    ]
    with output_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--pdf", default=PDF, help="Path to the ENISA 2024 PDF")
    parser.add_argument("--output", default=OUTPUT, help="Output CSV path")
    args = parser.parse_args()
    
    rows = parse_pdf(args.pdf)
    write_csv(rows, Path(args.output))

    counts = {}
    for row in rows:
        counts[row["threat"]] = counts.get(row["threat"], 0) + 1

    print(f"Created: {OUTPUT}")
    print(f"Total mappings: {len(rows)}")
    for threat in ("Loaders", "RATs", "Ransomware"):
        print(f"  {threat}: {counts.get(threat, 0)}")

    with_mitigations = sum(bool(r["mitigation_ids"]) for r in rows)
    total_links = sum(r["mitigation_count"] for r in rows)
    print(f"Techniques with mitigations: {with_mitigations}")
    print(f"Total technique-mitigation links: {total_links}")

    empty_names = [r for r in rows if not r["technique_name"]]
    print(f"Techniques without a printed name in the source: {len(empty_names)}")
    if empty_names:
        print("  " + ", ".join(r["technique_id"] for r in empty_names))
