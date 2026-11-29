"""Extract ENISA 2024 threat-to-ATT&CK mappings.

ENISA 2024 reports a set of techniques and a set of mitigations inside
an ATT&CK tactic block. It does not expose one-to-one Technique ->
Mitigation relations. Consequently, this script stores mitigations in
columns named ``tactic_mitigation_*`` and repeats that tactic-level set
for each technique row belonging to the same block.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import fitz
import pandas as pd

DEFAULT_PDF = "ENISA Threat Landscape 2024_0.pdf"
DEFAULT_OUTPUT = "enisa_attack_mapping_2024.csv"
START_PAGE = 102
END_PAGE = 109

THREAT_ALIASES = {
    "RANSOMWARE": "Ransomware",
    "MALWARE": "Malware",
    "MALWARE PEGASUS FOR ANDROID": "Malware",
    "MALWARE (PEGASUS FOR ANDROID)": "Malware",
    "SOCIAL ENGINEERING": "Social Engineering",
    "THREATS AGAINST DATA": "Threats Against Data",
    "DATA EXFILTRATION": "Data Exfiltration",
    "THREATS AGAINST AVAILABILITY DDOS": "Threats Against Availability (DDoS)",
    "THREATS AGAINST AVAILABILITY (DDOS)": "Threats Against Availability (DDoS)",
    "THREATS AGAINST AVAILABILITY INTERNET THREATS": "Threats Against Availability - Internet Threats",
    "THREATS AGAINST AVAILABILITY- INTERNET THREATS": "Threats Against Availability - Internet Threats",
    "INFORMATION MANIPULATION AND INTERFERENCE": "Information Manipulation and Interference",
    "SUPPLY CHAIN ATTACKS": "Supply Chain Attacks",
}

TACTIC_RE = re.compile(r"\b(TA\d{4}):\s*")
TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?):\s*")
MITIGATION_RE = re.compile(r"\b(M\d{4}):\s*")

TACTIC_NAMES = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development",
    "TA0001": "Initial Access", "TA0002": "Execution",
    "TA0003": "Persistence", "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion", "TA0006": "Credential Access",
    "TA0007": "Discovery", "TA0008": "Lateral Movement",
    "TA0009": "Collection", "TA0011": "Command and Control",
    "TA0010": "Exfiltration", "TA0040": "Impact",
    "TA0035": "Collection", "TA0028": "Persistence",
    "TA0029": "Privilege Escalation", "TA0037": "Command and Control",
    "TA0032": "Discovery",
}

TECHNIQUE_NAME_FIXES = {
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1011": "Exfiltration Over Other Network Medium",
    "T1047": "Windows Management Instrumentation",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1636.001": "Protected User Data: Calendar Entries",
    "T1636.002": "Protected User Data: Call Log",
    "T1636.003": "Protected User Data: Contact List",
    "T1422": "System Network Configuration Discovery",
    "T1624.001": "Event Triggered Execution: Broadcast Receivers",
    "T1645": "Compromise Client Software Binary",
    "T1554": "Compromise Client Software Binary",
}

THREAT_ORDER = [
    "Ransomware", "Malware", "Social Engineering", "Data Exfiltration",
    "Threats Against Availability (DDoS)",
    "Threats Against Availability - Internet Threats",
    "Information Manipulation and Interference", "Supply Chain Attacks",
]

TACTIC_ORDER = [
    "TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004",
    "TA0005", "TA0006", "TA0007", "TA0008", "TA0009", "TA0011",
    "TA0010", "TA0040", "TA0035", "TA0028", "TA0029", "TA0032",
    "TA0037",
]


def normalize_text(text: str) -> str:
    text = " ".join(str(text).split()).strip()
    return re.sub(r"(?<=\w)-\s+(?=\w)", "-", text)


def norm_header(text: str) -> str:
    text = text.upper().replace("–", "-").replace("—", "-")
    text = re.sub(r"[^\w\s\-()]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def detect_threat(lines: list[str], index: int) -> str | None:
    for window in (1, 2, 3):
        if index + window > len(lines):
            continue
        candidate = norm_header(" ".join(lines[index:index + window]))
        candidate_clean = candidate.replace("(", "").replace(")", "")
        for alias, canonical in THREAT_ALIASES.items():
            alias_norm = norm_header(alias)
            alias_clean = alias_norm.replace("(", "").replace(")", "")
            if candidate == alias_norm or candidate_clean == alias_clean:
                return canonical
    return None


def extract_pairs(text: str, regex: re.Pattern[str]) -> list[tuple[str, str]]:
    matches = list(regex.finditer(text))
    result: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        result.append((match.group(1), normalize_text(text[match.end():end].strip(" ;,."))))
    return result


def unique_items(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    unique: dict[str, str] = {}
    for item_id, name in items:
        name = normalize_text(name)
        if item_id not in unique or (not unique[item_id] and name):
            unique[item_id] = name
    return list(unique.items())


def is_noise(line: str) -> bool:
    normalized = normalize_text(line)
    upper = normalized.upper()
    return (
        upper in {"TACTIC", "TECHNIQUE", "MITIGATION", "APPENDIX", "ENISA THREAT LANDSCAPE 2024"}
        or upper.startswith("SEPTEMBER 2024")
        or upper.startswith("TLP:")
        or upper.isdigit()
        or bool(re.match(r"^\d{3}\s+HTTPS?://", upper))
        or upper.startswith("HTTPS?://")
    )


def extract_mapping(pdf_path: Path) -> pd.DataFrame:
    doc = fitz.open(pdf_path)
    rows: list[dict] = []

    current_threat: str | None = None
    block: dict | None = None
    mode: str | None = None

    def flush_block() -> None:
        nonlocal block, mode
        if not block:
            return

        techniques = unique_items(extract_pairs(block["technique_text"], TECHNIQUE_RE))
        mitigations = unique_items(extract_pairs(block["mitigation_text"], MITIGATION_RE))

        mitigation_ids = ";".join(mid for mid, _ in mitigations)
        mitigation_names = ";".join(name for _, name in mitigations)
        mitigation_text = "; ".join(
            f"{mid}: {name}" if name else mid for mid, name in mitigations
        )

        tactic_id = block["tactic_id"]
        tactic_name = TACTIC_NAMES.get(tactic_id, normalize_text(block["tactic_name"]))

        for technique_id, technique_name in techniques:
            rows.append({
                "threat": block["threat"],
                "tactic_id": tactic_id,
                "tactic_name": tactic_name,
                "technique_id": technique_id,
                "technique_name": TECHNIQUE_NAME_FIXES.get(
                    technique_id, normalize_text(technique_name)
                ),
                "mitigation_scope": "tactic",
                "tactic_mitigation_ids": mitigation_ids,
                "tactic_mitigation_names": mitigation_names,
                "tactic_mitigation_count": len(mitigations),
                "tactic_mitigations": mitigation_text,
                "page": block["page"],
                "source": "ENISA Threat Landscape 2024",
            })

        block = None
        mode = None

    for page_num in range(START_PAGE - 1, END_PAGE):
        lines = [
            line.strip()
            for line in (doc[page_num].get_text("text") or "").splitlines()
            if line.strip()
        ]

        for index, line in enumerate(lines):
            detected = detect_threat(lines, index)
            if detected:
                flush_block()
                current_threat = detected
                continue

            if is_noise(line):
                continue

            tactic_match = TACTIC_RE.search(line)
            if tactic_match:
                flush_block()
                tactic_id = tactic_match.group(1)
                block = {
                    "threat": current_threat,
                    "tactic_id": tactic_id,
                    "tactic_name": line[tactic_match.end():],
                    "technique_text": "",
                    "mitigation_text": "",
                    "page": page_num + 1,
                }
                mode = "tactic"

                technique_match = TECHNIQUE_RE.search(line)
                mitigation_match = MITIGATION_RE.search(line)
                if technique_match:
                    block["technique_text"] += " " + line[technique_match.start():]
                    mode = "technique"
                elif mitigation_match:
                    block["mitigation_text"] += " " + line[mitigation_match.start():]
                    mode = "mitigation"
                continue

            if not block:
                continue

            if TECHNIQUE_RE.search(line):
                block["technique_text"] += " " + line
                mode = "technique"
            elif MITIGATION_RE.search(line):
                block["mitigation_text"] += " " + line
                mode = "mitigation"
            elif mode == "tactic":
                block["tactic_name"] += " " + line
            elif mode == "technique":
                block["technique_text"] += " " + line
            elif mode == "mitigation":
                # Wrapped mitigation names continue on subsequent lines.
                # Ignore prose and references that clearly leave the table.
                if not re.match(r"^\d{3}\b", line) and not line.startswith("http"):
                    block["mitigation_text"] += " " + line

    flush_block()
    doc.close()

    df = pd.DataFrame(rows)
    if df.empty:
        raise RuntimeError("No mappings were extracted. Check the PDF and page range.")

    # PDF reading order places the final Enterprise ransomware blocks after the
    # Pegasus heading. Restore their correct threat label.
    ransomware_fix = (
        (df["page"] == 104)
        & df["tactic_id"].isin(["TA0011", "TA0010", "TA0040"])
        & df["technique_id"].isin([
            "T1568", "T1095", "T1071", "T1072", "T1090", "T1102",
            "T1041", "T1485", "T1499", "T1489",
        ])
    )
    df.loc[ransomware_fix, "threat"] = "Ransomware"

    # The report introduces the section as "Threats Against Data", but the
    # actual table is specifically labelled "Data Exfiltration".
    df.loc[df["threat"] == "Threats Against Data", "threat"] = "Data Exfiltration"

    df = df.drop_duplicates(
        subset=["threat", "tactic_id", "technique_id", "page"]
    )
    df["threat"] = pd.Categorical(df["threat"], THREAT_ORDER, ordered=True)
    df["tactic_id"] = pd.Categorical(df["tactic_id"], TACTIC_ORDER, ordered=True)
    df = df.sort_values(["threat", "tactic_id", "technique_id"]).reset_index(drop=True)
    df.insert(0, "order", range(1, len(df) + 1))
    return df


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pdf", default=DEFAULT_PDF, help="Path to the ENISA 2024 PDF")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output CSV path")
    args = parser.parse_args()

    df = extract_mapping(Path(args.pdf))
    df.to_csv(args.output, index=False, encoding="utf-8-sig")

    unique_tactic_links = (
        df[["threat", "tactic_id", "tactic_mitigation_ids"]]
        .drop_duplicates()
        .assign(_count=lambda x: x["tactic_mitigation_ids"].fillna("").apply(
            lambda value: len([item for item in value.split(";") if item])
        ))["_count"]
        .sum()
    )

    print(df["threat"].value_counts(dropna=False))
    print("Rows:", len(df))
    print("Unique techniques:", df["technique_id"].nunique())
    print("Technique rows carrying tactic-level mitigations:", int((df["tactic_mitigation_count"] > 0).sum()))
    print("Unique threat-tactic-mitigation links:", int(unique_tactic_links))
    print("Created:", args.output)


if __name__ == "__main__":
    main()
