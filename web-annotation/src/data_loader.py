"""Read originals without modification; validate joins and whitelist visible fields."""
import csv
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AUDIT = ROOT / "scenario/output/analysis_results/attack_nice_manual_audit"
DEFAULT_NICE = ROOT / "data/v2-2-0_nf_components.json"
DEFAULT_ATTACK = ROOT / "scenario/data/enterprise-attack.json"
PUBLIC_FIELDS = ("pair_id", "attack_id", "attack_name", "attack_description", "attack_tactics",
                 "nice_task_id", "nice_task_description")
ALIASES = {
    # case_id identifies a technique case (10 rows each), not a unique pair.
    "pair_id": ("pair_id",), "attack_id": ("attack_id", "technique_id"),
    "attack_name": ("attack_name", "technique_name"),
    "attack_description": ("attack_description", "technique_description"),
    "attack_tactics": ("attack_tactics", "tactic", "tactics"),
    "nice_task_id": ("nice_task_id", "task_id"),
    "nice_task_description": ("nice_task_description", "task_description"),
    "prelabel": ("prelabel", "codex_label", "ai_label"),
    "candidate_rank": ("candidate_rank", "attack_bert_rank", "rank"),
    "similarity": ("similarity", "attack_bert_score", "similarity_score"),
    "model_disagreement": ("model_disagreement", "agent_disagreement", "disagreement"),
}
PRELABELS = {"RELEVANT": "AI_RELEVANT", "UNCERTAIN": "AI_UNCERTAIN", "NOT_RELEVANT": "AI_NOT_RELEVANT",
             "AI_RELEVANT": "AI_RELEVANT", "AI_UNCERTAIN": "AI_UNCERTAIN", "AI_NOT_RELEVANT": "AI_NOT_RELEVANT"}


def field(row, name):
    return next((row[k].strip() for k in ALIASES.get(name, (name,)) if row.get(k, "").strip()), "")


def boolean(value):
    if str(value).lower() in ("true", "1", "yes"):
        return True
    if str(value).lower() in ("false", "0", "no", "", "none"):
        return False
    raise ValueError("Invalid boolean in source data.")


def number(value):
    if not value:
        return None
    value = float(value)
    if not math.isfinite(value):
        raise ValueError("Non-finite source score.")
    return value


def read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def public_pair(pair):
    return {key: pair.get(key, "") for key in PUBLIC_FIELDS}


def load_dataset(audit_dir=DEFAULT_AUDIT, nice_path=DEFAULT_NICE, attack_path=DEFAULT_ATTACK, threshold=0.25):
    audit_dir, nice_path, attack_path = Path(audit_dir), Path(nice_path), Path(attack_path)
    candidates = audit_dir / "attack_nice_candidates.csv"
    if not candidates.exists():
        candidates = audit_dir / "attack_nice_blinded.csv"
    paths = [candidates, nice_path, attack_path]
    rows = read_csv(candidates)
    pre_path = audit_dir / "attack_nice_codex_prelabels.csv"
    pre = {}
    if pre_path.exists():
        paths.append(pre_path)
        for row in read_csv(pre_path):
            key = (field(row, "attack_id"), field(row, "nice_task_id"))
            if key in pre:
                raise ValueError("Duplicate pair in prelabel source.")
            pre[key] = row
    nice_doc = json.loads(nice_path.read_text())
    tasks = {e["element_identifier"]: e["text"] for e in nice_doc["elements"] if e["element_type"] == "task"}
    attack = {}
    for obj in json.loads(attack_path.read_text())["objects"]:
        if obj.get("type") == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    attack[ref["external_id"]] = obj
    pairs, seen_ids, seen_keys = [], set(), set()
    for row in rows:
        key = (field(row, "attack_id"), field(row, "nice_task_id"))
        if key in seen_keys:
            raise ValueError("Duplicate technique–Task pair in candidates.")
        seen_keys.add(key)
        metadata = dict(row)
        metadata.update({k: v for k, v in pre.get(key, {}).items() if v.strip()})
        pair = {name: field(row, name) for name in PUBLIC_FIELDS}
        if not pair["pair_id"]:
            pair["pair_id"] = "pair-" + hashlib.sha256("|".join(key).encode()).hexdigest()[:20]
        if pair["pair_id"] in seen_ids:
            raise ValueError("Duplicate pair identifier.")
        seen_ids.add(pair["pair_id"])
        if key[0] not in attack or key[1] not in tasks:
            raise ValueError("Candidate is absent from the official source snapshots.")
        # The existing CSV descriptions have been normalized; display official STIX
        # wording instead, and fingerprint the STIX snapshot with the study dataset.
        obj = attack[key[0]]
        pair.update(attack_name=obj["name"], attack_description=obj["description"],
                    nice_task_description=tasks[key[1]])
        if not pair["attack_tactics"]:
            pair["attack_tactics"] = "; ".join(p["phase_name"].replace("-", " ").title()
                                                for p in obj.get("kill_chain_phases", []))
        raw_label = field(metadata, "prelabel")
        if raw_label and raw_label not in PRELABELS:
            raise ValueError("Unknown automatic label; update the explicit mapping.")
        rank = number(field(metadata, "candidate_rank"))
        if rank is not None and (rank < 1 or not rank.is_integer()):
            raise ValueError("Candidate rank must be a positive integer.")
        score = number(field(metadata, "similarity"))
        control = boolean(metadata.get("is_control", ""))
        control_label = metadata.get("control_label") or None
        if control and control_label not in ("DIRECTLY_RELEVANT", "CONTEXT_DEPENDENT", "NOT_RELEVANT"):
            raise ValueError("A control pair requires a valid control label.")
        pair.update(prelabel=PRELABELS.get(raw_label, "AI_UNCERTAIN"), candidate_rank=int(rank) if rank else None,
                    similarity=score, threshold_distance=abs(score-threshold) if score is not None and threshold is not None else None,
                    model_disagreement=boolean(field(metadata, "model_disagreement")),
                    is_control=control, control_label=control_label if control else None)
        pairs.append(pair)
    if not pairs:
        raise ValueError("The candidate dataset is empty.")
    if set(pre) - seen_keys:
        raise ValueError("Prelabels contain pairs absent from candidates.")
    source_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    canonical = json.dumps({"sources": source_hashes, "threshold": threshold, "loader_version": 1}, sort_keys=True)
    dataset_hash = hashlib.sha256(canonical.encode()).hexdigest()
    return {"pairs": pairs, "tasks": dict(sorted(tasks.items())), "dataset_hash": dataset_hash,
            "manifest": {"dataset_hash": dataset_hash, "source_sha256": source_hashes,
                         "nice_version": nice_doc["documents"][0]["version"],
                         "similarity_threshold": threshold, "loader_version": 1,
                         "attack_release": "Unspecified in source; identified by STIX SHA-256"}}
