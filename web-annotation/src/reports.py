"""Restricted research exports and privacy-preserving public release artifacts."""
from collections import Counter, defaultdict
import csv
import io
import json
import zipfile
from .consensus import summarize, agreement


def reports(snapshot, group="all"):
    annotations = [a for a in snapshot["annotations"] if group == "all" or a["contributor_group"] == group]
    grouped = defaultdict(list)
    for a in annotations:
        grouped[a["pair_id"]].append(a["human_label"])
    consensus = []
    coverage = {g: {"pairs": 0, "responses": 0, "complete": 0} for g in ("AI_UNCERTAIN", "AI_RELEVANT", "AI_NOT_RELEVANT")}
    histogram = {str(n): 0 for n in range(6)}
    for pair in snapshot["pairs"]:
        state = summarize(grouped[pair["pair_id"]])
        row = {"pair_id": pair["pair_id"], "attack_id": pair["attack_id"], "nice_task_id": pair["nice_task_id"],
               "dataset_hash": pair["dataset_hash"], "contributor_group": group, "is_control": pair["is_control"], **state}
        consensus.append(row)
        bucket = coverage[pair["prelabel"]]
        bucket["pairs"] += 1
        bucket["responses"] += len(grouped[pair["pair_id"]])
        bucket["complete"] += state["complete"]
        histogram[str(min(state["valid_count"], 5))] += 1
    alternatives = [a for a in annotations if a.get("alternative_task_id") or a.get("no_alternative_known")]
    # Controls are reported separately and excluded from the headline agreement statistic.
    controls = {p["pair_id"]: p.get("control_label") for p in snapshot["pairs"] if p["is_control"]}
    control_votes = [a for a in annotations if a["pair_id"] in controls and a["human_label"] != "UNABLE_TO_ASSESS"]
    control_accuracy = (sum(a["human_label"] == controls[a["pair_id"]] for a in control_votes) / len(control_votes)
                        if control_votes else None)
    done = sum(c["complete"] for c in consensus)
    contributors = [c for c in snapshot["contributors"] if group == "all" or c["contributor_group"] == group]
    return {"raw_annotations": annotations, "consensus": consensus,
            "pending_pairs": [c for c in consensus if not c["complete"]], "alternative_suggestions": alternatives,
            "summary": {"responses": len(annotations), "participants": len(contributors),
                        "labels": dict(Counter(a["human_label"] for a in annotations)), "coverage": coverage,
                        "valid_count_histogram": histogram, "disagreement_pairs": sum(c["disagreement"] for c in consensus),
                        "complete_pairs": done, "total_pairs": len(consensus),
                        "progress": done / len(consensus) if consensus else 0,
                        "control_accuracy": control_accuracy,
                        **agreement([v for k, v in grouped.items() if k not in controls])}}


def csv_bytes(rows):
    if not rows:
        return b""
    fields = list(dict.fromkeys(key for row in rows for key in row))
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        # Spreadsheet-safe downloads; canonical JSONL in public releases stays exact.
        writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v
                         for k, v in row.items()})
    return stream.getvalue().encode("utf-8")


def private_archive(report):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("raw_annotations", "consensus", "pending_pairs", "alternative_suggestions"):
            archive.writestr(name + ".csv", csv_bytes(report[name]))
        archive.writestr("summary.json", json.dumps(report["summary"], indent=2))
    return stream.getvalue()


def public_release(snapshot):
    """Explicit allowlist: no participant IDs, profiles, comments or exact timestamps."""
    result = {}
    for group in ("community", "verified"):
        report = reports(snapshot, group)
        result[f"{group}_consensus.jsonl"] = "".join(json.dumps(c) + "\n" for c in report["consensus"] if not c["is_control"])
        pair_controls = {p["pair_id"] for p in snapshot["pairs"] if p["is_control"]}
        counts = Counter((a["pair_id"], a["dataset_hash"], a["human_label"], a["confidence"])
                         for a in report["raw_annotations"] if a["pair_id"] not in pair_controls)
        result[f"{group}_vote_counts.jsonl"] = "".join(json.dumps({"pair_id": p, "dataset_hash": d,
            "human_label": label, "confidence": confidence, "count": n, "contributor_group": group}) + "\n"
            for (p, d, label, confidence), n in sorted(counts.items()))
    result["provenance.json"] = json.dumps(snapshot.get("datasets", []), indent=2)
    return result
