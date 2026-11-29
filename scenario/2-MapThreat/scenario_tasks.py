import argparse
import json
import re
from pathlib import Path

import pandas as pd
from sentence_transformers import SentenceTransformer
from sentence_transformers.util import cos_sim
import numpy as np
from torch import Tensor

DATA_DIR = Path("../data")

NICE_JSON = DATA_DIR / "v2-2-0_nf_components.json"

TOP_K_TASKS = 10
MIN_SCORE = 0.25

# Default contribution of each MITRE information layer.
# Technique remains the main signal; tactic and mitigation add context.
DEFAULT_TECHNIQUE_WEIGHT = 0.70
DEFAULT_TACTIC_WEIGHT = 0.10
DEFAULT_MITIGATION_WEIGHT = 0.20

UNMAPPED_COLUMNS = [
    "scenario_id",
    "scenario_name",
    "attack_id",
    "attack_name",
    "tactic",
    "best_task_id",
    "best_task_description",
    "best_similarity_score",
    "minimum_required_score",
    "score_gap",
    "review_status",
    "embedding_model",
]

MODEL_REGISTRY = {
    "minilm": "sentence-transformers/all-MiniLM-L6-v2",
    "mpnet": "sentence-transformers/all-mpnet-base-v2",
    "attack-bert": "basel/ATTACK-BERT",
    "securebert2": "cisco-ai/SecureBERT2.0-biencoder",
    "cysecbert": "markusbayer/CySecBERT",
    "ctibert": "ibm-research/CTI-BERT",
    "secbert": "jackaduma/SecBERT",
}

# Cached revisions whose local weights reproduce sampled archived scores.
MODEL_REVISIONS = {
    "basel/ATTACK-BERT": "81e30f983a822c606825507b63ae318a6830a8a2",
    "sentence-transformers/all-MiniLM-L6-v2": "1110a243fdf4706b3f48f1d95db1a4f5529b4d41",
}


def _external_id(obj, source_name="mitre-attack"):
    for reference in obj.get("external_references", []):
        if reference.get("source_name") == source_name:
            return reference.get("external_id", "")
    return ""


def _is_active_mitre_object(obj):
    return not obj.get("revoked", False) and not obj.get(
        "x_mitre_deprecated", False
    )


def _strip_mitre_citations(text):
    """
    Remove ATT&CK citation markers and basic HTML tags before embedding.
    """
    text = "" if text is None else str(text)
    text = re.sub(r"\(Citation:[^)]+\)", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return " ".join(text.split())


def load_mitre_attack_json(json_file):
    """
    Load an Enterprise ATT&CK STIX bundle and build a technique index.

    For each technique, the index includes:
      - official name and description
      - tactics
      - platforms
      - official technique -> mitigation relationships
      - mitigation names, descriptions, and relationship descriptions
    """
    json_file = Path(json_file)

    with json_file.open("r", encoding="utf-8") as handle:
        bundle = json.load(handle)

    objects = bundle.get("objects", [])
    by_stix_id = {
        obj["id"]: obj
        for obj in objects
        if "id" in obj
    }

    collection = next(
        (
            obj for obj in objects
            if obj.get("type") == "x-mitre-collection"
            and obj.get("name") == "Enterprise ATT&CK"
        ),
        {},
    )

    tactic_names = {}
    for obj in objects:
        if (
            obj.get("type") == "x-mitre-tactic"
            and _is_active_mitre_object(obj)
        ):
            shortname = obj.get("x_mitre_shortname", "")
            if shortname:
                tactic_names[shortname] = obj.get("name", shortname)

    mitigations = {}
    for obj in objects:
        if (
            obj.get("type") == "course-of-action"
            and _is_active_mitre_object(obj)
        ):
            mitigation_id = _external_id(obj)
            mitigations[obj["id"]] = {
                "mitigation_id": mitigation_id,
                "mitigation_name": obj.get("name", ""),
                "mitigation_description": _strip_mitre_citations(
                    obj.get("description", "")
                ),
            }

    mitigation_links = {}
    for obj in objects:
        if (
            obj.get("type") == "relationship"
            and obj.get("relationship_type") == "mitigates"
            and _is_active_mitre_object(obj)
        ):
            source_ref = obj.get("source_ref", "")
            target_ref = obj.get("target_ref", "")
            mitigation = mitigations.get(source_ref)

            if not mitigation:
                continue

            link = dict(mitigation)
            link["relationship_description"] = _strip_mitre_citations(
                obj.get("description", "")
            )
            mitigation_links.setdefault(target_ref, []).append(link)

    technique_index = {}

    for obj in objects:
        if (
            obj.get("type") != "attack-pattern"
            or not _is_active_mitre_object(obj)
            or "enterprise-attack" not in obj.get("x_mitre_domains", [])
        ):
            continue

        technique_id = _external_id(obj)
        if not technique_id:
            continue

        tactic_shortnames = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]
        official_tactic_names = [
            tactic_names.get(shortname, shortname.replace("-", " ").title())
            for shortname in tactic_shortnames
            if shortname
        ]

        links = mitigation_links.get(obj["id"], [])
        links = sorted(
            links,
            key=lambda item: (
                item.get("mitigation_id", ""),
                item.get("mitigation_name", ""),
            ),
        )

        technique_index[technique_id] = {
            "mitre_stix_id": obj["id"],
            "attack_id": technique_id,
            "attack_name_official": obj.get("name", ""),
            "technique_description_official": _strip_mitre_citations(
                obj.get("description", "")
            ),
            "mitre_tactic_names": "; ".join(dict.fromkeys(
                official_tactic_names
            )),
            "mitre_tactic_shortnames": "; ".join(dict.fromkeys(
                tactic_shortnames
            )),
            "mitre_platforms": "; ".join(
                obj.get("x_mitre_platforms", [])
            ),
            "is_subtechnique": bool(
                obj.get("x_mitre_is_subtechnique", False)
            ),
            "technique_version": obj.get("x_mitre_version", ""),
            "technique_modified": obj.get("modified", ""),
            "official_mitigation_ids": ";".join(
                item["mitigation_id"]
                for item in links
                if item["mitigation_id"]
            ),
            "official_mitigation_names": "; ".join(
                item["mitigation_name"]
                for item in links
                if item["mitigation_name"]
            ),
            "official_mitigation_descriptions": " ".join(
                item["mitigation_description"]
                for item in links
                if item["mitigation_description"]
            ),
            "official_mitigation_relationship_descriptions": " ".join(
                item["relationship_description"]
                for item in links
                if item["relationship_description"]
            ),
            "official_mitigation_count": len(links),
            "source_attack_id": technique_id,
            "resolved_attack_id": technique_id,
            "resolution_status": "direct",
        }

    # Preserve ENISA identifiers that ATT&CK has revoked while resolving their
    # semantics through the official STIX revoked-by relationship.
    external_id_by_stix = {
        obj["id"]: _external_id(obj)
        for obj in objects
        if obj.get("id") and _external_id(obj)
    }
    revoked_by = {}
    for obj in objects:
        if (
            obj.get("type") == "relationship"
            and obj.get("relationship_type") == "revoked-by"
        ):
            source_id = external_id_by_stix.get(obj.get("source_ref"))
            target_id = external_id_by_stix.get(obj.get("target_ref"))
            if source_id and target_id:
                revoked_by[source_id] = target_id

    for source_id, first_target_id in revoked_by.items():
        target_id = first_target_id
        visited = {source_id}
        while target_id in revoked_by and target_id not in visited:
            visited.add(target_id)
            target_id = revoked_by[target_id]

        target = technique_index.get(target_id)
        if target is None:
            continue

        migrated = dict(target)
        migrated.update({
            "source_attack_id": source_id,
            "resolved_attack_id": target_id,
            "resolution_status": "migrated",
        })
        technique_index[source_id] = migrated

    metadata = {
        "collection_name": collection.get("name", ""),
        "collection_version": collection.get("x_mitre_version", ""),
        "collection_modified": collection.get("modified", ""),
        "technique_count": len(technique_index),
    }

    return technique_index, metadata


def enrich_with_mitre_attack(scenario_attack_df, mitre_json):
    """
    Enrich ENISA-selected techniques with official ATT&CK information.

    ENISA remains the source that selects Threat -> Technique.
    MITRE ATT&CK supplies the technique description and the exact
    Technique -> Mitigation relationships.
    """
    technique_index, metadata = load_mitre_attack_json(mitre_json)

    rows = []
    missing_ids = []

    for _, row in scenario_attack_df.iterrows():
        enriched = row.to_dict()
        attack_id = str(row.get("attack_id", "")).strip()
        mitre = technique_index.get(attack_id)

        if mitre is None:
            missing_ids.append(attack_id)
            enriched["mitre_json_match"] = False
            enriched["source_attack_id"] = attack_id
            enriched["resolved_attack_id"] = ""
            enriched["resolution_status"] = "unresolved"
            rows.append(enriched)
            continue

        enriched.update(mitre)
        # Keep attack_id as the original ENISA identifier for compatibility
        # and reproducibility; resolved_attack_id identifies the STIX object
        # used for semantic enrichment.
        enriched["attack_id"] = attack_id
        enriched["source_attack_id"] = attack_id
        enriched["mitre_json_match"] = True

        # Prefer the official ATT&CK name and description.
        if mitre.get("attack_name_official"):
            enriched["attack_name"] = mitre["attack_name_official"]

        enriched["technique_description"] = mitre.get(
            "technique_description_official", ""
        )

        # Exact official scope: Technique -> Mitigation.
        enriched["technique_mitigation_ids"] = mitre.get(
            "official_mitigation_ids", ""
        )
        enriched["technique_mitigation_names"] = mitre.get(
            "official_mitigation_names", ""
        )
        enriched["technique_mitigation_descriptions"] = mitre.get(
            "official_mitigation_descriptions", ""
        )
        enriched["technique_mitigation_relationship_descriptions"] = (
            mitre.get(
                "official_mitigation_relationship_descriptions", ""
            )
        )
        enriched["mitigation_scope"] = "technique"

        rows.append(enriched)

    result = pd.DataFrame(rows)

    print(
        "MITRE ATT&CK collection:",
        metadata.get("collection_name"),
        metadata.get("collection_version"),
    )
    print(
        "Techniques indexed from JSON:",
        metadata.get("technique_count"),
    )
    print(
        "ENISA techniques matched in JSON:",
        int(result["mitre_json_match"].sum()),
        "/",
        len(result),
    )

    missing_ids = sorted(set(item for item in missing_ids if item))
    if missing_ids:
        print(
            "Warning: ATT&CK IDs not found in the supplied JSON:",
            ", ".join(missing_ids),
        )

    return result, metadata


def _normalise_columns(df):
    df = df.copy()
    df.columns = (
        df.columns
        .str.strip()
        .str.lower()
        .str.replace(" ", "_", regex=False)
    )
    return df


def _first_existing_column(df, candidates, default=""):
    """Return the first available column from candidates."""
    for column in candidates:
        if column in df.columns:
            return df[column].fillna("").astype(str)
    return pd.Series([default] * len(df), index=df.index, dtype="object")


def load_scenario_attack(csv_file):
    """
    Load either the legacy scenario_attack CSV or the ENISA 2024/2025 CSV.

    Supported MITRE information:
      - tactic ID and name
      - technique ID, name and optional description
      - mitigation scope
      - technique-level mitigations (e.g. ENISA 2025)
      - tactic-level mitigations (e.g. ENISA 2024)
    """
    df = _normalise_columns(pd.read_csv(csv_file))

    if "scenario_id" not in df.columns:
        if "threat" in df.columns:
            df["scenario_id"] = (
                df["threat"]
                .astype("string")
                .str.upper()
                .str.replace(r"[^A-Z0-9]+", "_", regex=True)
                .str.strip("_")
                .fillna("")
            )
        else:
            df["scenario_id"] = "SCENARIO"

    if "scenario_name" not in df.columns:
        df["scenario_name"] = (
            df["threat"].astype(str)
            if "threat" in df.columns
            else df["scenario_id"].astype(str)
        )

    if "attack_id" not in df.columns:
        df["attack_id"] = _first_existing_column(
            df, ["technique_id", "mitre_technique_id"]
        )

    if "attack_name" not in df.columns:
        df["attack_name"] = _first_existing_column(
            df, ["technique_name", "mitre_technique_name"]
        )

    df["technique_description"] = _first_existing_column(
        df,
        [
            "technique_description",
            "attack_description",
            "description",
        ],
    )

    df["tactic_id"] = _first_existing_column(
        df, ["tactic_id", "mitre_tactic_id"]
    )

    df["tactic_name"] = _first_existing_column(
        df, ["tactic_name", "tactic", "mitre_tactic_name"]
    )

    # Keep the old output column for compatibility.
    df["tactic"] = df["tactic_name"]

    # ENISA 2025 may expose technique-level mitigation columns.
    df["technique_mitigation_ids"] = _first_existing_column(
        df,
        [
            "technique_mitigation_ids",
            "mitigation_ids",
        ],
    )
    df["technique_mitigation_names"] = _first_existing_column(
        df,
        [
            "technique_mitigation_names",
            "mitigation_names",
            "mitigations",
        ],
    )

    # ENISA 2024 exposes mitigations at tactic-block level.
    df["tactic_mitigation_ids"] = _first_existing_column(
        df, ["tactic_mitigation_ids"]
    )
    df["tactic_mitigation_names"] = _first_existing_column(
        df,
        [
            "tactic_mitigation_names",
            "tactic_mitigations",
        ],
    )

    if "mitigation_scope" not in df.columns:
        has_tactic = (
            df["tactic_mitigation_ids"].str.strip().ne("")
            | df["tactic_mitigation_names"].str.strip().ne("")
        )
        has_technique = (
            df["technique_mitigation_ids"].str.strip().ne("")
            | df["technique_mitigation_names"].str.strip().ne("")
        )
        df["mitigation_scope"] = ""
        df.loc[has_tactic, "mitigation_scope"] = "tactic"
        df.loc[has_technique, "mitigation_scope"] = "technique"

    required = {
        "scenario_id",
        "scenario_name",
        "attack_id",
        "attack_name",
    }
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns in {csv_file}: {missing}")

    empty_attack = (
        df["attack_id"].astype("string").fillna("").str.strip().eq("")
        | df["attack_name"].astype("string").fillna("").str.strip().eq("")
    )
    if empty_attack.any():
        print(
            f"Warning: excluding {int(empty_attack.sum())} rows "
            "without technique ID or technique name."
        )
        df = df.loc[~empty_attack].copy()

    dedup_columns = [
        "scenario_id",
        "scenario_name",
        "attack_id",
        "attack_name",
        "tactic_id",
        "tactic_name",
        "technique_description",
        "technique_mitigation_ids",
        "technique_mitigation_names",
        "tactic_mitigation_ids",
        "tactic_mitigation_names",
        "mitigation_scope",
    ]

    return (
        df.drop_duplicates(subset=dedup_columns)
        .reset_index(drop=True)
    )


def load_nice_json():
    with open(NICE_JSON, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_nice_tasks(nice_json):
    rows = []

    for obj in nice_json.get("elements", []):
        element_type = str(obj.get("element_type", "")).lower()
        element_id = str(obj.get("element_identifier", ""))
        text = str(obj.get("text", "")).strip()

        if element_type != "task":
            continue

        if not element_id or not text:
            continue

        rows.append({
            "task_id": element_id,
            "task_description": text,
        })

    df = pd.DataFrame(rows)

    if df.empty:
        raise ValueError("No NICE tasks found in elements[].")

    return df.drop_duplicates(subset=["task_id"]).reset_index(drop=True)

def extract_task_ids_with_work_roles(nice_json):
    task_ids = set()

    for relationship in nice_json.get("relationships", []):
        relationship_type = str(
            relationship.get("relationship_identifier", "")
        ).strip().lower()

        if relationship_type != "projection":
            continue

        source_id = str(
            relationship.get("source_element_identifier", "")
        ).strip()

        destination_id = str(
            relationship.get("dest_element_identifier", "")
        ).strip()

        if "-WRL-" in source_id and destination_id.startswith("T"):
            task_ids.add(destination_id)

        elif source_id.startswith("T") and "-WRL-" in destination_id:
            task_ids.add(source_id)

    return task_ids

def _clean_text(value):
    value = "" if pd.isna(value) else str(value)
    return " ".join(value.split())


def build_technique_text(row):
    """
    Main semantic representation.

    IDs are preserved in outputs for traceability, but natural-language fields
    carry most of the semantic signal.
    """
    parts = [
        "MITRE ATT&CK Enterprise adversary behaviour.",
        f"Technique: {_clean_text(row.get('attack_name', ''))}.",
    ]

    description = _clean_text(row.get("technique_description", ""))
    if description:
        parts.append(f"Technique description: {description}.")

    #tactic_name = _clean_text(
    #    row.get("tactic_name", row.get("tactic", ""))
    #)
    #if tactic_name:
    #   parts.append(f"Adversary objective or tactic: {tactic_name}.")

    #official_tactics = _clean_text(row.get("mitre_tactic_names", ""))
    #if official_tactics and official_tactics != tactic_name:
    #    parts.append(f"Official ATT&CK tactics: {official_tactics}.")

    platforms = _clean_text(row.get("mitre_platforms", ""))
    if platforms:
        parts.append(f"Applicable platforms: {platforms}.")

    return " ".join(parts)


def build_tactic_text(row):
    """Build tactic semantics exclusively from the ATT&CK STIX bundle."""
    official_tactics = _clean_text(
        row.get("mitre_tactic_names", "")
    )
    if not official_tactics:
        return ""

    return (
        "MITRE ATT&CK Enterprise adversary objective. "
        f"Official tactics: {official_tactics}."
    )



def build_mitigation_text(row):
    """
    Build defensive context while preserving its semantic scope.

    ENISA 2025: normally technique-level mitigation information.
    ENISA 2024: tactic-level mitigation block, not a one-to-one
                technique-to-mitigation relationship.
    """
    scope = _clean_text(row.get("mitigation_scope", "")).lower()

    if scope == "tactic":
        names = _clean_text(row.get("tactic_mitigation_names", ""))
        ids = _clean_text(row.get("tactic_mitigation_ids", ""))
        if not names and not ids:
            return ""
        return (
            "Defensive measures reported for the MITRE tactic block. "
            f"Mitigations: {names or ids}."
        )

    names = _clean_text(row.get("technique_mitigation_names", ""))
    ids = _clean_text(row.get("technique_mitigation_ids", ""))
    descriptions = _clean_text(
        row.get("technique_mitigation_descriptions", "")
    )
    relationship_descriptions = _clean_text(
        row.get(
            "technique_mitigation_relationship_descriptions",
            "",
        )
    )

    if not names and not ids and not descriptions and not relationship_descriptions:
        return ""

    parts = [
        "MITRE ATT&CK defensive mitigations officially associated "
        "with the technique."
    ]

    if names or ids:
        parts.append(f"Mitigations: {names or ids}.")

    if descriptions:
        parts.append(f"Mitigation descriptions: {descriptions}.")

    if relationship_descriptions:
        parts.append(
            "Technique-specific mitigation guidance: "
            f"{relationship_descriptions}."
        )

    return " ".join(parts)


def build_attack_text(row):
    """Backward-compatible complete MITRE representation."""
    parts = [
        build_technique_text(row),
        build_tactic_text(row),
        build_mitigation_text(row),
    ]
    return " ".join(part for part in parts if part)


def build_task_text(row):
    return f"""
NICE Framework Task

ID:
{row['task_id']}

Description:
{row['task_description']}
"""


def calculate_weight(score):
    if score >= 0.60:
        return 1.0
    elif score >= 0.50:
        return 0.9
    elif score >= 0.40:
        return 0.8
    elif score >= 0.30:
        return 0.7
    else:
        return 0.6


def _encode_optional_text(
    model: SentenceTransformer,
    text: str,
) -> Tensor | None:

    text = _clean_text(text)

    if not text:
        return None

    return model.encode(
        text,
        normalize_embeddings=True,
        convert_to_tensor=True,
    )


def _weighted_combined_scores(
    technique_scores,
    tactic_scores,
    mitigation_scores,
    technique_weight,
    tactic_weight,
    mitigation_weight,
):
    """
    Combine only the signals available for the current row.

    Weights are renormalised when tactic or mitigation text is absent, so a
    missing optional field does not artificially lower the final score.
    """
    weighted = technique_weight * technique_scores
    total_weight = technique_weight

    if tactic_scores is not None and tactic_weight > 0:
        weighted = weighted + tactic_weight * tactic_scores
        total_weight += tactic_weight

    if mitigation_scores is not None and mitigation_weight > 0:
        weighted = weighted + mitigation_weight * mitigation_scores
        total_weight += mitigation_weight

    return weighted / total_weight


def calculate_optional_scores(
    embedding: Tensor | None,
    task_embeddings: Tensor,
) -> np.ndarray | None:

    if embedding is None:
        return None

    return cos_sim(
        embedding,
        task_embeddings,
    ).cpu().numpy()[0]



def generate_candidate_tasks(
    scenario_attack_df,
    tasks_df,
    method,
    model_id="sentence-transformers/all-MiniLM-L6-v2",
    top_k_tasks=TOP_K_TASKS,
    min_score=MIN_SCORE,
    technique_weight=DEFAULT_TECHNIQUE_WEIGHT,
    tactic_weight=DEFAULT_TACTIC_WEIGHT,
    mitigation_weight=DEFAULT_MITIGATION_WEIGHT,
):
    if top_k_tasks <= 0:
        raise ValueError("top_k_tasks must be greater than zero.")

    if not 0 <= min_score <= 1:
        raise ValueError("min_score must be between 0 and 1.")

    weights = [technique_weight, tactic_weight, mitigation_weight]
    if any(weight < 0 for weight in weights):
        raise ValueError("Semantic weights cannot be negative.")

    if sum(weights) <= 0:
        raise ValueError("At least one semantic weight must be positive.")

    model = SentenceTransformer(model_id, revision=MODEL_REVISIONS.get(model_id))

    tasks_df = tasks_df.copy()
    tasks_df["task_text"] = tasks_df.apply(build_task_text, axis=1)

    if tasks_df.empty:
        raise ValueError(
            "No NICE tasks with an official Work Role assignment "
            "are available for semantic mapping."
        )

    task_embeddings = model.encode(
        tasks_df["task_text"].tolist(),
        normalize_embeddings=True,
        convert_to_tensor=True,
        show_progress_bar=True,
    )

    output = []
    unmapped_output = []

    for _, attack_row in scenario_attack_df.iterrows():
        technique_text = build_technique_text(attack_row)
        tactic_text = build_tactic_text(attack_row)
        mitigation_text = build_mitigation_text(attack_row)

        technique_embedding = _encode_optional_text(model, technique_text)
        tactic_embedding = _encode_optional_text(model, tactic_text)
        mitigation_embedding = _encode_optional_text(model, mitigation_text)

        technique_scores = calculate_optional_scores(technique_embedding, task_embeddings)

        tactic_scores = calculate_optional_scores(tactic_embedding, task_embeddings)

        mitigation_scores = calculate_optional_scores(mitigation_embedding, task_embeddings)

        combined_scores = _weighted_combined_scores(
            technique_scores=technique_scores,
            tactic_scores=tactic_scores,
            mitigation_scores=mitigation_scores,
            technique_weight=technique_weight,
            tactic_weight=tactic_weight,
            mitigation_weight=mitigation_weight,
        )

        temp_df = tasks_df.copy()
        temp_df["technique_similarity_score"] = technique_scores
        temp_df["tactic_similarity_score"] = (
            tactic_scores if tactic_scores is not None else pd.NA
        )
        temp_df["mitigation_similarity_score"] = (
            mitigation_scores if mitigation_scores is not None else pd.NA
        )
        temp_df["similarity_score"] = combined_scores

        temp_df = temp_df.sort_values(
            "similarity_score",
            ascending=False,
        )

        best_task = temp_df.iloc[0]
        scores_above_threshold = int(
            (temp_df["similarity_score"] >= min_score).sum()
        )

        accepted_df = (
            temp_df[temp_df["similarity_score"] >= min_score]
            .head(top_k_tasks)
        )

        if accepted_df.empty:
            best_score = round(float(best_task["similarity_score"]), 4)

            unmapped_output.append({
                "scenario_id": attack_row["scenario_id"],
                "scenario_name": attack_row["scenario_name"],
                "attack_id": attack_row["attack_id"],
                "source_attack_id": attack_row.get(
                    "source_attack_id", attack_row["attack_id"]
                ),
                "resolved_attack_id": attack_row.get(
                    "resolved_attack_id", ""
                ),
                "resolution_status": attack_row.get(
                    "resolution_status", "unresolved"
                ),
                "attack_name": attack_row["attack_name"],
                "tactic": attack_row["tactic"],
                "best_task_id": best_task["task_id"],
                "best_task_description": best_task["task_description"],
                "best_similarity_score": best_score,
                "minimum_required_score": min_score,
                "score_gap": round(min_score - best_score, 4),
                "review_status": "below_threshold",
                "embedding_model": model_id,
            })

            print(
                f"Warning: {attack_row['attack_id']} has no accepted NICE Task. "
                f"Best candidate: {best_task['task_id']} | "
                f"combined score={best_score:.4f} | "
                f"cutoff={min_score:.4f}."
            )
        else:
            print(
                f"{attack_row['attack_id']}: "
                f"{scores_above_threshold} candidates above threshold; "
                f"keeping {len(accepted_df)}."
            )

        for rank, (_, task_row) in enumerate(
            accepted_df.iterrows(),
            start=1,
        ):
            combined_score = round(
                float(task_row["similarity_score"]), 4
            )
            technique_score = round(
                float(task_row["technique_similarity_score"]), 4
            )

            tactic_score = (
                round(float(task_row["tactic_similarity_score"]), 4)
                if pd.notna(task_row["tactic_similarity_score"])
                else ""
            )
            mitigation_score = (
                round(float(task_row["mitigation_similarity_score"]), 4)
                if pd.notna(task_row["mitigation_similarity_score"])
                else ""
            )

            output.append({
                "scenario_id": attack_row["scenario_id"],
                "scenario_name": attack_row["scenario_name"],
                "tactic_id": attack_row.get("tactic_id", ""),
                "tactic": attack_row["tactic"],
                "attack_id": attack_row["attack_id"],
                "source_attack_id": attack_row.get(
                    "source_attack_id", attack_row["attack_id"]
                ),
                "resolved_attack_id": attack_row.get(
                    "resolved_attack_id", ""
                ),
                "resolution_status": attack_row.get(
                    "resolution_status", "unresolved"
                ),
                "attack_name": attack_row["attack_name"],
                "technique_description": attack_row.get(
                    "technique_description", ""
                ),
                "mitre_json_match": attack_row.get(
                    "mitre_json_match", ""
                ),
                "attack_collection_version": attack_row.get(
                    "attack_collection_version", ""
                ),
                "mitre_platforms": attack_row.get(
                    "mitre_platforms", ""
                ),
                "mitre_tactic_names": attack_row.get(
                    "mitre_tactic_names", ""
                ),
                "tactic_embedding_source": (
                    "MITRE ATT&CK Enterprise STIX"
                    if tactic_text
                    else ""
                ),
                "tactic_embedding_status": (
                    "available" if tactic_text else "unavailable_no_stix_tactic"
                ),
                "tactic_embedding_text": tactic_text,
                "is_subtechnique": attack_row.get(
                    "is_subtechnique", ""
                ),
                "technique_version": attack_row.get(
                    "technique_version", ""
                ),
                "technique_modified": attack_row.get(
                    "technique_modified", ""
                ),
                "mitigation_scope": attack_row.get(
                    "mitigation_scope", ""
                ),
                "technique_mitigation_ids": attack_row.get(
                    "technique_mitigation_ids", ""
                ),
                "technique_mitigation_names": attack_row.get(
                    "technique_mitigation_names", ""
                ),
                "technique_mitigation_descriptions": attack_row.get(
                    "technique_mitigation_descriptions", ""
                ),
                "technique_mitigation_relationship_descriptions": (
                    attack_row.get(
                        "technique_mitigation_relationship_descriptions",
                        "",
                    )
                ),
                "tactic_mitigation_ids": attack_row.get(
                    "tactic_mitigation_ids", ""
                ),
                "tactic_mitigation_names": attack_row.get(
                    "tactic_mitigation_names", ""
                ),
                "task_id": task_row["task_id"],
                "task_description": task_row["task_description"],
                "technique_similarity_score": technique_score,
                "tactic_similarity_score": tactic_score,
                "mitigation_similarity_score": mitigation_score,
                "similarity_score": combined_score,
                "technique_weight": technique_weight,
                "tactic_weight": tactic_weight,
                "mitigation_weight": mitigation_weight,
                "weight": calculate_weight(combined_score),
                "selection_rank": rank,
                "review_status": "review",
                "input_method": method,
                "embedding_model": model_id,
                "source_attack": "MITRE ATT&CK Enterprise",
                "source_nice": "NIST NICE Framework Components v2.2.0",
            })

    candidate_df = pd.DataFrame(output)
    unmapped_df = pd.DataFrame(
        unmapped_output,
        columns=UNMAPPED_COLUMNS,
    )

    if not unmapped_df.empty:
        unmapped_df = unmapped_df.sort_values(
            ["scenario_id", "attack_id"],
            ascending=[True, True],
        ).reset_index(drop=True)

    if candidate_df.empty:
        return candidate_df, unmapped_df

    candidate_df = candidate_df.sort_values(
        ["scenario_id", "attack_id", "similarity_score"],
        ascending=[True, True, False],
    )

    candidate_df = candidate_df.drop_duplicates(
        subset=["scenario_id", "attack_id", "task_id"],
        keep="first",
    )

    candidate_df["selection_rank"] = (
        candidate_df
        .groupby(["scenario_id", "attack_id"])["similarity_score"]
        .rank(method="first", ascending=False)
        .astype(int)
    )

    candidate_df = candidate_df.sort_values(
        ["scenario_id", "attack_id", "selection_rank"],
        ascending=[True, True, True],
    ).reset_index(drop=True)

    return candidate_df, unmapped_df.reset_index(drop=True)


def print_generation_statistics(
    scenario_attack_df,
    tasks_df,
    candidate_df,
    unmapped_df,
    top_k_tasks,
    min_score,
):
    input_mappings = set(
        zip(
            scenario_attack_df["scenario_id"].astype(str),
            scenario_attack_df["attack_id"].astype(str),
        )
    )

    if candidate_df.empty:
        output_mappings = set()
        candidate_rows = 0
        unique_tasks = 0
    else:
        output_mappings = set(
            zip(
                candidate_df["scenario_id"].astype(str),
                candidate_df["attack_id"].astype(str),
            )
        )
        candidate_rows = len(candidate_df)
        unique_tasks = candidate_df["task_id"].nunique()

    mappings_without_result = input_mappings - output_mappings

    print("\n" + "=" * 60)
    print("MITRE ATT&CK -> NICE TASK GENERATION STATISTICS")
    print("=" * 60)

    print(f"Top-k per ATT&CK technique  : {top_k_tasks}")
    print(f"Minimum similarity          : {min_score:.4f}")

    print(f"Scenarios processed         : {scenario_attack_df['scenario_id'].nunique()}")
    print(f"ATT&CK mappings processed   : {len(input_mappings)}")
    print(f"Eligible NICE tasks         : {len(tasks_df)}")
    print(f"Final candidate rows        : {candidate_rows}")
    print(f"Unique selected NICE tasks  : {unique_tasks}")
    print(f"ATT&CK mappings with result : {len(output_mappings)}")
    print(f"ATT&CK mappings with no task: {len(mappings_without_result)}")

    if not unmapped_df.empty:
        print("\nATT&CK techniques without accepted NICE Task mapping:")

        unmapped_display_df = unmapped_df[
            [
                "scenario_id",
                "scenario_name",
                "attack_id",
                "attack_name",
                "tactic",
                "best_task_id",
                "best_task_description",
                "best_similarity_score",
                "minimum_required_score",
                "score_gap",
            ]
        ].rename(columns={
            "best_similarity_score": "obtained_score",
            "minimum_required_score": "cutoff_score",
        })

        print(unmapped_display_df.to_string(index=False))
        
    if not candidate_df.empty:
        scenario_stats = (
            candidate_df
            .groupby(
                ["scenario_id", "scenario_name"],
                as_index=False,
            )
            .agg(
                candidate_rows=("task_id", "size"),
                unique_tasks=("task_id", "nunique"),
                attack_techniques=("attack_id", "nunique"),
            )
        )

        print("\nPer-scenario statistics:")
        print(scenario_stats.to_string(index=False))

    print("=" * 60)
    
def run_method(
    method,
    tasks_df,
    input_csv=None,
    output_csv=None,
    model_id=None,
    top_k_tasks=TOP_K_TASKS,
    min_score=MIN_SCORE,
    technique_weight=DEFAULT_TECHNIQUE_WEIGHT,
    tactic_weight=DEFAULT_TACTIC_WEIGHT,
    mitigation_weight=DEFAULT_MITIGATION_WEIGHT,
    mitre_json=None,
    attack_version=None,
):
    if input_csv is None:
        input_csv = DATA_DIR / f"scenario_attack_{method}.csv"
    else:
        input_csv = Path(input_csv)

    if output_csv is None:
        output_csv = DATA_DIR / f"scenario_tasks_candidate_{method}.csv"
    else:
        output_csv = Path(output_csv)

    if model_id is None:
        model_id = "sentence-transformers/all-MiniLM-L6-v2"

    print("\nInput :", input_csv)
    print("Output:", output_csv)
    print("Model :", model_id)

    scenario_attack_df = load_scenario_attack(input_csv)

    if mitre_json is not None:
        scenario_attack_df, mitre_metadata = enrich_with_mitre_attack(
            scenario_attack_df,
            mitre_json,
        )
    else:
        mitre_metadata = {}

    scenario_attack_df["attack_collection_version"] = (
        attack_version or mitre_metadata.get("collection_version", "")
    )

    print("ATT&CK techniques:", len(scenario_attack_df))
    print("NICE Tasks:", len(tasks_df))

    candidate_df, unmapped_df = generate_candidate_tasks(
        scenario_attack_df,
        tasks_df,
        method=method,
        model_id=model_id,
        top_k_tasks=top_k_tasks,
        min_score=min_score,
        technique_weight=technique_weight,
        tactic_weight=tactic_weight,
        mitigation_weight=mitigation_weight,
    )

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    candidate_df.to_csv(output_csv, index=False)

   
    unmapped_output_csv = output_csv.with_name(
        f"{output_csv.stem}_unmapped{output_csv.suffix}"
    )

    if not unmapped_df.empty:
        unmapped_df.to_csv(
            unmapped_output_csv,
            index=False,
            columns=UNMAPPED_COLUMNS,
        )

        print(f"Generated unmapped CSV: {unmapped_output_csv}")
        print(f"Unmapped ATT&CK techniques: {len(unmapped_df)}")

    else:
        # Elimina un archivo antiguo para que no se confunda con el resultado actual.
        if unmapped_output_csv.exists():
            unmapped_output_csv.unlink()

        print("No unmapped ATT&CK techniques. Unmapped CSV not generated.")

    print(f"Generated mappings CSV: {output_csv}")
    print(f"Unmapped ATT&CK techniques: {len(unmapped_df)}")

    print_generation_statistics(
        scenario_attack_df=scenario_attack_df,
        tasks_df=tasks_df,
        candidate_df=candidate_df,
        unmapped_df=unmapped_df,
        top_k_tasks=top_k_tasks,
        min_score=min_score,
    )

    if not candidate_df.empty:
        print(candidate_df.groupby("scenario_name").size())

    return candidate_df, unmapped_df



def main():
    parser = argparse.ArgumentParser()


    parser.add_argument(
        "--input",
        default=None,
        help="Input ATT&CK mapping CSV. If omitted, uses data/scenario_attack_<method>.csv.",
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Output NICE task candidate CSV. If omitted, uses data/scenario_tasks_candidate_<method>.csv.",
    )

    parser.add_argument(
        "--model",
        choices=list(MODEL_REGISTRY.keys()),
        default="minilm",
        help="Embedding model used for ATT&CK-to-NICE task retrieval.",
    )

    parser.add_argument(
        "--top-k-tasks",
        type=int,
        default=TOP_K_TASKS,
        help="Number of NICE task candidates retrieved per ATT&CK technique.",
    )

    parser.add_argument(
        "--min-score",
        type=float,
        default=MIN_SCORE,
        help="Minimum cosine similarity required to keep a NICE task candidate.",
    )

    parser.add_argument(
        "--mitre-json",
        default=None,
        help=(
            "Enterprise ATT&CK STIX bundle used to enrich techniques "
            "with official descriptions, platforms, tactics, and exact "
            "Technique-to-Mitigation relationships."
        ),
    )

    parser.add_argument(
        "--attack-version",
        default=None,
        help=(
            "Declared Enterprise ATT&CK release when the STIX bundle does "
            "not contain an x-mitre-collection object."
        ),
    )

    parser.add_argument(
        "--technique-weight",
        type=float,
        default=DEFAULT_TECHNIQUE_WEIGHT,
        help="Weight of technique semantics in the combined score.",
    )

    parser.add_argument(
        "--tactic-weight",
        type=float,
        default=DEFAULT_TACTIC_WEIGHT,
        help="Weight of tactic semantics in the combined score.",
    )

    parser.add_argument(
        "--mitigation-weight",
        type=float,
        default=DEFAULT_MITIGATION_WEIGHT,
        help="Weight of mitigation semantics in the combined score.",
    )

    args = parser.parse_args()

    model_id = MODEL_REGISTRY[args.model]

    nice_json = load_nice_json()
    tasks_df = extract_nice_tasks(nice_json)

    all_task_count = len(tasks_df)

    task_ids_with_roles = extract_task_ids_with_work_roles(
        nice_json
    )

    tasks_df = tasks_df[
        tasks_df["task_id"].isin(task_ids_with_roles)
    ].copy()

    excluded_task_count = all_task_count - len(tasks_df)

    print(tasks_df.head())
    print("NICE Tasks in JSON              :", all_task_count)
    print("NICE Tasks eligible for mapping :", len(tasks_df))
    print("NICE Tasks excluded (no roles)  :", excluded_task_count)

    run_method(
            "semantic",
            tasks_df,
            input_csv=args.input,
            output_csv=args.output,
            model_id=model_id,
            top_k_tasks=args.top_k_tasks,
            min_score=args.min_score,
            technique_weight=args.technique_weight,
            tactic_weight=args.tactic_weight,
            mitigation_weight=args.mitigation_weight,
            mitre_json=args.mitre_json,
            attack_version=args.attack_version,
        )

if __name__ == "__main__":
    main()
