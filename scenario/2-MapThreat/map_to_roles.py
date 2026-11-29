import argparse
import json
from pathlib import Path

import pandas as pd


DATA_DIR = Path("output")
NICE_DIR = Path("data/")
DEFAULT_NICE_JSON = NICE_DIR / "v2-2-0_nf_components.json"

COVERAGE_WEIGHT = 0.60
SEMANTIC_WEIGHT = 0.40

MODEL_ALIASES = {
    "minilm": "minilm",
    "mpnet": "mpnet",
    "attack-bert": "attackbert",
    "securebert2": "securebert2",
    "secbert": "secbert",
    "ctibert": "ctibert",
    "cysecbert": "cysecbert",
    "scysecbert": "cysecbert",
}


def resolve_model_slug(model: str) -> str:
    model_key = model.strip().lower()
    return MODEL_ALIASES.get(model_key, model_key.replace("-", "_"))


def build_default_paths(model: str, data_dir: Path):
    slug = resolve_model_slug(model)
    input_file = data_dir / f"enisa_tasks_{slug}.csv"
    output_file = data_dir / f"enisa_roles_{slug}.csv"
    return input_file, output_file


def load_nice_json(nice_json_file: Path):
    with open(nice_json_file, "r", encoding="utf-8") as f:
        return json.load(f)


def extract_nice_task_role_relationships(nice_json) -> pd.DataFrame:
    role_metadata = {}

    for element in nice_json.get("elements", []):
        element_id = str(element.get("element_identifier", "")).strip()

        if "-WRL-" not in element_id:
            continue

        role_metadata[element_id] = {
            "work_role": element_id,
            "work_role_name": str(
                element.get("text") or element.get("title") or ""
            ).strip(),
            "category": element_id.split("-")[0],
        }

    relationships = []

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

        task_id = None
        role_id = None

        if "-WRL-" in source_id and destination_id.startswith("T"):
            role_id = source_id
            task_id = destination_id
        elif source_id.startswith("T") and "-WRL-" in destination_id:
            task_id = source_id
            role_id = destination_id

        if task_id is None or role_id not in role_metadata:
            continue

        relationships.append({
            "task_id": task_id,
            **role_metadata[role_id],
        })

    return (
        pd.DataFrame(
            relationships,
            columns=[
                "task_id",
                "work_role",
                "work_role_name",
                "category",
            ],
        )
        .drop_duplicates()
        .reset_index(drop=True)
    )


def build_roles(
    input_file: Path,
    output_file: Path,
    nice_json_file: Path = DEFAULT_NICE_JSON,
    score_column: str = "similarity_score",
):
    """
    Map NICE Tasks to official NICE Work Roles.

    The function accepts both the legacy scenario-task format and the new
    MITRE-enriched format. The latter may include separate technique, tactic,
    and mitigation similarity scores, ATT&CK metadata, and mitigation fields.
    """
    tasks_df = pd.read_csv(input_file)

    required_columns = {
        "scenario_id",
        "scenario_name",
        "attack_id",
        "task_id",
        score_column,
    }
    missing_columns = required_columns - set(tasks_df.columns)

    if missing_columns:
        raise ValueError(
            "Missing required columns in task mapping CSV: "
            + ", ".join(sorted(missing_columns))
        )

    tasks_df = tasks_df.copy()
    tasks_df["task_id"] = tasks_df["task_id"].astype(str).map(str.strip)
    tasks_df["attack_id"] = tasks_df["attack_id"].astype(str).map(str.strip)

    numeric_score_columns = [
        column
        for column in [
            "similarity_score",
            "technique_similarity_score",
            "tactic_similarity_score",
            "mitigation_similarity_score",
            score_column,
        ]
        if column in tasks_df.columns
    ]

    for column in numeric_score_columns:
        tasks_df[column] = pd.to_numeric(
            tasks_df[column],
            errors="coerce",
        )

    tasks_df = tasks_df.dropna(subset=[score_column]).copy()
    tasks_df["role_mapping_score"] = tasks_df[score_column]

    nice_json = load_nice_json(nice_json_file)
    task_role_df = extract_nice_task_role_relationships(nice_json)

    mapped_df = tasks_df.merge(
        task_role_df,
        on="task_id",
        how="inner",
        validate="many_to_many",
    )

    mapped_df = (
        mapped_df
        .sort_values(
            [
                "scenario_id",
                "attack_id",
                "work_role",
                "role_mapping_score",
            ],
            ascending=[True, True, True, False],
        )
        .drop_duplicates(
            subset=[
                "scenario_id",
                "attack_id",
                "task_id",
                "work_role",
            ],
            keep="first",
        )
        .reset_index(drop=True)
    )

    total_techniques_df = (
        tasks_df[["scenario_id", "attack_id"]]
        .drop_duplicates()
        .groupby("scenario_id", as_index=False)
        .agg(total_techniques=("attack_id", "nunique"))
    )

    total_tasks_df = (
        tasks_df[["scenario_id", "task_id"]]
        .drop_duplicates()
        .groupby("scenario_id", as_index=False)
        .agg(total_candidate_tasks=("task_id", "nunique"))
    )

    details_output_file = output_file.with_name(
        f"{output_file.stem}_details{output_file.suffix}"
    )

    summary_columns = [
        "scenario_id",
        "scenario_name",
        "work_role",
        "work_role_name",
        "category",
        "covered_techniques",
        "total_techniques",
        "technique_coverage",
        "covered_tasks",
        "total_candidate_tasks",
        "task_coverage",
        "mean_mapping_score",
        "max_mapping_score",
        "mean_technique_similarity",
        "mean_tactic_similarity",
        "mean_mitigation_similarity",
        "semantic_evidence",
        "role_score",
        "role_score_norm",
        "score_column_used",
    ]

    if mapped_df.empty:
        summary = pd.DataFrame(columns=summary_columns)
    else:
        technique_evidence_df = (
            mapped_df
            .groupby(
                [
                    "scenario_id",
                    "scenario_name",
                    "work_role",
                    "work_role_name",
                    "category",
                    "attack_id",
                ],
                as_index=False,
            )
            .agg(
                technique_score=("role_mapping_score", "max"),
                technique_tasks=("task_id", "nunique"),
            )
        )

        role_task_counts_df = (
            mapped_df
            .groupby(
                ["scenario_id", "work_role"],
                as_index=False,
            )
            .agg(covered_tasks=("task_id", "nunique"))
        )

        summary = (
            technique_evidence_df
            .groupby(
                [
                    "scenario_id",
                    "scenario_name",
                    "work_role",
                    "work_role_name",
                    "category",
                ],
                as_index=False,
            )
            .agg(
                covered_techniques=("attack_id", "nunique"),
                mean_mapping_score=("technique_score", "mean"),
                max_mapping_score=("technique_score", "max"),
                technique_score_sum=("technique_score", "sum"),
            )
            .merge(
                total_techniques_df,
                on="scenario_id",
                how="left",
            )
            .merge(
                total_tasks_df,
                on="scenario_id",
                how="left",
            )
            .merge(
                role_task_counts_df,
                on=["scenario_id", "work_role"],
                how="left",
            )
        )

        summary["technique_coverage"] = (
            summary["covered_techniques"]
            / summary["total_techniques"].clip(lower=1)
        )

        summary["task_coverage"] = (
            summary["covered_tasks"]
            / summary["total_candidate_tasks"].clip(lower=1)
        )

        # Each ATT&CK technique contributes only its best mapped NICE Task
        # score for a given Work Role. Uncovered techniques contribute zero.
        summary["semantic_evidence"] = (
            summary["technique_score_sum"]
            / summary["total_techniques"].clip(lower=1)
        )

        summary["role_score"] = (
            COVERAGE_WEIGHT * summary["technique_coverage"]
            + SEMANTIC_WEIGHT * summary["semantic_evidence"]
        )

        summary["role_score_norm"] = (
            summary
            .groupby("scenario_id")["role_score"]
            .transform(
                lambda values: (
                    values / values.max()
                    if values.max() > 0
                    else 0
                )
            )
        )

        # Optional diagnostics from the enriched MITRE mapping.
        diagnostic_columns = {
            "technique_similarity_score": "mean_technique_similarity",
            "tactic_similarity_score": "mean_tactic_similarity",
            "mitigation_similarity_score": "mean_mitigation_similarity",
        }

        for source_column, output_column in diagnostic_columns.items():
            if source_column in mapped_df.columns:
                diagnostic_df = (
                    mapped_df
                    .groupby(
                        ["scenario_id", "work_role"],
                        as_index=False,
                    )
                    .agg(**{
                        output_column: (
                            source_column,
                            "mean",
                        )
                    })
                )
                summary = summary.merge(
                    diagnostic_df,
                    on=["scenario_id", "work_role"],
                    how="left",
                )
            else:
                summary[output_column] = pd.NA

        summary["score_column_used"] = score_column

        summary = (
            summary
            .drop(columns=["technique_score_sum"])
            .sort_values(
                [
                    "scenario_name",
                    "role_score",
                    "covered_techniques",
                    "mean_mapping_score",
                ],
                ascending=[True, False, False, False],
            )
            .reset_index(drop=True)
        )

        summary = summary[
            [
                column
                for column in summary_columns
                if column in summary.columns
            ]
        ]

    output_file.parent.mkdir(parents=True, exist_ok=True)
    summary.to_csv(output_file, index=False)

    # Preserve all relevant MITRE and NICE evidence in the details output.
    preferred_detail_columns = [
        "scenario_id",
        "scenario_name",
        "tactic_id",
        "tactic",
        "attack_id",
        "source_attack_id",
        "resolved_attack_id",
        "resolution_status",
        "attack_name",
        "technique_description",
        "mitre_json_match",
        "attack_collection_version",
        "mitre_tactic_names",
        "tactic_embedding_source",
        "tactic_embedding_status",
        "tactic_embedding_text",
        "mitre_platforms",
        "is_subtechnique",
        "technique_version",
        "technique_modified",
        "mitigation_scope",
        "technique_mitigation_ids",
        "technique_mitigation_names",
        "technique_mitigation_descriptions",
        "technique_mitigation_relationship_descriptions",
        "tactic_mitigation_ids",
        "tactic_mitigation_names",
        "task_id",
        "task_description",
        "technique_similarity_score",
        "tactic_similarity_score",
        "mitigation_similarity_score",
        "similarity_score",
        "role_mapping_score",
        "technique_weight",
        "tactic_weight",
        "mitigation_weight",
        "selection_rank",
        "review_status",
        "input_method",
        "embedding_model",
        "source_attack",
        "source_nice",
        "work_role",
        "work_role_name",
        "category",
    ]

    detail_columns = [
        column
        for column in preferred_detail_columns
        if column in mapped_df.columns
    ]

    mapped_df[detail_columns].to_csv(
        details_output_file,
        index=False,
    )

    input_task_ids = set(tasks_df["task_id"])
    mapped_task_ids = set(task_role_df["task_id"])
    tasks_without_roles = sorted(input_task_ids - mapped_task_ids)

    print("Input                 :", input_file)
    print("NICE JSON             :", nice_json_file)
    print("Score column          :", score_column)
    print("Role summary output   :", output_file)
    print("Role details output   :", details_output_file)
    print("Task-role relations   :", len(task_role_df))
    print("Mapped detail rows    :", len(mapped_df))
    print("Summary rows          :", len(summary))
    print(
        "Unique Work Roles     :",
        summary["work_role"].nunique()
        if not summary.empty
        else 0,
    )
    print("Tasks without roles   :", len(tasks_without_roles))

    if tasks_without_roles:
        print("Task IDs without official NICE Work Role mapping:")
        print(", ".join(tasks_without_roles))

    return summary, mapped_df


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Map ENISA/MITRE-to-NICE Task candidates to NICE Work Roles "
            "using official NICE Task-to-Work-Role relationships. Supports "
            "legacy and MITRE-enriched scenario-task CSV files."
        )
    )

    parser.add_argument(
        "--model",
        default="minilm",
        help=(
            "Model alias used only to infer default paths, e.g. minilm, "
            "mpnet, attack-bert, securebert2, secbert, ctibert, cysecbert."
        ),
    )

    parser.add_argument(
        "--input",
        default=None,
        help=(
            "Input scenario-task CSV. If omitted, uses "
            "output/enisa_tasks_<model>.csv."
        ),
    )

    parser.add_argument(
        "--output",
        default=None,
        help=(
            "Role-summary CSV. If omitted, uses "
            "output/enisa_roles_<model>.csv."
        ),
    )

    parser.add_argument(
        "--data-dir",
        default=str(DATA_DIR),
        help="Directory used to infer input/output paths. Default: output.",
    )

    parser.add_argument(
        "--nice-json",
        default=str(DEFAULT_NICE_JSON),
        help=(
            "NICE Framework Components JSON containing official "
            "Task-to-Work-Role projection relationships."
        ),
    )

    parser.add_argument(
        "--score-column",
        default="similarity_score",
        help=(
            "Task-mapping score used to rank and aggregate evidence. "
            "Default: similarity_score. Alternatives include "
            "technique_similarity_score, tactic_similarity_score, or "
            "mitigation_similarity_score."
        ),
    )

    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    default_input, default_output = build_default_paths(
        args.model,
        data_dir,
    )

    input_file = Path(args.input) if args.input else default_input
    output_file = Path(args.output) if args.output else default_output
    nice_json_file = Path(args.nice_json)

    build_roles(
        input_file=input_file,
        output_file=output_file,
        nice_json_file=nice_json_file,
        score_column=args.score_column,
    )


if __name__ == "__main__":
    main()
