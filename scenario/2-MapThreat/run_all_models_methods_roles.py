#!/usr/bin/env python3
"""
Run all embedding models with methods A, B and C, then create NICE Work Roles.

Pipeline:
    ENISA threat-technique CSV
        -> ATT&CK-enriched NICE Task candidates
        -> NICE Work Role summaries and details

Methods:
    A = Technique only                    (1.00, 0.00, 0.00)
    B = Technique + Tactic                (0.90, 0.10, 0.00)
    C = Technique + Tactic + Mitigation   (0.85, 0.05, 0.10)

The script can process ENISA 2024, ENISA 2025, or both.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


MODELS = {
    "minilm": "sentence-transformers/all-MiniLM-L6-v2",
    "attack-bert": "basel/ATTACK-BERT",
   # "mpnet": "sentence-transformers/all-mpnet-base-v2",
   # "securebert2": "cisco-ai/SecureBERT2.0-biencoder",
   # "cysecbert": "markusbayer/CySecBERT",
   # "ctibert": "ibm-research/CTI-BERT",
   # "secbert": "jackaduma/SecBERT",
}

METHODS = {
    "A": {
        "technique_weight": 1.00,
        "tactic_weight": 0.00,
        "mitigation_weight": 0.00,
    },
    "B": {
        "technique_weight": 0.90,
        "tactic_weight": 0.10,
        "mitigation_weight": 0.00,
    },
    "C": {
        "technique_weight": 0.85,
        "tactic_weight": 0.05,
        "mitigation_weight": 0.10,
    },
}


@dataclass(frozen=True)
class Dataset:
    year: str
    input_csv: Path


@dataclass
class RunResult:
    year: str
    model: str
    method: str
    task_status: str
    role_status: str
    task_seconds: float
    role_seconds: float
    task_csv: str
    role_csv: str
    log_file: str
    error: str = ""


def slugify_model(model: str) -> str:
    return model.strip().lower().replace("-", "_")


def validate_file(path: Path, label: str) -> Path:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"{label} not found: {path}")
    return path


def run_command(
    command: list[str],
    cwd: Path,
    log_handle,
    env: dict[str, str],
) -> tuple[int, float]:
    started = time.perf_counter()

    process = subprocess.Popen(
        command,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    assert process.stdout is not None

    for line in process.stdout:
        print(line, end="")
        log_handle.write(line)
        log_handle.flush()

    return_code = process.wait()
    elapsed = time.perf_counter() - started
    return return_code, elapsed


def expected_role_details(role_csv: Path) -> Path:
    return role_csv.with_name(
        f"{role_csv.stem}_details{role_csv.suffix}"
    )


def outputs_complete(task_csv: Path, role_csv: Path) -> bool:
    return (
        task_csv.is_file()
        and role_csv.is_file()
        and expected_role_details(role_csv).is_file()
    )


def write_manifest(results: Iterable[RunResult], output_file: Path) -> None:
    rows = [result.__dict__ for result in results]
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = list(RunResult.__annotations__.keys())

    with output_file.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run all configured embedding models with methods A, B and C, "
            "then build NICE Work Role files."
        )
    )

    parser.add_argument(
        "--input-2024",
        default=None,
        help="ENISA 2024 threat-to-ATT&CK CSV.",
    )
    parser.add_argument(
        "--input-2025",
        default=None,
        help="ENISA 2025 threat-to-ATT&CK CSV.",
    )
    parser.add_argument(
        "--mitre-json",
        required=True,
        help="Enterprise ATT&CK STIX bundle.",
    )
    parser.add_argument(
        "--attack-version",
        default=None,
        help="Declared Enterprise ATT&CK release (for example, 19.2).",
    )
    parser.add_argument(
        "--nice-json",
        required=True,
        help="NICE Framework Components JSON.",
    )
    parser.add_argument(
        "--task-script",
        default="scenario_tasks.py",
        help="ATT&CK-to-NICE Task script.",
    )
    parser.add_argument(
        "--role-script",
        default="map_to_roles.py",
        help="NICE Task-to-Work-Role script.",
    )
    parser.add_argument(
        "--project-dir",
        default=".",
        help=(
            "Working directory. The task script expects data/"
            "v2-2-0_nf_components.json relative to this directory."
        ),
    )
    parser.add_argument(
        "--output-dir",
        default="output/experiments",
        help="Root directory for generated outputs.",
    )
    parser.add_argument(
        "--models",
        nargs="+",
        choices=list(MODELS),
        default=list(MODELS),
        help="Models to execute. Default: all.",
    )
    parser.add_argument(
        "--methods",
        nargs="+",
        choices=list(METHODS),
        default=list(METHODS),
        help="Methods to execute. Default: A B C.",
    )
    parser.add_argument(
        "--top-k-tasks",
        type=int,
        default=10,
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=0.25,
    )
    parser.add_argument(
        "--score-column",
        default="similarity_score",
        help="Task score used by the Work Role builder.",
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip configurations whose task, role and details files exist.",
    )
    parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help="Continue with the next configuration after an error.",
    )
    parser.add_argument(
        "--device",
        default=None,
        help=(
            "Optional transformers device exposed through CUDA_VISIBLE_DEVICES. "
            "Example: --device 0. Omit for the environment default."
        ),
    )

    return parser


def main() -> int:
    args = build_parser().parse_args()

    project_dir = Path(args.project_dir).expanduser().resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = project_dir / output_dir
    output_dir = output_dir.resolve()

    task_script = Path(args.task_script)
    if not task_script.is_absolute():
        task_script = project_dir / task_script

    role_script = Path(args.role_script)
    if not role_script.is_absolute():
        role_script = project_dir / role_script

    task_script = validate_file(task_script, "Task script")
    role_script = validate_file(role_script, "Role script")
    mitre_json = validate_file(Path(args.mitre_json), "MITRE ATT&CK JSON")
    nice_json = validate_file(Path(args.nice_json), "NICE JSON")

    datasets: list[Dataset] = []

    if args.input_2024:
        datasets.append(
            Dataset(
                year="2024",
                input_csv=validate_file(
                    Path(args.input_2024),
                    "ENISA 2024 CSV",
                ),
            )
        )

    if args.input_2025:
        datasets.append(
            Dataset(
                year="2025",
                input_csv=validate_file(
                    Path(args.input_2025),
                    "ENISA 2025 CSV",
                ),
            )
        )

    if not datasets:
        raise ValueError(
            "Provide --input-2024, --input-2025, or both."
        )

    # scenario_tasks_with_attack_json.py currently loads this fixed relative path.
    expected_nice_path = project_dir / "data" / "v2-2-0_nf_components.json"
    expected_nice_path.parent.mkdir(parents=True, exist_ok=True)

    if expected_nice_path.resolve() != nice_json.resolve():
        if expected_nice_path.exists():
            expected_nice_path.unlink()
        try:
            expected_nice_path.symlink_to(nice_json)
        except OSError:
            expected_nice_path.write_bytes(nice_json.read_bytes())

    logs_dir = output_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    experiment_config = {
        "models": {name: MODELS[name] for name in args.models},
        "methods": {name: METHODS[name] for name in args.methods},
        "datasets": {
            dataset.year: str(dataset.input_csv)
            for dataset in datasets
        },
        "mitre_json": str(mitre_json),
        "attack_version": args.attack_version,
        "nice_json": str(nice_json),
        "top_k_tasks": args.top_k_tasks,
        "min_score": args.min_score,
        "score_column": args.score_column,
    }

    with (output_dir / "experiment_config.json").open(
        "w",
        encoding="utf-8",
    ) as handle:
        json.dump(experiment_config, handle, indent=2)

    env = os.environ.copy()
    if args.device is not None:
        env["CUDA_VISIBLE_DEVICES"] = args.device

    results: list[RunResult] = []
    total = len(datasets) * len(args.models) * len(args.methods)
    current = 0

    for dataset in datasets:
        for model in args.models:
            model_slug = slugify_model(model)

            for method in args.methods:
                current += 1
                weights = METHODS[method]

                year_dir = output_dir / dataset.year
                task_dir = year_dir / "tasks"
                role_dir = year_dir / "roles"
                task_dir.mkdir(parents=True, exist_ok=True)
                role_dir.mkdir(parents=True, exist_ok=True)

                task_csv = (
                    task_dir
                    / f"scenario_tasks_{dataset.year}_{method}_{model_slug}.csv"
                )
                role_csv = (
                    role_dir
                    / f"enisa_roles_{dataset.year}_{method}_{model_slug}.csv"
                )
                log_file = (
                    logs_dir
                    / f"{dataset.year}_{method}_{model_slug}.log"
                )

                print("\n" + "=" * 80)
                print(
                    f"[{current}/{total}] "
                    f"Year={dataset.year} Model={model} Method={method}"
                )
                print("=" * 80)

                if args.skip_existing and outputs_complete(
                    task_csv,
                    role_csv,
                ):
                    print("Skipping: complete outputs already exist.")
                    results.append(
                        RunResult(
                            year=dataset.year,
                            model=model,
                            method=method,
                            task_status="skipped",
                            role_status="skipped",
                            task_seconds=0.0,
                            role_seconds=0.0,
                            task_csv=str(task_csv),
                            role_csv=str(role_csv),
                            log_file=str(log_file),
                        )
                    )
                    continue

                task_status = "not_run"
                role_status = "not_run"
                task_seconds = 0.0
                role_seconds = 0.0
                error = ""

                with log_file.open("w", encoding="utf-8") as log_handle:
                    task_command = [
                        sys.executable,
                        str(task_script),
                        "--input",
                        str(dataset.input_csv),
                        "--output",
                        str(task_csv),
                        "--model",
                        model,
                        "--mitre-json",
                        str(mitre_json),
                        "--top-k-tasks",
                        str(args.top_k_tasks),
                        "--min-score",
                        str(args.min_score),
                        "--technique-weight",
                        str(weights["technique_weight"]),
                        "--tactic-weight",
                        str(weights["tactic_weight"]),
                        "--mitigation-weight",
                        str(weights["mitigation_weight"]),
                    ]

                    if args.attack_version:
                        task_command.extend([
                            "--attack-version",
                            args.attack_version,
                        ])

                    log_handle.write(
                        "TASK COMMAND:\n"
                        + " ".join(task_command)
                        + "\n\n"
                    )

                    return_code, task_seconds = run_command(
                        task_command,
                        cwd=project_dir,
                        log_handle=log_handle,
                        env=env,
                    )

                    if return_code != 0:
                        task_status = "failed"
                        error = (
                            f"Task generation failed with exit code "
                            f"{return_code}."
                        )
                    else:
                        task_status = "ok"

                    if task_status == "ok":
                        role_command = [
                            sys.executable,
                            str(role_script),
                            "--input",
                            str(task_csv),
                            "--output",
                            str(role_csv),
                            "--nice-json",
                            str(nice_json),
                            "--score-column",
                            args.score_column,
                            "--model",
                            model,
                        ]

                        log_handle.write(
                            "\nROLE COMMAND:\n"
                            + " ".join(role_command)
                            + "\n\n"
                        )

                        return_code, role_seconds = run_command(
                            role_command,
                            cwd=project_dir,
                            log_handle=log_handle,
                            env=env,
                        )

                        if return_code != 0:
                            role_status = "failed"
                            error = (
                                f"Role creation failed with exit code "
                                f"{return_code}."
                            )
                        else:
                            role_status = "ok"

                result = RunResult(
                    year=dataset.year,
                    model=model,
                    method=method,
                    task_status=task_status,
                    role_status=role_status,
                    task_seconds=round(task_seconds, 3),
                    role_seconds=round(role_seconds, 3),
                    task_csv=str(task_csv),
                    role_csv=str(role_csv),
                    log_file=str(log_file),
                    error=error,
                )
                results.append(result)

                write_manifest(
                    results,
                    output_dir / "experiment_manifest.csv",
                )

                if error:
                    print(f"ERROR: {error}")
                    if not args.continue_on_error:
                        print(
                            "Stopping. Use --continue-on-error to run "
                            "the remaining configurations."
                        )
                        return 1

    write_manifest(results, output_dir / "experiment_manifest.csv")

    successful = sum(
        result.task_status in {"ok", "skipped"}
        and result.role_status in {"ok", "skipped"}
        for result in results
    )
    failed = len(results) - successful

    print("\n" + "=" * 80)
    print("EXPERIMENT FINISHED")
    print("=" * 80)
    print("Configurations:", len(results))
    print("Successful    :", successful)
    print("Failed        :", failed)
    print("Manifest      :", output_dir / "experiment_manifest.csv")
    print("Configuration :", output_dir / "experiment_config.json")
    print("Logs          :", logs_dir)

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
