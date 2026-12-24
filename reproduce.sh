#!/usr/bin/env bash
# Recompute downstream results from the archived Task and Work Role mappings.
#
# Stage 1 uses data/role_costs.csv, the cost data of the first versions of the paper.
# Stage 2 uses the official cost data of official_costs_v2/. The costs, budgets, and
# plans of the paper are those of stage 2.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCENARIO_DIR="$ROOT/scenario"
DEFAULT_OUTPUT_DIR="$SCENARIO_DIR/output"
OUTPUT_ARG="$DEFAULT_OUTPUT_DIR"
CUSTOM_OUTPUT=false
CLEAN=false

usage() {
    cat <<'EOF'
Usage: ./reproduce.sh [--output-dir DIR] [--clean]

  --output-dir DIR  Write all regenerated results and LaTeX tables to DIR.
  --clean           Delete only this script's generated results in that DIR,
                    then exit. Archived mappings and judge labels are kept.
EOF
}

while (($#)); do
    case "$1" in
        --output-dir)
            if (($# < 2)) || [[ -z "$2" ]]; then
                echo "--output-dir requires a directory" >&2
                exit 2
            fi
            OUTPUT_ARG="$2"
            CUSTOM_OUTPUT=true
            shift 2
            ;;
        --clean) CLEAN=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ ! -d "$OUTPUT_ARG" && "$CLEAN" == true ]]; then
    echo "No output directory to clean: $OUTPUT_ARG"
    exit 0
fi
if [[ "$CLEAN" == false ]]; then
    mkdir -p -- "$OUTPUT_ARG"
fi
OUTPUT_DIR="$(cd -- "$OUTPUT_ARG" && pwd -P)"
if [[ "$ROOT/" == "$OUTPUT_DIR/"* ||
      "$OUTPUT_DIR" == "$DEFAULT_OUTPUT_DIR/all_models" ||
      "$OUTPUT_DIR" == "$DEFAULT_OUTPUT_DIR/all_models/"* ||
      "$OUTPUT_DIR" == "$DEFAULT_OUTPUT_DIR/analysis_results" ||
      "$OUTPUT_DIR" == "$DEFAULT_OUTPUT_DIR/latex_tables" ||
      "$OUTPUT_DIR" == "$ROOT/llm-annotation" ||
      "$OUTPUT_DIR" == "$ROOT/official_costs_v2" ||
      "$OUTPUT_DIR" == "$ROOT/official_costs_v2/"* ||
      "$OUTPUT_DIR" == "$ROOT/latex" ]]; then
    echo "Unsafe output directory: $OUTPUT_DIR" >&2
    exit 2
fi
if [[ "$OUTPUT_DIR" != "$DEFAULT_OUTPUT_DIR" ]]; then
    if [[ "$CLEAN" == true && ! -f "$OUTPUT_DIR/.reproduce-output" ]]; then
        echo "Refusing to clean an unmarked output directory: $OUTPUT_DIR" >&2
        exit 2
    fi
    CUSTOM_OUTPUT=true
else
    CUSTOM_OUTPUT=false
fi

if [[ "$CLEAN" == true ]]; then
    for name in batch_results_greedy batch_results_milp \
        results_greedy results_milp plot_greedy plot_milp work_role_breadth; do
        rm -rf -- "$OUTPUT_DIR/$name"
    done
    for name in revision_analyses sensitivity_tau_k parameter_sensitivity \
        consensus_42roles_rebuilt llm_judges second_revision; do
        rm -rf -- "$OUTPUT_DIR/analysis_results/$name"
    done
    rm -f -- "$OUTPUT_DIR/analysis_results/reproduced_judge_metrics.csv" \
        "$OUTPUT_DIR/analysis_results/llm_bridge_null.json"
    for name in t1485-top10 top10_work_roles ransomware_budget_results \
        mapping_audit null_model null_model_bridge sensitivity_tau_k \
        parameter_sensitivity cost_uncertainty judge_kappa bridge_judges; do
        rm -f -- "$OUTPUT_DIR/latex_tables/$name.tex"
    done
    if [[ "$CUSTOM_OUTPUT" == true ]]; then
        rm -rf -- "$OUTPUT_DIR/official_costs"
        rm -f -- "$OUTPUT_DIR/.reproduce-output"
    else
        rm -rf -- "$ROOT/official_costs_v2/results" "$ROOT/official_costs_v2/work"
    fi
    echo "Removed regenerated results from $OUTPUT_DIR"
    exit 0
fi

if [[ -n "${PYTHON_BIN:-}" ]]; then
    if [[ ! -x "$PYTHON_BIN" ]]; then
        echo "Specified Python environment missing: $PYTHON_BIN" >&2
        exit 1
    fi
else
    PYTHON_BIN="$SCENARIO_DIR/.venv/bin/python"
    if [[ ! -x "$PYTHON_BIN" ]]; then
        if ! command -v python3.12 >/dev/null 2>&1; then
            echo "Python 3.12 is required. Install it, then rerun ./reproduce.sh" >&2
            exit 1
        fi
        echo "Creating Python 3.12 environment in $SCENARIO_DIR/.venv"
        python3.12 -m venv "$SCENARIO_DIR/.venv"
    fi
    if ! "$PYTHON_BIN" -c 'import numpy, pandas, scipy, matplotlib, pulp, kneed, openpyxl' >/dev/null 2>&1; then
        echo "Installing the pinned dependencies from requirements-lock.txt"
        "$PYTHON_BIN" -m pip install -r "$ROOT/requirements-lock.txt"
        "$PYTHON_BIN" -m pip check
    fi
fi
if ! "$PYTHON_BIN" -c 'import sys; assert sys.version_info[:2] == (3, 12)' >/dev/null 2>&1; then
    echo "The selected Python environment must use Python 3.12: $PYTHON_BIN" >&2
    exit 1
fi
export PYTHON_BIN

cd "$SCENARIO_DIR"
export REPRODUCE_OUTPUT_DIR="$OUTPUT_DIR"
for path in data/role_costs.csv data/v2-2-0_nf_components.json \
    ../official_costs_v2/run.sh ../official_costs_v2/sources/oesm25nat.zip \
    '5- analysis_results/second_revision/revision2_analyses.ipynb' \
    ../llm-annotation/05_judges/judge_1048_pairs_embedding/prompt_variation/astra_A.csv \
    output/all_models/2024/tasks/scenario_tasks_2024_A_attack_bert.csv \
    output/all_models/2025/roles/enisa_roles_2025_C_attack_bert_details.csv \
    'output/analysis_results/attack_nice_embedding_variant_comparison/chatgpt 5.6/variant_comparison_candidates_evaluated.csv'; do
    if [[ ! -f "$path" ]]; then
        echo "Required archived input missing: $path" >&2
        exit 1
    fi
done
for year in 2024 2025; do
    for variant in A B C; do
        for model in attack_bert minilm; do
            for path in \
                "output/all_models/$year/tasks/scenario_tasks_${year}_${variant}_${model}.csv" \
                "output/all_models/$year/roles/enisa_roles_${year}_${variant}_${model}.csv" \
                "output/all_models/$year/roles/enisa_roles_${year}_${variant}_${model}_details.csv"; do
                if [[ ! -f "$path" ]]; then
                    echo "Required archived mapping missing: $path" >&2
                    exit 1
                fi
            done
        done
    done
done
if [[ "$CUSTOM_OUTPUT" == true ]]; then
    : > "$OUTPUT_DIR/.reproduce-output"
fi

TASKS_GLOB='output/all_models/*/tasks/scenario_tasks_*_*.csv'
ROLES_GLOB='output/all_models/*/roles/enisa_roles_*_details.csv'
BUDGETS='400000,500000,600000,700000,800000,900000,1000000,1250000,1500000,1750000,2000000,2250000,2500000,2750000,3000000,3250000,3500000,3750000,4000000,4250000,4500000,4750000,5000000'
COMMON=(--role-costs data/role_costs.csv --scenario RANSOMWARE \
    --task-alpha 0.7 --current-roles DD-WRL-004,DD-WRL-006 \
    --cost-scenario avg --coverage-mode hybrid)

for algorithm in greedy milp; do
    "$PYTHON_BIN" 3-Cost/threat_budget_coverage.py --batch \
        --scenario-tasks-glob "$TASKS_GLOB" \
        --task-role-glob "$ROLES_GLOB" \
        --role-costs data/role_costs.csv --batch-scenarios RANSOMWARE \
        --batch-budgets "$BUDGETS" --task-alpha 0.7 \
        --current-roles DD-WRL-004,DD-WRL-006 \
        --batch-algorithms "$algorithm" --batch-cost-scenarios avg \
        --batch-coverage-modes hybrid \
        --output-dir "$OUTPUT_DIR/batch_results_$algorithm"

    for year in 2024 2025; do
        for variant in A B C; do
            for model in attack_bert minilm; do
                tasks="output/all_models/$year/tasks/scenario_tasks_${year}_${variant}_${model}.csv"
                details="output/all_models/$year/roles/enisa_roles_${year}_${variant}_${model}_details.csv"
                "$PYTHON_BIN" 3-Cost/threat_budget_coverage.py \
                    --scenario-tasks "$tasks" --task-role "$details" \
                    "${COMMON[@]}" --budget 5000000 --algorithm "$algorithm" \
                    --target-coverages 50,75,80,90,95,100 \
                    --curve-budgets "$BUDGETS" \
                    --output-dir "$OUTPUT_DIR/results_$algorithm/$year/$variant/$model"
            done
        done
    done

    "$PYTHON_BIN" 3-Cost/plot_models_three_coverages.py \
        --algorithm "$algorithm" \
        --csv "$OUTPUT_DIR/batch_results_$algorithm/batch_experiments_$algorithm.csv" \
        --output-dir "$OUTPUT_DIR/plot_$algorithm"
done

"$PYTHON_BIN" 4-Analysis/work_role_breadth_analysis.py \
    --output-dir "$OUTPUT_DIR/work_role_breadth"
"$PYTHON_BIN" '5- analysis_results/run_sensitivity_tau_k.py'
"$PYTHON_BIN" '5- analysis_results/run_parameter_sensitivity.py'
"$PYTHON_BIN" '5- analysis_results/revision_analyses.py' \
    --repo-root "$ROOT" --monte-carlo-draws 200 \
    --output-dir "$OUTPUT_DIR/analysis_results/revision_analyses"
"$PYTHON_BIN" '5- analysis_results/recompute_judge_metrics.py'
bash "$ROOT/llm-annotation/scripts/rebuild_consensus_42roles.sh" \
    "$OUTPUT_DIR/analysis_results/consensus_42roles_rebuilt"
"$PYTHON_BIN" "$ROOT/llm-annotation/scripts/null_bridge.py" 1000 \
    --output "$OUTPUT_DIR/analysis_results/llm_bridge_null.json"
"$PYTHON_BIN" "$ROOT/llm-annotation/scripts/recompute_judge_analyses.py"
"$PYTHON_BIN" '5- analysis_results/render_paper_tables.py'

# Judge labels obtained with the second prompt (agreement, precision, consensus plan).
PYTHONHASHSEED=0 "$PYTHON_BIN" '5- analysis_results/second_revision_analyses.py' \
    --output-dir "$OUTPUT_DIR/analysis_results/second_revision"

echo "Stage 1 finished. Stage 2: official cost data (progress is written to log files)"
OFFICIAL_DIR="$ROOT/official_costs_v2"
RUN_DIR="$OFFICIAL_DIR"
if [[ "$CUSTOM_OUTPUT" == true ]]; then
    # Run in a temporary copy, so that the archived results are not modified.
    RUN_DIR="$(mktemp -d "$ROOT/.official_costs_run.XXXXXX")"
    cp -R "$OFFICIAL_DIR/sources" "$OFFICIAL_DIR/run.sh" "$OFFICIAL_DIR"/*.py "$RUN_DIR/"
fi
if ! PREVIOUS_RESULTS_DIR="$OUTPUT_DIR" bash "$RUN_DIR/run.sh"; then
    echo "The stage with the official cost data failed. See the log files in $RUN_DIR/results" >&2
    exit 1
fi
OFFICIAL_RESULTS="$OFFICIAL_DIR/results"
if [[ "$CUSTOM_OUTPUT" == true ]]; then
    OFFICIAL_RESULTS="$OUTPUT_DIR/official_costs"
    rm -rf -- "$OFFICIAL_RESULTS"
    mv -- "$RUN_DIR/results" "$OFFICIAL_RESULTS"
    cp -R "$RUN_DIR/data" "$OFFICIAL_RESULTS/data"
    rm -rf -- "$RUN_DIR"
fi

echo "Cost-independent results and results with the previous costs: $OUTPUT_DIR"
echo "Results of the paper with the official cost data: $OFFICIAL_RESULTS"
