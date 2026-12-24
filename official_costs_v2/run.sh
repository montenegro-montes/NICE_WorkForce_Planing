#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
base=$PWD
root=$(dirname "$base")
py="${PYTHON_BIN:-$root/scenario/.venv/bin/python}"
# build.py needs openpyxl to read the workbook of the wage statistics.
builder="${BUILDER_PYTHON:-$py}"
if ! "$builder" -c 'import openpyxl' >/dev/null 2>&1; then builder=python3; fi
if ! "$builder" -c 'import openpyxl' >/dev/null 2>&1; then
    echo "openpyxl is missing. Run ./reproduce.sh or set BUILDER_PYTHON" >&2
    exit 1
fi
if command -v shasum >/dev/null 2>&1; then sha=(shasum -a 256); else sha=(sha256sum); fi
"${sha[@]}" -c sources/SHA256SUMS
"${sha[@]}" -c sources/MODEL_SHA256SUMS
"$builder" build.py
export PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg MPLCONFIGDIR="$base/.mpl"
if [[ "${1:-}" == "--check" ]]; then
    cmp data/role_costs.csv work/scenario/data/role_costs.csv
    cmp data/role_costs.csv work/data/role_costs.csv
    "$py" compare.py
    "$py" sensitivity.py
    "$py" verify.py
    exit 0
fi
export REPRODUCE_OUTPUT_DIR="$base/results"
out=$REPRODUCE_OUTPUT_DIR
mkdir -p "$out/analysis_results" work/scenario/{data,output} work/data
for path in web-force llm-annotation scenario/output/all_models scenario/3-Cost scenario/data/v2-2-0_nf_components.json; do
    if [[ ! -e work/$path ]]; then ln -s "$root/$path" "work/$path"; fi
done
cp data/role_costs.csv work/scenario/data/
cp data/role_costs.csv work/data/
cd work/scenario
"$py" "$root/scenario/5- analysis_results/revision_analyses.py" --repo-root "$base/work" --output-dir "$out/analysis_results/revision_analyses" --monte-carlo-draws 200 > "$out/uncertainty.log" 2>&1 &
uncertainty=$!
export OUTPUT_DIR="$out" PYTHON_BIN="$py"
sed -n '/^TASKS_GLOB=/,/^done$/p' "$root/reproduce.sh" > "$base/work/batch.sh"
sed 's|3-Cost/plot_models_three_coverages.py|../plot_usd.py|g' "$base/work/batch.sh" > "$base/work/batch_usd.sh"
sed 's/€/USD /g' 3-Cost/plot_models_three_coverages.py > "$base/work/plot_usd.py"
bash -eu "$base/work/batch_usd.sh" > "$out/batch.log" 2>&1 &
batch=$!
cd "$base"
"$py" analyse.py > "$out/analysis.log" 2>&1
"$py" -u revision2.py > "$out/revision2.log" 2>&1 &
revision=$!
wait "$batch"
"$py" compare.py
"$py" sensitivity.py
wait "$uncertainty"
wait "$revision"
"$py" verify.py
