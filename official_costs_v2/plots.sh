#!/bin/bash
set -eu
cd "$(dirname "$0")"
export MPLCONFIGDIR="$PWD/.mpl" MPLBACKEND=Agg
sed 's/€/USD /g' ../scenario/3-Cost/plot_models_three_coverages.py > work/plot_usd.py
for alg in greedy milp; do
    ../scenario/.venv/bin/python work/plot_usd.py --algorithm "$alg" --csv "results/batch_results_$alg/batch_experiments_$alg.csv" --output-dir "results/plot_$alg"
done
