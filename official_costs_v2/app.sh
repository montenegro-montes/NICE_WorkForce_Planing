#!/bin/bash
# Open the web-force application with the official costs, without changing the original data.
set -euo pipefail
cd "$(dirname "$0")"
base=$PWD
root=$(dirname "$base")
app="$base/work/app"
mkdir -p "$app/web-force" "$app/data"
cp "$root"/web-force/*.py "$app/web-force/"
cp data/role_costs.csv "$app/data/role_costs.csv"
if [[ -f "$root/data/company_state.json" ]]; then
    cp "$root/data/company_state.json" "$app/data/company_state.json"
fi
for f in all_models v2-2-0_nf_components.json; do ln -sfn "$root/data/$f" "$app/data/$f"; done
cd "$app/web-force"
exec "$root/web-force/.venv/bin/python" -m streamlit run app.py --server.address 127.0.0.1 --server.port 8504
