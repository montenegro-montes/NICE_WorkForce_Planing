#!/usr/bin/env bash
# v2 (2026-11-27): sin el paso A (las tecnicas de 2024 ya estan en roles_*_2024).
# Uso (desde la raiz llm-annotation/, UN solo modelo a la vez; las carpetas se crean en 03_model_runs/):
#   bash scripts/run_ransomware.sh openai:llama3.1:8b roles_llama roles_llama_2024 roles_llama_new
#   bash scripts/run_ransomware.sh openai:qwen2.5:14b roles_qwen14 roles_qwen14_2024 roles_qwen14_new
# B) reintenta (con --max-roles 9 --seed 1) las tecnicas ransomware que quedaron sin roles, en las carpetas de 2025 y 2024
# C) los otros 30 roles (42 en total), por bloques, para las tecnicas ransomware 2024+2025
set -e
MODEL="$1"; D25="$2"; D24="$3"; NEW="$4"
cd "$(dirname "$0")"   # run from scripts/ (bridge_roles.py lives here)
RUNS=../03_model_runs
D25="$RUNS/$D25"; D24="$RUNS/$D24"; NEW="$RUNS/$NEW"
export OPENAI_API_KEY=${OPENAI_API_KEY:-ollama} OPENAI_BASE_URL=${OPENAI_BASE_URL:-http://localhost:11434/v1}
UNION="T1003,T1003.001,T1012,T1016,T1018,T1021.001,T1021.002,T1027,T1027.002,T1027.013,T1033,T1036,T1036.005,T1037,T1039,T1041,T1046,T1047,T1048.002,T1048.003,T1055,T1056,T1057,T1059,T1059.001,T1059.003,T1059.005,T1068,T1069,T1070.004,T1071,T1071.001,T1071.002,T1072,T1078,T1078.002,T1078.003,T1080,T1082,T1083,T1087,T1090,T1095,T1102,T1105,T1106,T1110,T1112,T1113,T1119,T1120,T1124,T1132.001,T1133,T1134,T1135,T1136,T1140,T1189,T1190,T1197,T1199,T1210,T1213,T1217,T1218.003,T1219,T1480,T1480.001,T1480.002,T1484.001,T1485,T1486,T1489,T1490,T1491.001,T1497,T1499,T1518,T1529,T1530,T1537,T1539,T1543.003,T1547,T1547.004,T1548,T1548.002,T1554,T1555,T1555.003,T1560,T1560.001,T1566,T1566.001,T1566.002,T1567,T1567.002,T1568,T1569.002,T1570,T1572,T1573.001,T1588.005,T1614,T1614.001,T1620,T1622,T1650,T1652"
for OLD in "$D25" "$D24"; do
echo "== B) reintento de tecnicas sin roles en $OLD"
python3 - "$OLD" "$UNION" <<'PY'
import csv, glob, sys
d, union = sys.argv[1], set(sys.argv[2].split(","))
roles = {r["attack_id"] for r in csv.DictReader(open(glob.glob(d + "/*_roles.csv")[0]))}
fd = glob.glob(d + "/*.done")[0]
lines = open(fd).read().split()
empty = {l[2:] for l in lines if l.startswith("R:")} & union - roles
open(fd, "w").write("\n".join(l for l in lines if not (l.startswith("R:") and l[2:] in empty)) + "\n")
open(d + "/retry.txt", "w").write(",".join(sorted(empty)))
print(len(empty), "tecnicas a reintentar:", ",".join(sorted(empty)))
PY
RETRY=$(cat "$OLD/retry.txt")
if [ -n "$RETRY" ]; then python3 bridge_roles.py run --model "$MODEL" --techniques "$RETRY" --out "$OLD" --max-roles 9 --seed 1 --workers 2; fi
done
echo "== C) los otros 30 roles"
python3 bridge_roles.py run --model "$MODEL" --techniques "$UNION" --roles new --role-blocks 12 --out "$NEW" --workers 2
echo "TERMINADO $MODEL"
