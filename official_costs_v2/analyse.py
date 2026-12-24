"""Run independent checks in an isolated tree with the same archived mappings."""
import os, sys, subprocess
from pathlib import Path
import pandas as pd

base = Path(__file__).resolve().parent
src = base.parent/'scenario'
tree = base/'work/scenario'
out = base/'results'
os.environ.update(REPRODUCE_OUTPUT_DIR=str(out), MPLCONFIGDIR=str(base/'.mpl'), MPLBACKEND='Agg', PYTHONHASHSEED='0')
analysis = '5- analysis_results'
def run(file, replacements, *args):
    code = (src/file).read_text()
    for before, after in replacements:
        assert code.count(before)==(3 if before=="initial_cost_matches_320000" else 1), before
        code = code.replace(before,after)
    script = tree/file
    script.parent.mkdir(exist_ok=True,parents=True)
    script.write_text(code)
    subprocess.run([sys.executable,str(script),*args],check=True,cwd=tree)

costs = pd.read_csv(base/'data/role_costs.csv').set_index('role_id')
initial = round(costs.loc[['DD-WRL-004','DD-WRL-006'],'cost_avg'].sum(),2)
run('4-Analysis/work_role_breadth_analysis.py',[
    ('320_000.0',str(initial)),('initial_cost_matches_320000', 'initial_cost_matches_oews'),('"cost_scenario": "average"','"cost_scenario": "central_p50"')],
    '--output-dir',out/'work_role_breadth')
summary = out/'work_role_breadth/work_role_breadth_summary.csv'
df = pd.read_csv(summary)
assert len(df)==6 and df.configuration_consistent.all()
expected = {(r.year,r.variant):(r.kneedle_budget/1e6,r.total_workforce_cost_at_kneedle,
    r.additional_selected_role_count_at_kneedle,round(r.kneedle_hybrid_coverage_pct,1)) for r in df.itertuples()}
print(expected,flush=True)
run(analysis+'/run_sensitivity_tau_k.py', [('report(summary), encoding=', '"Baseline validated against the new OEWS runs. See the accompanying CSV files.", encoding=')])
run(analysis+'/run_parameter_sensitivity.py', [('    validate_baseline(alpha_cache)','    TABLE_9.update('+repr(expected)+')\n    validate_baseline(alpha_cache)'),
    ('report, encoding=', '"Baseline validated against the new OEWS runs. See the accompanying CSV file.", encoding=')])
# The plan of 2024-A must match the one obtained above with these costs, not the published plan.
case = df[(df.year==2024)&(df.variant=='A')].iloc[0]
case_roles = sorted(case.additional_selected_roles_at_kneedle.split(';'))
run(analysis+'/second_revision_analyses.py',[
    ('!= CASE_STUDY or KNEES[(2024, "A")] != 1.25e6',f'!= set({case_roles!r}) or KNEES[(2024, "A")] != {float(case.kneedle_budget)}'),
    ('differs from the seven roles in the paper','differs from work_role_breadth'),
    ('Baseline check (must match Tables 6 and 7 of the paper)','OEWS central scenario'),
    ('the plan of the paper','the OEWS plan')], '--parts','A','--output-dir',out/'analysis_results/second_revision')
