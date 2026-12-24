"""Cross-check cost-dependent analyses and render only their table fragments."""
from pathlib import Path
import os,runpy
import pandas as pd
import numpy as np
base=Path(__file__).resolve().parent
out=base/'results'
os.environ['REPRODUCE_OUTPUT_DIR']=str(out)
analysis=out/'analysis_results'
cost=analysis/'revision_analyses'
nb=out/'revision2/analysis'
ref=pd.read_csv(out/'knees.csv')
det=pd.read_csv(cost/'cost_deterministic.csv')
assert len(det)==6 and det.excl_hc.notna().all()
strict=pd.read_csv(analysis/'second_revision/baseline.csv')
for r in ref.itertuples():
    d=det[(det.year==r.year)&(det['var']==r.variant)].iloc[0]
    j=strict[(strict.year==r.year)&(strict.variant==r.variant)].iloc[0]
    assert d.base_knee==j.knee==r.budget_new
    assert abs(d.base_hc-r.hc_new)<1e-6 and abs(j.hc-r.hc_new)<.00501
    assert set(j.roles.split(';'))==set(r.selected_role_ids_new.split(';'))
for f,n in [(cost/'cost_montecarlo_raw.csv',1200),(nb/'A3_staffing_fixed.csv',24),
            (nb/'A3_staffing_random_raw.csv',6000),(nb/'A4_cost_correlated_raw.csv',12000),
            (analysis/'sensitivity_tau_k/sensitivity_summary.csv',24),
            (analysis/'parameter_sensitivity/parameter_sensitivity_results.csv',36),
            (out/'assumptions.csv',42),(out/'fixed_budget.csv',552)]:
    frame=pd.read_csv(f)
    assert len(frame)==n,(f,len(frame))
    print(f.name,n,'rows, missing knees',frame.knee.isna().sum() if 'knee' in frame else 'n/a')
mc=pd.read_csv(nb/'A4_cost_correlated_raw.csv')
assert (mc.groupby(['cfg','rho']).size()==500).all()
mc.groupby(['cfg','rho']).agg(knee_median=('knee','median'),mean_jaccard=('jacc','mean'),fixed_hc_p05=('HCfix',lambda x:x.quantile(.05)),fixed_hc_p95=('HCfix',lambda x:x.quantile(.95))).to_csv(nb/'A4_summary.csv')
m=runpy.run_path(str(base.parent/'scenario/5- analysis_results/render_paper_tables.py'))
dest=out/'latex_tables'
dest.mkdir(exist_ok=True)
for name in ['ransomware_budget_results','sensitivity_tau_k','parameter_sensitivity','cost_uncertainty']:
    table=m['complete_tabular'](name,m['TABLES'][name]())
    assert 'nan' not in table.lower()
    (dest/(name+'.tex')).write_text(table)
print('Verified six central plans and rendered four tables.')
