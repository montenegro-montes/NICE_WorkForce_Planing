"""Rebase the notebook calculations on the validated OEWS coverage values."""
import os,json,re
from pathlib import Path
import pandas as pd
base = Path(__file__).resolve().parent
os.environ['CISO_ROOT']=str(base/'work')
nb = json.loads((base.parent/'scenario/5- analysis_results/second_revision/revision2_analyses.ipynb').read_text())
ref = pd.read_csv(base/'results/work_role_breadth/work_role_breadth_summary.csv')
destination=base/'results/revision2'
destination.mkdir(exist_ok=True)
os.chdir(destination)
context={'oews_hc':{(r.year,r.variant):r.kneedle_hybrid_coverage_pct for r in ref.itertuples()}}
for i in [3,5,7,9,11,15]:
    code=''.join(nb['cells'][i]['source'])
    if i==5:
        code=re.sub(r'^PUB=.*$', 'PUB=oews_hc',code,flags=re.M)
    if i==9:
        # Reference budget and number of roles of the 2024-A plan with these costs.
        assert code.count('B0=1.25e6')==1 and code.count('rk[:7]')==1
        code=code.replace('B0=1.25e6','B0=p0.knee()').replace('rk[:7]','rk[:len(base)]').replace('static, top 7','static, same number of roles')
        code=code.replace('limited to 1.25M','limited to the reference budget')
        code=code.replace('B0-320000','B0-p0.init()').replace('published plan','OEWS plan')
        code=code.replace('f.greedy(B0); cnt','f.greedy(FULL[k].knee()); cnt').replace('of 7,','roles,')
        code=re.sub(r'    for n,al in .*items\(\):',"    for n,al in {'crosswalk only':RC.index[RC.salary_model!='estimated']}.items():",code)
        code=code.replace("RC.salary_model[r]!='direct'","RC.salary_model[r]=='estimated'").replace('on non-direct','on proxies')
    if i==15:
        assert code.count('/1.5694')==1 and code.count('/1.15')==1 and code.count('rk[:7]')==1
        code=code.replace('/1.5694',"/(p.c['PD-WRL-003']/1e5)").replace('/1.15',"/(p.c['IO-WRL-005']/1e5)").replace('rk[:7]','rk[:len(base)]')
    exec(compile(code,f'notebook_cell_{i}','exec'),context)
    if i==9:
        for r in ref.itertuples():
            key=(r.year,r.variant)
            assert set(context['FSEL'][key])==set(r.additional_selected_roles_at_kneedle.split(';'))
            assert context['FULL'][key].knee()==r.kneedle_budget
