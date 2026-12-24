"""Sensitivity of the central scenario to proxies and benefit conventions."""
import sys
from pathlib import Path
import pandas as pd
base = Path(__file__).resolve().parent
root=base.parent
sys.path.insert(0,str(root/'web-force'))
import threat_budget_coverage as t
e=pd.read_csv(base/'sources/ecec.csv').iloc[0]
rate=(e.benefits-e.paid_leave)/(e.wages+e.paid_leave)
rates={'central':rate,'omit_supplemental':(e.benefits-e.paid_leave-e.supplemental)/(e.wages+e.paid_leave),
       'raw_hourly_ratio':e.benefits/e.wages,'crosswalk_only':rate,'legal_alternative':rate,'proxy_p10':rate,'proxy_p90':rate}
init=['DD-WRL-004','DD-WRL-006']
reference=pd.read_csv(base/'results/knees.csv')
grid=sorted(pd.read_csv(base/'results/fixed_budget.csv').budget.unique())
rows=[]
for r in reference.itertuples():
    folder=root/'scenario/output/all_models'/str(r.year)
    token=f'{r.year}_{r.variant}_attack_bert'
    tasks,roles,c=t.load_inputs(folder/f'tasks/scenario_tasks_{token}.csv',folder/f'roles/enisa_roles_{token}_details.csv',base/'data/role_costs.csv')
    for test,h in rates.items():
        rc=c.copy()
        if test.startswith('proxy_'):
            mask=rc.salary_model=='estimated'
            rc.loc[mask,'avg_salary']=rc.loc[mask,'min_salary' if test=='proxy_p10' else 'max_salary']
        if test=='legal_alternative':
            rc.loc[rc.role_id=='OG-WRL-006','avg_salary']=pd.read_csv(base/'data/legal_check.csv').A_MEDIAN.item()
        rc['cost_avg']=(rc.avg_salary*(1+h)).round(2)
        p=t.prepare_problem(tasks,roles,rc,'RANSOMWARE',cost_scenario='avg',exclude_estimated_costs=test=='crosswalk_only')
        ic=sum(p['role_cost'][x] for x in init)
        curve=t.budget_curve(p,[0]+[x-ic for x in grid if x>ic],algorithm='greedy',coverage_mode='hybrid',current_roles=init,task_alpha=.7)
        curve['budget']=curve['total_budget']
        b=t.kneedle_saturation_point(curve,'hybrid_coverage_pct')['budget']
        row=dict(year=r.year,variant=r.variant,test=test,rate=h,knee=b,fixed_budget=r.budget_new)
        for key,budget in [('knee',b),('fixed',r.budget_new)]:
            plan=t.optimize_greedy(p,budget-ic,'hybrid',init,.7)
            ids={v['role_id'] for v in plan.selected_roles}
            if test=='crosswalk_only':
                assert not ids.intersection(rc.loc[rc.salary_model=='estimated','role_id'])
            row[key+'_roles']=';'.join(sorted(ids))
            row[key+'_hc']=plan.final_hybrid_coverage_pct
        if test=='central':
            assert b==r.budget_new and abs(row['knee_hc']-r.hc_new)<1e-6
        row['fixed_delta_pp']=row['fixed_hc']-r.hc_new
        rows.append(row)
df=pd.DataFrame(rows)
df.to_csv(base/'results/assumptions.csv',index=False)
print(df.groupby('test').fixed_delta_pp.agg(['min','max']))
