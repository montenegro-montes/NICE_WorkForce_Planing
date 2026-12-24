"""Pair only equal budgets. Initial workforce-only points differ in cost."""
from pathlib import Path
import pandas as pd
import numpy as np
import os,runpy

base=Path(__file__).resolve().parent
out=base/'results'
old=Path(os.environ.get('PREVIOUS_RESULTS_DIR',base.parent/'scenario/output'))
cost=pd.read_csv(base/'data/role_costs.csv').set_index('role_id')
assert cost.index.is_unique and len(cost)==42
for label in ['min','avg','max']:
    assert np.allclose(cost['cost_'+label],cost[label+'_salary']*(1+cost.overhead),rtol=0,atol=.005001)
keys=['algorithm','year','variant','model','budget']
def load(path):
    runs=pd.concat(pd.read_csv(path/f'batch_results_{a}/batch_experiments_{a}.csv') for a in ('greedy','milp'))
    assert len(runs)==576 and runs.status.eq('ok').all()
    assert (runs.total_spent<=runs.budget+.01).all()
    if path==out:
        sums=runs.total_role_ids.map(lambda x:cost.loc[x.split(';'),'cost_avg'].sum())
        assert np.allclose(sums,runs.total_spent,atol=.01,rtol=0)
    return runs[keys+['total_spent','hybrid_coverage_pct','selected_role_ids']].loc[runs.budget>=400000]
def roles(s):
    return set(s.split(';')) if isinstance(s,str) else set()
def jac(row):
    a,b=roles(row.selected_role_ids_old),roles(row.selected_role_ids_new)
    return len(a&b)/len(a|b) if a|b else 1
matched=load(old).merge(load(out),on=keys,suffixes=('_old','_new'),validate='1:1')
assert len(matched)==552
matched['delta_pp']=matched.hybrid_coverage_pct_new-matched.hybrid_coverage_pct_old
matched['jaccard']=matched.apply(jac,axis=1)
matched.to_csv(out/'fixed_budget.csv',index=False)
print(matched.groupby(['algorithm','model']).delta_pp.agg(['mean','median','min','max']))
def knees(folder):
    df=pd.read_csv(folder/'work_role_breadth/work_role_breadth_summary.csv')
    return df[['year','variant','kneedle_budget','total_workforce_cost_at_kneedle','kneedle_hybrid_coverage_pct','additional_selected_roles_at_kneedle']].rename(columns={'kneedle_budget':'budget','total_workforce_cost_at_kneedle':'spent','kneedle_hybrid_coverage_pct':'hc','additional_selected_roles_at_kneedle':'selected_role_ids'})
k=knees(old).merge(knees(out),on=['year','variant'],suffixes=('_old','_new'),validate='1:1')
assert len(k)==6
for idx,row in k.iterrows():
    cfg=matched.query("model=='attack_bert' and algorithm=='greedy' and year==@row.year and variant==@row.variant")
    for tag in ('old','new'):
        point=cfg[cfg.budget==row['budget_'+tag]].iloc[0]
        assert abs(point['hybrid_coverage_pct_'+tag]-row['hc_'+tag])<1e-6
        assert roles(point['selected_role_ids_'+tag])==roles(row['selected_role_ids_'+tag])
        assert abs(point['total_spent_'+tag]-row['spent_'+tag])<.01
        k.loc[idx,'n_'+tag]=len(roles(row['selected_role_ids_'+tag]))
        if tag=='old':
            k.loc[idx,'new_hc_at_old_budget']=point.hybrid_coverage_pct_new
            k.loc[idx,'delta_at_old_budget_pp']=point.delta_pp
            k.loc[idx,'jaccard_at_old_budget']=point.jaccard
k['jaccard_at_knees']=k.apply(jac,axis=1)
k.to_csv(out/'knees.csv',index=False)
print(k.drop(columns=['selected_role_ids_old','selected_role_ids_new']).round(3).to_string(index=False))
