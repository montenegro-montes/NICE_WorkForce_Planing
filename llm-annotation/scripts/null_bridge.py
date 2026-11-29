import argparse,csv,json,random,collections,sys,os
import numpy as np
HERE=os.path.dirname(os.path.abspath(__file__))
def _root(marker):
    d=HERE
    for _ in range(5):
        if os.path.exists(os.path.join(d,marker)):return d
        d=os.path.dirname(d)
    raise SystemExit('cannot find '+marker)
ROOT=_root(os.path.join('data','v2-2-0_nf_components.json'))
CONSENSUS=os.path.join(HERE,'..','04_consensus','consensus_42roles','consensus_tasks.csv')
B=os.path.join(ROOT,'scenario','output','all_models','_cmp')+os.sep
nice=json.load(open(os.path.join(ROOT,'data','v2-2-0_nf_components.json')))
roles={e['element_identifier'] for e in nice['elements'] if e.get('element_type')=='work_role'}
t2r=collections.defaultdict(set)
for r in nice['relationships']:
    if str(r.get('relationship_identifier','')).strip().lower()!='projection':continue
    s,d=r['source_element_identifier'].strip(),r['dest_element_identifier'].strip()
    if '-WRL-' in s and d.startswith('T') and s in roles:t2r[d].add(s)
    elif s.startswith('T') and '-WRL-' in d and d in roles:t2r[s].add(d)
pool=sorted(t2r)  # tasks with >=1 role
RL=sorted(roles);ri={r:i for i,r in enumerate(RL)}
print(len(pool),'tasks with role',len(RL),'roles')
def score(m,ntech):
    """m: {tech:{task:score}} -> list of roles ordered; returns (order, nroles>0)"""
    cov=np.zeros(len(RL));sm=np.zeros(len(RL))
    for t,d in m.items():
        best={}
        for task,sc in d.items():
            for r in t2r.get(task,()):
                best[r]=max(best.get(r,0),sc)
        for r,sc in best.items():
            cov[ri[r]]+=1;sm[ri[r]]+=sc
    rs=0.6*cov/ntech+0.4*sm/ntech
    mean=np.divide(sm,cov,out=np.zeros_like(sm),where=cov>0)
    order=sorted(range(len(RL)),key=lambda i:(-rs[i],-cov[i],-mean[i],RL[i]))
    return order,int((cov>0).sum())
# embeddings observed
emb={}
for r in csv.DictReader(open(B+'ransom_tasks_attackbert.csv')):
    emb.setdefault((r['year'],r['variant']),collections.defaultdict(dict))[r['attack_id']][r['task_id']]=float(r['similarity_score'])
def overlap(o1,o2,k):return len(set(o1[:k])&set(o2[:k]))
for v in 'ABC':
    o={y:score(emb[(y,v)],len(emb[(y,v)])) for y in('2024','2025')}
    print('EMB',v,'roles',o['2024'][1],o['2025'][1],'top10',overlap(o['2024'][0],o['2025'][0],10),'top5',overlap(o['2024'][0],o['2025'][0],5))
# bridge observed
st=collections.defaultdict(set)
for r in csv.DictReader(open(B+'scenario_techniques.csv')):
    if r['scenario']=='RANSOMWARE':st[r['year']].add(r['attack_id'])
ct=collections.defaultdict(dict)
for r in csv.DictReader(open(CONSENSUS)):
    sc=1.0 if int(r['direct_votes'])>0 else 0.5
    d=ct[r['attack_id']];d[r['nice_task_id']]=max(d.get(r['nice_task_id'],0),sc)
obs={};br={}
for y in('2024','2025'):
    br[y]={t:ct[t] for t in sorted(st[y]) if t in ct}  # sorted: deterministic RNG consumption
    obs[y]=score(br[y],len(st[y]))
    print('BRIDGE',y,'techs',len(st[y]),'with tasks',len(br[y]),'roles>0',obs[y][1],'tasks/tech',np.mean([len(v) for v in br[y].values()]))
o10=overlap(obs['2024'][0],obs['2025'][0],10);o5=overlap(obs['2024'][0],obs['2025'][0],5)
print('BRIDGE observed top10',o10,'top5',o5)
rng=random.Random(7)
parser=argparse.ArgumentParser(description='Reproduce the LLM-bridge random-mapping baseline')
parser.add_argument('draws',nargs='?',type=int,default=1000)
parser.add_argument('--output',help='Optional JSON summary path')
args=parser.parse_args()
n=args.draws
if n<1:parser.error('draws must be positive')
c10=[];c5=[];rr=[]
for _ in range(n):
    o={}
    for y in('2024','2025'):
        m={}
        for t,d in br[y].items():
            sc=[d[k] for k in sorted(d)];rng.shuffle(sc)
            ts=rng.sample(pool,len(d));m[t]=dict(zip(ts,sc))
        o[y]=score(m,len(st[y]))
    c10.append(overlap(o['2024'][0],o['2025'][0],10));c5.append(overlap(o['2024'][0],o['2025'][0],5));rr.append((o['2024'][1],o['2025'][1]))
c10=np.array(c10);c5=np.array(c5)
print('null top10 mean',c10.mean(),'P>=',(c10>=o10).mean())
print('null top5 mean',c5.mean(),'P>=',(c5>=o5).mean())
print('null roles>0 mean',np.mean([a for a,b in rr]),np.mean([b for a,b in rr]))
if args.output:
    os.makedirs(os.path.dirname(os.path.abspath(args.output)),exist_ok=True)
    result={'draws':n,'seed':7,'observed_top10_overlap':o10,'observed_top5_overlap':o5,
            'null_top10_mean':float(c10.mean()),'p_null_top10_ge_observed':float((c10>=o10).mean()),
            'null_top5_mean':float(c5.mean()),'p_null_top5_ge_observed':float((c5>=o5).mean())}
    with open(args.output,'w',encoding='utf-8') as f:json.dump(result,f,indent=2)
