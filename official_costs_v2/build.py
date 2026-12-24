"""Rebuild the US cost scenarios from the frozen source files."""
from pathlib import Path
from statistics import median
import csv, io, zipfile, hashlib
from decimal import Decimal as D, ROUND_HALF_UP
import openpyxl

HERE = Path(__file__).resolve().parent
SRC = HERE / 'sources'
OUT = HERE / 'data'
OUT.mkdir(exist_ok=True)

def read(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def write(name, rows):
    with (OUT/name).open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

def money(x):
    return x.quantize(D('0.01'), rounding=ROUND_HALF_UP)

archive = SRC/'oesm25nat.zip'
with zipfile.ZipFile(archive) as z:
    book = openpyxl.load_workbook(io.BytesIO(z.read('oesm25nat/national_M2025_dl.xlsx')), read_only=True, data_only=True)
    records = book.active.values
    header = next(records)
    wages = {}
    for values in records:
        row = dict(zip(header, values))
        if row['O_GROUP']=='detailed' and row['AREA_TITLE']=='U.S.' and row['I_GROUP']=='cross-industry':
            code = row['OCC_CODE']
            assert code not in wages
            wages[code] = row
assert wages['15-1212']['A_MEDIAN']==129180
e, = read(SRC/'ecec.csv')
assert D(e['wages']) + D(e['benefits']) == D(e['total'])
rate = (D(e['benefits'])-D(e['paid_leave']))/(D(e['wages'])+D(e['paid_leave']))
links = read(SRC/'crosswalk.csv')
proxy = {x['role_id']:x for x in read(SRC/'proxies.csv')}
# Roles for which only one of the occupations linked by the crosswalk is kept.
restrict = {x['role_id']:x for x in read(SRC/'restrict.csv')}
assert not proxy.keys() & restrict.keys()
old = read(HERE.parent/'data/role_costs.csv')
assert len(old)==len({r['role_id'] for r in old})==42
result, audit, comparison = [], [], []
fields = ('A_PCT10','A_MEDIAN','A_PCT90')
for orig in old:
    rid = orig['role_id']
    # An occupation chosen by the authors takes precedence over the crosswalk.
    matches = [] if rid in proxy else [x for x in links if rid in x['roles'].split(';')]
    if rid in restrict:
        matches = [x for x in matches if x['onet'][:7]==restrict[rid]['soc']]
    assert matches or rid in proxy, rid
    codes = sorted({x['onet'][:7] for x in matches}) if matches else [proxy[rid]['soc']]
    for code in codes:
        pairs = [x for x in matches if x['onet'][:7]==code]
        audit.append(dict(role_id=rid, role_name=orig['role_name'], soc=code,
                          title=wages[code]['OCC_TITLE'], onet=';'.join(p['onet'] for p in pairs),
                          sheet_rows=';'.join(p['row'] for p in pairs),
                          **{k:wages[code][k] for k in fields},
                          rationale=proxy[rid]['rationale'] if rid in proxy else 'Archived crosswalk, restricted. '+restrict[rid]['rationale'] if rid in restrict else 'Archived crosswalk'))
    values = [median([D(str(wages[c][k])) for c in codes]) for k in fields]
    assert 0 < values[0] < values[1] < values[2]
    r = {k:orig[k] for k in ('role_id','role_name','category')}
    r.update(mapped_job=' | '.join(wages[c]['OCC_TITLE'] for c in codes),
             salary_model='mapped' if matches else 'estimated')
    for key,v in zip(('min','avg','max'),values):
        r[key+'_salary']=v
    r['overhead']=round(rate,12)
    for key,v in zip(('min','avg','max'),values):
        r['cost_'+key]=money(v*(1+rate))
    r.update(confidence='Medium' if matches else 'Low',source_id='OEWS25_ECEC26',
             last_update='2026-12-22',notes='P10/P50/P90. '+('Author proxy' if rid in proxy else 'Restricted crosswalk' if rid in restrict else 'Crosswalk')+' SOC '+','.join(codes))
    result.append(r)
    comparison.append(dict(role_id=rid,name=r['role_name'],prior_source=orig['source_id'],
        old_salary=orig['avg_salary'],new_p50=values[1],old_rate=orig['overhead'],new_rate=r['overhead'],
        old_cost=orig['cost_avg'],new_cost=r['cost_avg'],delta=money(r['cost_avg']-D(orig['cost_avg'])),
        change_pct=money(100*(r['cost_avg']/D(orig['cost_avg'])-1))))
assert len(proxy)==10 and len(restrict)==2 and len(links)==23
write('role_costs.csv',result)
write('role_soc.csv',audit)
write('comparison.csv',comparison)
print('Rate',rate,'Initial cost',sum(r['cost_avg'] for r in result if r['role_id'] in ['DD-WRL-004','DD-WRL-006']))
# Archived crosswalk occupation of OG-WRL-006, used as the alternative in sensitivity.py.
write('legal_check.csv',[{k:wages['15-1299'][k] for k in ('OCC_CODE','OCC_TITLE',*fields)}])
