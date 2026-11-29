# Независимая реализация (аналитик, Бабич А.А., 27.11.2026)
# Независимая реализация политики срочности по таблице правил README (не импортирует код проекта)
import csv, json, sys, datetime as dt, os
D=lambda s: dt.date.fromisoformat(s)
root=sys.argv[1]
def load(sc, ref, findings='findings.csv', assets='assets.csv'):
    p=os.path.join(root,'data/scenarios',sc)
    A={r['asset_id']:r for r in csv.DictReader(open(os.path.join(p,assets),encoding='utf-8-sig'))}
    F=list(csv.DictReader(open(os.path.join(p,findings),encoding='utf-8-sig')))
    R=json.load(open(os.path.join(p,ref),encoding='utf-8'))
    return A,F,R
def decide(a,f,R,calc):
    meta=R['metadata']; recs={r['cve_id']:r for r in R['records']}
    stale=(calc-D(meta['as_of_date'])).days>7
    r=recs.get(f['cve_id'])
    if r and r.get('kev_date_added') and D(r['kev_date_added'])>calc: r=dict(r,kev_status='unknown')  # KEV, добавленный позже даты расчёта, для этого среза неизвестен
    if r is None: kev='false' if meta['kev_catalog_complete'] else 'unknown'
    else: kev=r['kev_status']
    if stale and kev=='false': kev='unknown'
    epss=None
    if r and r.get('epss_probability') is not None and not stale:
        if not r.get('epss_date') or D(r['epss_date'])<=calc: epss=float(r['epss_probability'])
    exp=a['internet_exposed']; crit=a['criticality']
    cvss=f['cvss_score']; cvss=float(cvss) if cvss not in ('',None) else None
    incomplete = kev=='unknown' or epss is None or cvss is None or exp=='unknown' or crit=='unknown'
    E = exp in ('true','unknown'); C = crit in ('critical','unknown')
    cv = cvss if cvss is not None else 10.0; ep = epss if epss is not None else 0.10
    if kev=='true' and (E or C): rule,pr,d='R0','P0',1
    elif kev=='true': rule,pr,d='R1','P1',7
    elif kev=='unknown': rule,pr,d='R2','P1',7
    elif ep>=0.10 and E: rule,pr,d='R3','P1',7
    elif cv>=9.0 and C: rule,pr,d='R4','P1',7
    elif cv>=7.0 or ep>=0.01: rule,pr,d='R5','P2',30
    elif not incomplete: rule,pr,d='R6','P3',90
    else: rule,pr,d='R6U','P2',30
    due=D(f['first_seen'])+dt.timedelta(days=d)
    return dict(rule=rule,priority=pr,due=due.isoformat(),overdue=str(calc>due).lower(),
                kev_for_policy={'true':'true','false':'false','unknown':'unknown'}[kev],needs_clarification=str(incomplete).lower())
exp=list(csv.DictReader(open(os.path.join(root,'data/expected/expected_decisions.csv'),encoding='utf-8')))
mism=0
for e in exp:
    A,F,R=load(e['scenario'],e['reference'])
    f=[x for x in F if x['asset_id']==e['asset_id'] and x['cve_id']==e['cve_id'] and x['component']==e['component']]
    if len(f)!=1: print('NOTFOUND',e['scenario'],e['cve_id']); mism+=1; continue
    got=decide(A[e['asset_id']],f[0],R,D(e['calc_date']))
    diff={k:(e[k],got[k]) for k in got if e.get(k)!=got[k]}
    if diff: mism+=1; print(e['scenario'],e['asset_id'],e['cve_id'],diff,'|',e['comment'])
print('rows',len(exp),'mismatches',mism)
