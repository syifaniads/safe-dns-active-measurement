#!/usr/bin/env python3
"""Offline analysis of frozen DNSSEC measurements; no network calls."""
import argparse, hashlib, json, itertools, re
from pathlib import Path
from collections import defaultdict
import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from measurement_archive import MeasurementArchive

STATUS=['delegated-signed','island-signed','unsigned']
QT=['A','AAAA','NS','MX','TXT','DNSKEY']
EXPECTED=dict(zip(STATUS,[29,124,857]))
KEY=['domain','status','role','qtype','do']
PAIR=['domain','status','role','qtype']
ALPHA=.05

def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''): h.update(chunk)
    return h.hexdigest()
def bools(s): return s.astype(str).str.lower().isin(['true','1'])
def norm(s): return s.astype('string').str.strip().str.lower().str.replace(r'[ _]+','-',regex=True)
def col(df,*names):
    cols={re.sub(r'[^a-z0-9]','',str(c).lower()):c for c in df.columns}
    for n in names:
        if re.sub(r'[^a-z0-9]','',n.lower()) in cols:return cols[re.sub(r'[^a-z0-9]','',n.lower())]
    return None
def load(p):return pd.read_csv(p,low_memory=False)
def describe(v):
    x=pd.Series(v).dropna().astype(float); n=len(x)
    if not n:return dict(n=0,mean=np.nan,sd=np.nan,median=np.nan,q1=np.nan,q3=np.nan,iqr=np.nan,min=np.nan,max=np.nan,p90=np.nan,p95=np.nan)
    q=x.quantile([.25,.5,.75,.9,.95],interpolation='linear')
    return dict(n=n,mean=x.mean(),sd=x.std(ddof=1),median=q[.5],q1=q[.25],q3=q[.75],iqr=q[.75]-q[.25],min=x.min(),max=x.max(),p90=q[.9],p95=q[.95])
def summary(df,groups,metrics):
    rows=[]
    for k,g in df.groupby(groups,dropna=False,sort=True):
        k=k if isinstance(k,tuple) else (k,)
        for m in metrics:
            if m in g:rows.append(dict(zip(groups,k))|{'metric':m,'n_planned':len(g)}|describe(g[m]))
    return pd.DataFrame(rows)
def holm(pvals,m):
    # Keep preplanned family size even when some tests are ineligible.
    order=sorted(range(len(pvals)),key=lambda i:pvals[i]); out=[np.nan]*len(pvals); last=0
    for j,i in enumerate(order):
        last=max(last,min(1.,(m-j)*pvals[i]));out[i]=last
    return out
def adjust(rows,m):
    inds=[i for i,r in enumerate(rows) if pd.notna(r.get('p_raw',np.nan))]
    for i,p in zip(inds,holm([rows[i]['p_raw'] for i in inds],m)):rows[i]['p_holm']=p;rows[i]['reject']=bool(p<ALPHA)
def dunn(groups):
    x=np.concatenate(groups); ranks=stats.rankdata(x); n=len(x); _,counts=np.unique(x,return_counts=True)
    variance=n*(n+1)/12-np.sum(counts.astype(float)**3-counts)/(12*(n-1)); offsets=np.cumsum([0]+[len(v) for v in groups]); means=[ranks[offsets[i]:offsets[i+1]].mean() for i in range(3)]
    rows=[]
    for i,j in itertools.combinations(range(3),2):
        z=(means[i]-means[j])/np.sqrt(variance*(1/len(groups[i])+1/len(groups[j])))
        rows.append(dict(group_a=STATUS[i],group_b=STATUS[j],z=z,p_raw=2*stats.norm.sf(abs(z))))
    adjust(rows,3);return rows

def verify(archive):
    root=archive.root
    expected={}
    for line in (root/'checksums.sha256').read_text().splitlines():
        digest,name=line.split(maxsplit=1);name=name.lstrip('*').strip();require(Path(name).name==name,'Invalid checksum path');require(sha(root/name)==digest,'Checksum mismatch: '+name);expected[name]=digest
    for name in ['logical_observations.csv','domain_main.csv','domain_paired_do.csv','domain_diagnostics.csv','paired_do.csv','rr_wire_sizes.csv','coverage_audit.csv','transport_attempts.csv','manifest.json','progress.json']:
        filename=archive.path(name).name
        require(filename in expected,'Missing checksum: '+filename)
    return expected

def infrastructure(ep,domains):
    parent={d:d for d in domains}
    def find(x):
        while parent[x]!=x: parent[x]=parent[parent[x]];x=parent[x]
        return x
    def union(x,y):parent[find(x)]=find(y)
    ip=col(ep,'endpoint_ip','authoritative_ip','ip'); ns=col(ep,'authoritative_ns','ns'); require(ip is not None,'Endpoint IP column absent')
    for c in [ip,ns]:
        if not c:continue
        for _,g in ep.dropna(subset=[c]).assign(_v=lambda x:x[c].astype(str).str.lower().str.strip().str.rstrip('.')).groupby('_v'):
            d=g.domain.unique();
            if not len(d) or not str(g[c].iloc[0]).strip():continue
            for other in d[1:]:union(d[0],other)
    roots={d:find(d) for d in domains}; sizes=pd.Series(roots).value_counts(); ns_known=ep.assign(_known=ep[ns].fillna('').str.strip().ne('') if ns else False).groupby('domain')._known.all()
    return pd.DataFrame({'domain':list(roots),'component_size':[sizes[roots[d]] for d in roots],'ns_metadata_complete':[bool(ns_known.get(d,False)) for d in roots]})

def run(a):
    root=a.measurement.resolve(); out=a.out.resolve();require(out!=root and root not in out.parents,'Output must be outside measurement');out.mkdir(parents=True,exist_ok=True)
    require(not any(out.iterdir()) or a.overwrite,'Output not empty; use new folder or --overwrite')
    def save(name,df):df.to_csv(out/(name+'.csv'),index=False)
    archive=MeasurementArchive(root)
    hashes=verify(archive)
    manifest=json.loads(archive.path('manifest.json').read_text())
    require(sha(a.endpoints)==manifest['endpoint_sha256'],'Endpoint hash mismatch')

    def load_measurement(name):
        data=load(archive.path(name))
        data.columns=archive.analysis_columns(data.columns)
        return data
    o=load_measurement('logical_observations.csv');require(len(o)==31232 and o.obs_id.is_unique,'Logical observation count/ID mismatch');require(not o.duplicated(KEY+['endpoint_label']).any(),'Duplicate logical key')
    for k in ['analysis_included','tc','cname_present','composition_complete','response_valid']:
        o[k]=bools(o[k])
    require(o.groupby('role').size().to_dict()=={'diagnostic_any':3904,'diagnostic_negative':3904,'main':23424},'Role counts mismatch')
    valid=o[o.analysis_included].copy();require(valid.af.notna().all() and np.allclose(valid.af,valid.response_bytes/valid.query_bytes,rtol=1e-12),'AF mismatch')
    require(not o.loc[~o.analysis_included & ~bools(o['natural_apex_nxdomain']), 'af'].notna().any(),'Unexpected AF outside analysis')
    d=load_measurement('domain_main.csv').rename(columns={'dnssec_status':'status'}); diag=load_measurement('domain_diagnostics.csv').rename(columns={'dnssec_status':'status'}); p=load_measurement('domain_paired_do.csv'); ep=load(a.endpoints); ep=ep.rename(columns={col(ep,'domain','fqdn'):'domain'});ep.domain=ep.domain.str.lower().str.rstrip('.')
    require(len(d)==12120 and not d.duplicated(KEY).any(),'Domain main count mismatch'); require(len(diag)==4040 and len(p)==8080 and not p.duplicated(PAIR).any(),'Diagnostic/paired count mismatch')
    domains=d[['domain','status']].drop_duplicates();require(domains.status.value_counts().to_dict()==EXPECTED and domains.domain.is_unique,'Domain status mismatch');require(len(ep)==1952 and set(ep.domain)==set(domains.domain) and ep.groupby('domain').size().between(1,2).all(),'Endpoint counts mismatch')
    # Verify exported aggregates against logical rows.
    full=pd.concat([d,diag],ignore_index=True); g=valid.groupby(KEY).agg(n=('af','size'),maximum=('af','max'),average=('af','mean')).reset_index(); check=full.merge(g,on=KEY,how='left',validate='one_to_one');require((check.endpoints_valid==check.n.fillna(0)).all(),'Valid endpoint count mismatch');
    for x,y in [('max_observed_af','maximum'),('mean_observed_af','average')]:require(np.allclose(check[x],check[y],equal_nan=True),'Domain aggregate mismatch '+x)
    z=valid.pivot(index=PAIR+['endpoint_label'],columns='do',values=['af','response_bytes']).dropna().reset_index(); z.columns=[x if y=='' else f'{x}_{y}' for x,y in z.columns];z['delta_af']=z.af_1-z.af_0;z['delta_response_bytes']=z.response_bytes_1-z.response_bytes_0
    gg=z.groupby(PAIR).agg(n=('delta_af','size'),mean_da=('delta_af','mean'),max_da=('delta_af','max'),mean_ds=('delta_response_bytes','mean'),max_ds=('delta_response_bytes','max')).reset_index();c=p.merge(gg,on=PAIR,how='left',validate='one_to_one');require((c.n_paired_endpoints==c.n.fillna(0)).all(),'Paired count mismatch')
    for x,y in [('mean_delta_af','mean_da'),('max_delta_af','max_da'),('mean_delta_response_bytes','mean_ds'),('max_delta_response_bytes','max_ds')]:require(np.allclose(c[x],c[y],equal_nan=True),'Paired aggregate mismatch '+x)
    save('coverage_by_cell',load_measurement('coverage_audit.csv'));save('missing_reasons',o.assign(reason=o.error.fillna('NO_ERROR')).groupby(['status','role','qtype','do','analysis_included','reason']).size().rename('n').reset_index());save('paired_coverage',p.groupby(['status','role','qtype']).n_paired_endpoints.agg(domains='size',domains_with_pairs=lambda x:(x>0).sum(),domains_without_pairs=lambda x:(x==0).sum(),endpoint_pairs='sum').reset_index())
    save('rm2_descriptive',summary(d,['status','qtype','do'],['max_observed_af','mean_observed_af','max_response_bytes','mean_response_bytes']))
    save('rm3_paired_descriptive',summary(p[p.role=='main'],['status','qtype'],['mean_delta_af','max_delta_af','mean_delta_response_bytes','max_delta_response_bytes']))
    save('rm3_diagnostics',summary(diag,['status','role','qtype','do'],['max_observed_af','mean_observed_af','max_response_bytes','mean_response_bytes']));save('rm3_diagnostic_pairs',summary(p[p.role!='main'],['status','role','qtype'],['mean_delta_af','max_delta_af','mean_delta_response_bytes','max_delta_response_bytes']))
    # Domain-level composition: averages of complete included endpoint responses.
    complete=valid[~valid.tc & valid.composition_complete].copy(); sections=['header_bytes','question_bytes','answer_bytes','authority_bytes','additional_bytes']; types=['rrsig_wire_bytes','dnskey_wire_bytes','nsec_wire_bytes','nsec3_wire_bytes','opt_wire_bytes']; require(np.allclose(complete[sections].sum(axis=1),complete.response_bytes),'Section reconciliation failed')
    for k in sections+types:complete[k+'_fraction']=complete[k]/complete.response_bytes
    comp=complete.groupby(KEY)[sections+types+['response_bytes']+[k+'_fraction' for k in sections+types]].mean().reset_index();save('rm3_composition_domain',comp);save('rm3_composition_summary',summary(comp,['status','role','qtype','do'],sections+types+[k+'_fraction' for k in sections+types]))
    rr=load_measurement('rr_wire_sizes.csv'); r=rr[bools(rr.composition_complete)&~bools(rr.natural_apex_nxdomain)]; require((r.rr_wire_bytes==r.owner_wire_bytes+r.rr_header_bytes+r.rdata_bytes).all(),'RR wire mismatch'); rr_dom=r.groupby(KEY+['rrtype','section']).rr_wire_bytes.agg(rr_count='size',mean_individual_rr_bytes='mean',total_rr_bytes='sum').reset_index();save('rm3_individual_rr_domain',rr_dom);save('rm3_individual_rr_summary',summary(rr_dom,['status','role','qtype','do','rrtype','section'],['mean_individual_rr_bytes','rr_count','total_rr_bytes']))
    for attr in ['semantics','denial_mechanism','crypto_algorithm_family']:
        f=valid.groupby(KEY+[attr],dropna=False).af.mean().reset_index();save('rm3_'+attr,summary(f,['status','role','qtype','do',attr],['af']))
    infra=infrastructure(ep,domains.domain);save('infrastructure_component_sizes',infra); independent=infra.loc[(infra.component_size==1)&infra.ns_metadata_complete,'domain'];
    sensitivity=[]
    for name,sub,metric in [('mean_af',d,'mean_observed_af'),('max_af',d,'max_observed_af'),('one_valid_endpoint',d[d.endpoints_valid==1],'max_observed_af'),('two_valid_endpoints',d[d.endpoints_valid==2],'max_observed_af'),('tc0',d,'max_complete_af'),('no_alias',d,'max_no_alias_af'),('no_sharing_observed',d[d.domain.isin(independent)],'max_observed_af')]:
        sensitivity.append(summary(sub,['status','qtype','do'],[metric]).assign(scenario=name))
    save('rm2_sensitivity',pd.concat(sensitivity,ignore_index=True)); ss=[]
    pm=p[p.role=='main'];
    for name,sub,metric in [('mean',pm,'mean_delta_af'),('max_signed',pm,'max_delta_af'),('one_pair',pm[pm.n_paired_endpoints==1],'mean_delta_af'),('two_pairs',pm[pm.n_paired_endpoints==2],'mean_delta_af'),('tc0',pm,'mean_complete_delta_af'),('no_alias',pm,'mean_no_alias_delta_af'),('no_sharing_observed',pm[pm.domain.isin(independent)],'mean_delta_af')]:ss.append(summary(sub,['status','qtype'],[metric]).assign(scenario=name))
    save('rm3_sensitivity',pd.concat(ss,ignore_index=True))
    # Explicit per-cell assumption review, not a blanket automatic approval.
    decisions=[]; kw=[]; wp=[]; post=[]
    approvals={}
    if a.assumptions:
        for row in load(a.assumptions).to_dict('records'):
            require(row['decision'] in ['approve','withhold'] and isinstance(row['reason'],str) and row['reason'].strip(),'Invalid assumption decision');approvals[(row['family'],row['qtype'],row['status'])]=row
    def approve(f,q,s):
        k=(f,q,s); row=approvals.get(k,{});decisions.append(dict(family=f,qtype=q,status=s,decision=row.get('decision','withhold'),reason=row.get('reason','Independence / symmetry not yet documented')));return row.get('decision')=='approve'
    for q in QT:
        groups=[d.loc[(d.status==s)&(d.qtype==q)&(d.do==1),'max_observed_af'].dropna().to_numpy() for s in STATUS]; n=sum(map(len,groups)); ok=approve('KW',q,'ALL'); row=dict(qtype=q,n_delegated=len(groups[0]),n_island=len(groups[1]),n_unsigned=len(groups[2]),H=np.nan,epsilon_squared=np.nan,p_raw=np.nan,p_holm=np.nan,reason='')
        if min(map(len,groups))<10:row['reason']='group below 10'
        elif np.ptp(np.concatenate(groups))==0:row['reason']='all values tied';row['H']=0;row['epsilon_squared']=0
        else:
            H,pv=stats.kruskal(*groups);row.update(H=H,epsilon_squared=max(0,(H-3+1)/(n-3)));row['p_raw']=pv if ok else np.nan;row['reason']='tested' if ok else 'assumptions not approved'
        kw.append(row)
    adjust(kw,6)
    for row in kw:
        if row.get('reject'):
            q=row['qtype']; groups=[d.loc[(d.status==s)&(d.qtype==q)&(d.do==1),'max_observed_af'].dropna().to_numpy() for s in STATUS];post += [dict(qtype=q,**x) for x in dunn(groups)]
    for s,q in itertools.product(STATUS,QT):
        x=pm.loc[(pm.status==s)&(pm.qtype==q),'mean_delta_af'].dropna().to_numpy();rank=stats.rankdata(abs(x));plus=rank[x>0].sum();minus=rank[x<0].sum();nz=np.count_nonzero(x);ok=approve('WP',q,s);row=dict(status=s,qtype=q,n=len(x),n_nonzero=nz,n_zero=len(x)-nz,R_plus=plus,R_minus=minus,rank_biserial=(plus-minus)/(plus+minus) if plus+minus else np.nan,p_raw=np.nan,p_holm=np.nan,reason='')
        if nz<10:row['reason']='fewer than 10 nonzero differences'
        elif not ok:row['reason']='assumptions not approved'
        else:row['p_raw']=stats.wilcoxon(x,zero_method='pratt',alternative='two-sided',method='approx').pvalue;row['reason']='tested; normal approximation with Pratt ties/zeros'
        wp.append(row)
    adjust(wp,18);save('rm2_kruskal_wallis',pd.DataFrame(kw));save('rm2_dunn',pd.DataFrame(post,columns=['qtype','group_a','group_b','z','p_raw','p_holm','reject']));save('rm3_wilcoxon_pratt',pd.DataFrame(wp));save('assumption_review',pd.DataFrame(decisions))
    # RM1: don't infer excluded domains' classification from eligibility.
    rm1_notes=[]
    if a.frame:
        f=load(a.frame); dc=col(f,'Domain','fqdn');require(dc and len(f)==1056 and f[dc].nunique()==1056,'RM1 frame mismatch'); sc=a.rm1_status_col or col(f,'final_status','dnssec_status','Status'); require(sc in f,'RM1 status column not found'); values=norm(f[sc]).fillna('missing'); freq=values.value_counts(dropna=False).rename_axis('status').reset_index(name='n');freq['denominator']=1056;freq['percent']=freq.n/1056*100;save('rm1_status_profile',freq)
        reported_statuses=set(STATUS+['bogus','indeterminate','unresolved/excluded'])
        if not set(values).issubset(reported_statuses):
            rm1_notes.append('Status column incomplete/noncanonical; select audited full-frame status, never classify missing as unsigned')
        for name,aliases in [('reachability',('reachability','network_reachability','authoritative_reachability')),('evidence',('evidence_status','evidence_sufficiency','classification_evidence'))]:
            c=col(f,*aliases)
            if c:
                t=f[c].fillna('missing').value_counts().rename_axis('category').reset_index(name='n');t['denominator']=1056;t['percent']=100*t.n/1056;save('rm1_'+name,t)
            else:rm1_notes.append('RM1 '+name+' column not identified')
    else:rm1_notes.append('Full 1056-domain frame not supplied')
    # Plots use domain as unit and retain DO conditions separately.
    for q in QT:
        for do in (0,1):
            groups=[d.loc[(d.status==s)&(d.qtype==q)&(d.do==do),'max_observed_af'].dropna().to_numpy() for s in STATUS]
            fig,ax=plt.subplots(figsize=(7,4));
            for s,v in zip(STATUS,groups):
                if len(v):ax.step(np.sort(v),np.arange(1,len(v)+1)/len(v),where='post',label=f'{s} (n={len(v)})')
            ax.set(xlabel='Maximum observed AF',ylabel='ECDF',title=f'{q} | DO={do}');ax.legend(fontsize=8);fig.tight_layout();fig.savefig(out/f'ecdf_{q}_DO{do}.png',dpi=180);plt.close(fig)
            fig,ax=plt.subplots(figsize=(7,4));ax.boxplot(groups,tick_labels=STATUS);ax.set(ylabel='Maximum observed AF',title=f'{q} | DO={do}');fig.tight_layout();fig.savefig(out/f'box_{q}_DO{do}.png',dpi=180);plt.close(fig)
        groups=[pm.loc[(pm.status==s)&(pm.qtype==q),'mean_delta_af'].dropna() for s in STATUS];fig,ax=plt.subplots(figsize=(7,4));ax.boxplot(groups,tick_labels=STATUS);ax.axhline(0,ls='--');ax.set(ylabel='Mean paired ΔAF',title=q);fig.tight_layout();fig.savefig(out/f'paired_{q}.png',dpi=180);plt.close(fig)
    for q in QT:
        x=comp[(comp.role=='main')&(comp.qtype==q)].groupby(['status','do'])[[k+'_fraction' for k in sections]].mean();ax=x.plot(kind='bar',stacked=True,figsize=(8,4));ax.set(ylabel='Mean domain-level byte fraction',title=q);ax.legend([k.replace('_bytes','') for k in sections],fontsize=8);ax.figure.tight_layout();ax.figure.savefig(out/f'composition_{q}.png',dpi=180);plt.close(ax.figure)
    report=dict(observations=len(o),included=len(valid),not_included=len(o)-len(valid),kw_executed=sum(r['reason']=='tested' for r in kw),wp_executed=sum(r['reason'].startswith('tested') for r in wp),rm1_notes=rm1_notes,pending=['Matched Triplets caliper 5%/10% need locked membership and Tranco ranks','Provider categories need audited metadata','DNSKEY bit length comparison needs domain-level metadata join','RM4 empirical synthesis and functional self-audit','Independent dig/PCAP calibration and C1.8 identity evidence not established by this pipeline'],input_hashes=hashes,endpoint_sha256=sha(a.endpoints),analysis_script_sha256=sha(Path(__file__)),frame_sha256=sha(a.frame) if a.frame else None,assumptions_sha256=sha(a.assumptions) if a.assumptions else None)
    (out/'analysis_manifest.json').write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!='input_hashes'},indent=2));print('OFFLINE_ANALYSIS_PASS (structural checks; not methodological certification)')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--measurement',type=Path,required=True);p.add_argument('--endpoints',type=Path,required=True);p.add_argument('--frame',type=Path);p.add_argument('--rm1-status-col');p.add_argument('--out',type=Path,required=True);p.add_argument('--assumptions',type=Path);p.add_argument('--overwrite',action='store_true');run(p.parse_args())
