"""Supplementary offline analysis from metadata_final_review.zip.
No DNS requests. Reads archive only; writes a separate output directory.
Usage: python analyze_metadata_supplement.py --archive metadata_final_review.zip --out results/analysis/metadata_supplement
"""
import argparse, base64, hashlib, ipaddress, json, zipfile
from pathlib import Path
import pandas as pd
import numpy as np

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--archive",required=True,type=Path)
    ap.add_argument("--out",required=True,type=Path)
    args=ap.parse_args()
    out=args.out
    out.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(args.archive) as z:
        def read(n): return pd.read_csv(z.open(n),low_memory=False)
        f=read("frame_metadata.csv")
        e=read("dataset_b_endpoints.csv")
        c=read("c1_matching_results/domain_cohort.csv")
        t=read("c1_matching_results/matched_triplets.csv")
        s=read("c1_preflight/main_01/selected_endpoints_draft.csv")
        m=read("results/field_measurement/main_02_wire_audit/domain_main.csv")
        d=read("results/field_measurement/main_02_wire_audit/domain_paired_do.csv")
        k=read("master_b7_complete/dnskey_observations.csv")
        hist=read("c3_analysis/sensitivity_attributes_01/historical_attribute_profile.csv")
    def require(ok,msg):
        if not ok: raise ValueError(msg)
    def save(df,name): df.to_csv(out/name,index=False)
    def norm(x):return str(x).strip().lower().rstrip(".")
    def status(x):return norm(x).replace(" ","-")
    def ep(a,b,c,d):return (norm(a),status(b),str(ipaddress.ip_address(c)),norm(d))
    E={ep(*r) for r in e[["domain","status","endpoint_ip","authoritative_ns"]].itertuples(index=False,name=None)}
    S={ep(*r) for r in s[["Domain","Final_Classification","IP","Nameserver"]].itertuples(index=False,name=None)}
    require(len(f)==1056 and f.Domain.is_unique,"Frame size/uniqueness")
    require(len(e)==len(E)==1952 and len(s)==len(S)==1952 and E==S,"Endpoint identity mismatch")
    require(not e.duplicated(["domain","endpoint_ip"]).any(),"Duplicate IP per domain")
    require(s.Final_Status.eq("PREFLIGHT_VALID").all(),"Invalid preflight")
    require(len(c)==1010 and c.Domain.is_unique and set(c.Domain)==set(e.domain)==set(f.loc[f.Dataset_B_Eligible.eq(True),"Domain"]),"Cohort mismatch")
    fm=f.set_index("Domain")
    require(c.Status.map(status).eq(c.Domain.map(fm.Final_Classification).map(status)).all(),"Status mismatch")
    require(e.status.map(status).eq(e.domain.map(fm.Final_Classification).map(status)).all(),"Endpoint status mismatch")
    require(e.groupby("domain").size().eq(c.set_index("Domain").Selected_Endpoint_Count).all(),"Endpoint count mismatch")
    require(c.Tranco_Rank.fillna(-1).eq(c.Domain.map(fm.Tranco_Rank).fillna(-1)).all(),"Rank mismatch")
    require(f.B10_Bogus_Status.eq("NOT_CONFIRMED_IN_B8").all() and f.B8_Bogus_Confirmed.eq(0).all(),"Review Bogus evidence before mapping")
    require(f.Final_Classification.eq(f.B10_Implementation_Status).all(),"Review final implementation status")
    require(f.loc[f.Final_Classification.eq("unresolved/excluded"),"Classification_Status"].isin(["NO_UDP_SOA","NO_COMPLETE_CHILD_EVIDENCE","NO_DELEGATION_AUTHENTICATED","PARENT_REVIEW","EVIDENCE_REVIEW"]).all(),"Unrecognized exclusion evidence")
    labels={"delegated signed":"Delegated-Signed","island-signed":"Island-Signed","unsigned":"Unsigned","unresolved/excluded":"Indeterminate"}
    f["rm1_status"]=f.Final_Classification.map(labels)
    require(f.rm1_status.notna().all(),"Unknown classification")
    def profile(series,order=None):
        counts=series.value_counts(dropna=False)
        if order is not None: counts=counts.reindex(order,fill_value=0)
        return pd.DataFrame({"category":counts.index,"count":counts.values,"denominator":len(series),"percent":100*counts.values/len(series)})
    save(profile(f.rm1_status,["Delegated-Signed","Island-Signed","Unsigned","Bogus","Indeterminate"]),"rm1_status_profile_verified.csv")
    for col in ["B3_Status","Classification_Status","B10_Resolution_Status","B10_Bogus_Status"]:
        save(profile(f[col]),"rm1_"+col.lower()+".csv")
    # Replay locked matching in ascending anchor rank, lexical tie break.
    cc=c.loc[c.Tranco_Rank.gt(0)]
    pools={st:{r.Domain:r.Tranco_Rank for r in cc[cc.Status.eq(st)].itertuples()} for st in ["island-signed","unsigned"]}
    pairs=[]
    for r in cc[cc.Status.eq("delegated signed")].sort_values(["Tranco_Rank","Domain"]).itertuples():
        picks=[]
        for pool in pools.values():
            avail=[(abs(rank-r.Tranco_Rank),dom) for dom,rank in pool.items() if abs(rank-r.Tranco_Rank)/r.Tranco_Rank<=.1]
            picks.append(min(avail)[1] if avail else None)
        if all(picks):
            pairs.append((r.Domain,*picks))
            for pool,dom in zip(pools.values(),picks):del pool[dom]
    roles=["Delegated","Island","Unsigned"]
    require(t.Triplet.is_unique and len(t)==len(pairs) and set(pairs)==set(t[roles].itertuples(index=False,name=None)),"Matching replay mismatch")
    for role in roles:
        require(t[role].is_unique and t[role+"_Rank"].eq(t[role].map(fm.Tranco_Rank)).all(),"Triplet rank/uniqueness mismatch")
    rel=t[["Island_Relative_Pct","Unsigned_Relative_Pct"]].max(axis=1)
    require(rel.le(10).all() and rel.le(5).eq(t.Subset_5pct.eq(1)).all(),"Caliper mismatch")
    def summary(x):
        x=x.dropna()
        return dict(n=len(x),median=x.median(),q1=x.quantile(.25),q3=x.quantile(.75),mean=x.mean(),min=x.min(),max=x.max())
    rows=[]; contrast=[]; counts=[]
    for cal,tt in [(10,t),(5,t[t.Subset_5pct.eq(1)])]:
        long=tt.melt(id_vars=["Triplet"],value_vars=roles,var_name="group",value_name="domain")
        for typ,source,keys,metrics,primary in [
            ("RM2",m,["qtype","do"],["max_observed_af","mean_observed_af","max_response_bytes","mean_response_bytes"],"max_observed_af"),
            ("RM3",d[d.role.eq("main")],["qtype"],["mean_delta_af","max_delta_af","mean_delta_response_bytes","max_delta_response_bytes"],"mean_delta_af")]:
            a=long.merge(source,on="domain",validate="one_to_many")
            for cell,g in a.groupby(keys):
                cell=cell if isinstance(cell,tuple) else (cell,)
                fixed=dict(zip(keys,cell))
                good=g[g[primary].notna()]
                full=good.groupby("Triplet").size().loc[lambda x:x.eq(3)].index
                good=good[good.Triplet.isin(full)]
                common=dict(caliper=cal,analysis=typ,**fixed)
                counts.append(dict(**common,planned_triplets=len(tt),complete_triplets=len(full)))
                for metric in metrics:
                    for role in roles:
                        rows.append(dict(**common,metric=metric,group=role,**summary(good.loc[good.group.eq(role),metric])))
                    w=good.pivot(index="Triplet",columns="group",values=metric).reindex(columns=roles)
                    for left,right in [("Delegated","Unsigned"),("Island","Unsigned"),("Delegated","Island")]:
                        contrast.append(dict(**common,metric=metric,contrast=left+" minus "+right,**summary(w[left]-w[right])))
    save(pd.DataFrame(rows),"matched_triplet_descriptive.csv")
    save(pd.DataFrame(contrast),"matched_triplet_within_contrasts.csv")
    save(pd.DataFrame(counts),"matched_triplet_coverage.csv")
    # Historical unique key material; RSA modulus bit length, ECDSA curve bits,
    # not DNSKEY wire length. Unknown algorithms are not guessed.
    keys=k.drop_duplicates(["Domain","Key_RDATA_SHA256"]).copy()
    def keybits(row):
        try:
            b=base64.b64decode(row.Public_Key_B64,validate=True)
            alg=int(row.Algorithm)
            if alg in [5,7,8,10]:
                if not b:return None
                n=b[0]; offset=1
                if n==0:
                    if len(b)<3:return None
                    n=int.from_bytes(b[1:3],"big");offset=3
                if n<=0 or offset+n>=len(b):return None
                return int.from_bytes(b[offset+n:],"big").bit_length()
            if alg==13 and len(b)==64:return 256
            if alg==14 and len(b)==96:return 384
        except (ValueError,TypeError):pass
        return None
    keys["key_bits"]=keys.apply(keybits,axis=1)
    keys["status"]=keys.Domain.map(fm.Final_Classification)
    keys["in_sample"]=keys.Domain.isin(c.Domain)
    keys["metric_basis"]=keys.Algorithm.map(lambda a:"RSA modulus" if a in [5,7,8,10] else "ECDSA curve" if a in [13,14] else "unknown")
    save(keys[["Domain","Algorithm","Algorithm_Name","Key_RDATA_SHA256","key_bits","metric_basis","status","in_sample"]],"historical_unique_key_lengths.csv")
    save(keys.groupby(["status","in_sample","Algorithm","metric_basis","key_bits"],dropna=False).agg(unique_domain_keys=("Domain","size"),domains=("Domain","nunique")).reset_index(),"historical_key_length_summary.csv")
    per=keys[keys.in_sample].groupby("Domain").agg(historical_key_count=("Key_RDATA_SHA256","size"),historical_algorithms=("Algorithm",lambda x:"|".join(map(str,sorted(set(x))))),historical_key_bits=("key_bits",lambda x:"|".join(map(str,sorted(set(x.dropna().astype(int))))))).reset_index()
    per=per.rename(columns={"Domain":"domain"})
    j=m.merge(per,on="domain",how="left",validate="many_to_one")
    j["historical_algorithms"]=j.historical_algorithms.fillna("Unknown")
    j["historical_key_bits"]=j.historical_key_bits.replace("","Unknown").fillna("Unknown")
    # No fabricated provider labels. Historical evidence, not proof of active-run configuration.
    attrs=[]
    for attr in ["historical_algorithms","historical_key_bits","historical_key_count"]:
        for (st,qt,do,val),g in j.groupby(["dnssec_status","qtype","do",attr],dropna=False):
            attrs.append(dict(status=st,qtype=qt,do=do,attribute=attr,category=val,**summary(g.max_observed_af)))
    save(pd.DataFrame(attrs),"historical_key_attribute_af.csv")
    save(hist[hist.attribute.eq("DNS provider")],"provider_metadata_availability.csv")
    result=dict(frame=len(f),sample=len(c),endpoints=len(E),endpoint_identity_match=True,
                triplets_10=len(t),triplets_5=int(t.Subset_5pct.sum()),matching_replay_match=True,
                historical_unique_domain_keys=len(keys),historical_key_domains=int(keys.Domain.nunique()),
                historical_key_domains_outside_sample=int(keys.loc[~keys.in_sample,"Domain"].nunique()),
                provider_labels="not verified",inference="not performed; descriptive supplement",
                limitations=["Independent dig/PCAP calibration not established","Matching replay checks ranks in supplied archive, not independent original Tranco snapshot provenance","Historical key material is not proof of current configuration","Provider category metadata absent; do not infer operator ownership from hostname alone"],
                archive_sha256=hashlib.sha256(args.archive.read_bytes()).hexdigest())
    (out/"metadata_manifest.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result,indent=2))
if __name__=="__main__":main()
