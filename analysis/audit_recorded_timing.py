#!/usr/bin/env python3
"""Read-only audit of local receive gaps and field pre-exchange UTC timestamps."""
import argparse, json, sqlite3
from datetime import datetime
from pathlib import Path

from measurement_archive import MeasurementArchive


def load(p):
    return json.loads(p.read_text())


def utc(s):
    d = datetime.fromisoformat(s.replace('Z', '+00:00'))
    if d.tzinfo is None:
        raise ValueError('Timestamp missing timezone')
    return d.timestamp()


def summarize(rows, gap, ipgap, tolerance):
    last = {}; prev = None; count = 0; stats = {}
    for label, ip, t in rows:
        count += 1
        for k, old, limit in [('global', prev, gap), ('same_ip', last.get(ip), ipgap)]:
            if old is None:
                continue
            s = stats.setdefault(k, dict(comparisons=0, minimum_seconds=None, below_nominal=0, below_tolerance=0, negative=0, examples=[]))
            delta = t-old
            s['comparisons'] += 1
            s['minimum_seconds'] = delta if s['minimum_seconds'] is None else min(delta,s['minimum_seconds'])
            s['below_nominal'] += delta < limit-0.000001
            s['negative'] += delta < 0
            if delta < limit-tolerance-0.000001:
                s['below_tolerance'] += 1
                if len(s['examples']) < 10:
                    s['examples'].append({'attempt':label,'gap_seconds':round(delta,6),'required_seconds':limit})
        prev=t; last[ip]=t
    for s in stats.values():
        s['minimum_seconds']=round(s['minimum_seconds'],6)
    return dict(attempts=count,tolerance_seconds=tolerance,intervals=stats)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--local',type=Path,required=True)
    p.add_argument('--measurement',type=Path,required=True)
    p.add_argument('--instrument',type=Path,required=True)
    a=p.parse_args()
    archive=MeasurementArchive(a.measurement)
    m=archive.manifest()
    local=load(a.local/'transport_summary.json')
    historical_digest=archive.verify_instrument(a.instrument,m)
    if historical_digest != local['instrument_sha256']:
        raise SystemExit('Historical instrument hash differs from local validation')
    g,ig=m['global_gap_seconds'],m['per_ip_gap_seconds']
    ev=load(a.local/'fixture_events.json'); cases=load(a.local/'transport_cases.json')
    attempts={}
    for c in cases:
        for at in c['attempts']:
            k=(at['qname'].rstrip('.')+'.',at['transport'],at['raw_query_b64'])
            if k in attempts: raise SystemExit('Ambiguous local transaction match')
            attempts[k]=at
    if len(ev)!=len(attempts): raise SystemExit('Local attempt count mismatch')
    local_send=[]; local_recv=[]
    for i,e in enumerate(ev,1):
        at=attempts.pop((e['name'],e['transport'],e['query_b64']))
        label=f"{i}:{e['name']}:{e['transport']}"
        local_send.append((label,e['ip'],utc(at['timestamp_utc'])))
        local_recv.append((label,e['ip'],float(e['t'])))
    with sqlite3.connect(archive.path('checkpoint.private.sqlite3').resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        db.execute('PRAGMA query_only=ON')
        # Commit order, not sorted wall clock; do not hide backward timestamps.
        table='dns_transactions' if archive.migrated else 'attempts'
        query=f"SELECT rowid,json_extract(data,'$.ip'),json_extract(data,'$.timestamp_utc') FROM {table} ORDER BY rowid"
        records=((rowid,ip,utc(t)) for rowid,ip,t in db.execute(query))
        field=summarize(records,g,ig,0.001)
    result=dict(instrument_sha256=historical_digest,local_original_status=local['status'],local_receive=summarize(local_recv,g,ig,local['receive_gap_tolerance_seconds']),local_pre_exchange=summarize(local_send,g,ig,0.001),field_pre_exchange=field,limitations=['UTC timestamps recorded immediately after Pacer.wait, before exchange, not actual packet send time','UTC millisecond precision and wall-clock adjustment can affect gaps; 1 ms rounding allowance','Field rowid approximates insertion order; overwritten attempts or resume boundaries cannot be independently reconstructed','Local receive timestamp includes scheduling and parsing delay; not send-side evidence','Does not change original validation status or modify any research files'])
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()
