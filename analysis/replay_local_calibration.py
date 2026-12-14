#!/usr/bin/env python3
"""Offline replay of the two archived loopback PCAPs. No network I/O."""
import argparse, base64, csv, hashlib, json, re, struct
from pathlib import Path
from datetime import datetime, timezone
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from decode_dns_response import parse_response, wire_composition

PORT = 15353
SILENT = 15354


def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def sections(w):
    """Actual wire byte spans, including compressed owner and encoded RDATA."""
    if len(w)<12: raise ValueError('short header')
    _,_,qd,an,ns,ar=struct.unpack_from('!6H',w)
    pos=12; out={'header':12,'question':0,'answer':0,'authority':0,'additional':0}; rr=[]
    for _ in range(qd):
        start=pos; _,used=dns.name.from_wire(w,pos); pos+=used+4
        if pos>len(w): raise ValueError('short question')
        out['question']+=pos-start
    for sec,count in [('answer',an),('authority',ns),('additional',ar)]:
        for _ in range(count):
            start=pos; owner,used=dns.name.from_wire(w,pos); pos+=used
            typ,cls,ttl,rdlen=struct.unpack_from('!HHIH',w,pos); pos+=10+rdlen
            if pos>len(w): raise ValueError('short RR')
            out[sec]+=pos-start; rr.append({'section':sec,'owner':owner.to_text(),'type':dns.rdatatype.to_text(typ),'bytes':pos-start,'rdata_bytes':rdlen})
    if pos!=len(w) or sum(out.values())!=len(w): raise ValueError('wire reconciliation failed')
    return {'sections':out,'rr':rr,'total':pos}

def cases():
    for z in ['unsigned.test','rsa.test','ecdsa.test']:
        for do in (0,1):
            for qt in ['A','AAAA','NS','MX','TXT','DNSKEY']:
                yield (z+'_'+qt+'_'+str(do),z+'.',qt,do,1232,PORT,'NODATA' if z=='unsigned.test' and qt=='DNSKEY' else 'POSITIVE')
            yield (z+'_NODATA_'+str(do),'onlyv4.'+z+'.','AAAA',do,1232,PORT,'NODATA')
            yield (z+'_NXDOMAIN_'+str(do),'absent.'+z+'.','A',do,1232,PORT,'NXDOMAIN')
    yield ('local_tc512','fixture.unsigned.test.','TXT',0,512,PORT,'TC')
    yield ('local_timeout','timeout.test.','A',0,1232,SILENT,'TIMEOUT')

def semantic(q,w,expected):
    if w is None: return expected=='TIMEOUT'
    m=dns.message.from_wire(w)
    if not q.is_response(m) or m.flags&dns.flags.RD or not m.flags&dns.flags.AA: return False
    if expected=='TC': return bool(m.flags&dns.flags.TC)
    if m.flags&dns.flags.TC:return False
    if expected=='NXDOMAIN': return m.rcode()==dns.rcode.NXDOMAIN
    if m.rcode()!=dns.rcode.NOERROR:return False
    if expected=='NODATA':return not m.answer and any(rr.rdtype==dns.rdatatype.SOA for rr in m.authority)
    return expected=='POSITIVE' and any(rr.rdtype==q.question[0].rdtype for rr in m.answer)

def packets(path):
    data=path.read_bytes()
    if data[:4]!=b'\xd4\xc3\xb2\xa1' or len(data)<24 or struct.unpack_from('<I',data,20)[0]!=1:
        raise ValueError('Expected classic little-endian Ethernet PCAP, as in archived fixtures')
    pos=24; out=[]
    while pos<len(data):
        sec,us,cap,orig=struct.unpack_from('<IIII',data,pos); pos+=16
        b=data[pos:pos+cap]; pos+=cap
        if len(b)!=cap or cap!=orig or len(b)<42 or b[12:14]!=b'\x08\x00': raise ValueError('Unexpected or truncated Ethernet frame')
        h=(b[14]&15)*4; off=14+h
        if b[14]>>4!=4 or h<20 or b[23]!=17 or b[26:34]!=b'\x7f\x00\x00\x01'*2 or struct.unpack_from('!H',b,20)[0]&0x3fff: raise ValueError('Unexpected non-loopback or fragmented/non-UDP packet')
        sp,dp,ul,_=struct.unpack_from('!HHHH',b,off); iplen=struct.unpack_from('!H',b,16)[0]
        if ul<8 or iplen!=h+ul or len(b)<off+ul or not ({sp,dp}&{15353,15354}): raise ValueError('UDP length/port mismatch')
        w=b[off+8:off+ul]; m=dns.message.from_wire(w)
        out.append(dict(frame=len(out)+1,sp=sp,dp=dp,wire=w,m=m,ts=sec+us/1e6,response=bool(m.flags&dns.flags.QR)))
    return out

def raw_spans(w):
    # Separate length-only parser, compression pointer occupies two bytes.
    def skip(i):
        while True:
            n=w[i]; i+=1
            if not n:return i
            if n&0xc0==0xc0:
                if i>=len(w):raise ValueError('short pointer')
                return i+1
            if n>63:raise ValueError('bad label')
            i+=n
            if i>=len(w):raise ValueError('short label')
    counts=struct.unpack_from('!4H',w,4); i=12; sizes={'header':12}; records=[]
    for s,n in zip(('question','answer','authority','additional'),counts):
        start=i
        for _ in range(n):
            r=i;i=skip(i)
            if s=='question':i+=4;continue
            typ,cls,ttl,rdlen=struct.unpack_from('!HHIH',w,i);i+=10+rdlen
            if i>len(w):raise ValueError('short RR')
            records.append((s,typ,i-r,rdlen))
        sizes[s]=i-start
    if i!=len(w):raise ValueError('wire mismatch')
    return sizes,records

def one(items,label):
    if len(items)!=1:raise ValueError(f'{label}: expected one packet, got {len(items)}')
    return items[0]

def replay(root, folder, pcap):
    ps=packets(pcap); used=set(); rows=[]
    summary=json.loads((folder/'audit_summary.json').read_text()); meta=json.loads((folder/'run_metadata.json').read_text())
    assert sha(pcap)==summary['pcap_sha256'] and sha(folder/'attempts.jsonl')==summary['attempts_sha256']==meta['attempts_sha256']
    assert sha(root/'minilab/calibrate_minilab.py')==summary['script_sha256']==meta['script_sha256']
    attempts=[json.loads(x) for x in (folder/'attempts.jsonl').read_text().splitlines()]
    assert [x['case'] for x in attempts]==[x[0] for x in cases()]
    for a in attempts:
        qwire=base64.b64decode(a['query_wire']); raw=base64.b64decode(a['response_wire']) if a['response_wire'] else None
        q=dns.message.from_wire(qwire); port=a['port']; client=a['python_client_port']; exp=a['expected']; tc=exp=='TC'; timeout=exp=='TIMEOUT'
        pq=one([p for p in ps if not p['response'] and p['sp']==client and p['dp']==port and p['wire']==qwire],a['case']+' python query')
        dq=one([p for p in ps if not p['response'] and p['dp']==port and p['sp']!=client and p['m'].question==q.question and (a['dig_id'] is None or p['m'].id==a['dig_id']) and p['m'].payload==a['buffer'] and bool(p['m'].ednsflags&dns.flags.DO)==bool(a['do']) and p['frame'] not in used],a['case']+' dig query')
        def responses(x):return [p for p in ps if p['response'] and p['sp']==port and p['dp']==x['sp'] and p['m'].id==x['m'].id and p['m'].question==x['m'].question]
        pr,dr=responses(pq),responses(dq); selected=[pq,dq]+pr+dr
        assert not used.intersection(p['frame'] for p in selected);used.update(p['frame'] for p in selected)
        dt=(folder/'dig'/(a['case']+'.txt')).read_text(); qs=re.findall(r'QUERY SIZE:\s*(\d+)',dt); rs=re.findall(r'MSG SIZE\s+rcvd:\s*(\d+)',dt)
        assert (int(qs[0]) if qs else None)==a['dig_query_bytes'] and (int(rs[-1]) if rs else None)==a['dig_response_bytes']
        assert len(qwire)==a['query_bytes']==len(dq['wire']) and (a['dig_query_bytes'] is None if timeout and not qs else a['dig_query_bytes']==len(dq['wire']))
        group = 'diagnostic_negative' if exp == 'NXDOMAIN' else 'main'
        assert q.question[0].name == dns.name.from_text(a['name'])
        assert q.question[0].rdtype == dns.rdatatype.from_text(a['qtype'])
        assert q.edns == 0 and q.payload == a['buffer'] and q.flags == 0
        assert bool(q.ednsflags & dns.flags.DO) == bool(a['do'])
        if timeout:
            assert raw is None and not pr and not dr and a['error']=='TIMEOUT' and a['response_bytes'] is None and a['dig_response_bytes'] is None
            rows.append(dict(run=folder.name,case=a['case'],expected=exp,query_bytes=len(qwire),response_bytes=None,dig_response_bytes=None,af=None,rr_count=None,semantic='TIMEOUT_RECORDED',passed=True));continue
        p=one(pr,a['case']+' python response');d=one(dr,a['case']+' dig response');assert p['wire']==raw and len(raw)==a['response_bytes']==a['dig_response_bytes']==len(d['wire'])
        # Validate current parser on both separately captured transactions.
        for x,y in [(pq,p),(dq,d)]:
            row=parse_response({'measurement_group':group},x['m'],x['wire'],y['wire'],{'transport_protocol':'UDP'}); comp=wire_composition(y['wire']); sizes,rr=raw_spans(y['wire'])
            assert row['response_valid'] and row['message_size_verified'] and row['identity_valid'] and row['included_in_analysis']
            assert all(comp[k+'_bytes']==v for k,v in sizes.items())
            assert [(r['section'],r['rrtype_code'],r['rr_wire_bytes'],r['rdata_bytes']) for r in comp['rr_records']]==rr
            assert row['amplification_factor']==len(y['wire'])/len(x['wire'])
            assert (row['tc'] and not row['response_complete']) if tc else (not row['tc'] and row['response_type']==exp)
            assert semantic(x['m'],y['wire'],exp)
            if x is pq: pyrow=row
        assert sections(raw)==a['wire_decomposition']
        rows.append(dict(run=folder.name,case=a['case'],expected=exp,query_bytes=len(qwire),response_bytes=len(raw),dig_response_bytes=len(d['wire']),af=pyrow['amplification_factor'],rr_count=len(pyrow['rr_records']),semantic=pyrow['response_type'],passed=True))
    assert len(used)==len(ps)==198
    return rows,dict(run=folder.name,cases=len(rows),passed=len(rows),packets=len(ps),first_utc=datetime.fromtimestamp(ps[0]['ts'],timezone.utc).isoformat(),last_utc=datetime.fromtimestamp(ps[-1]['ts'],timezone.utc).isoformat(),response_cases=sum(x['response_bytes'] is not None for x in rows),pcap_sha256=sha(pcap))

def main():
    if not __debug__:
        raise RuntimeError('Do not use -O because archive checks use assertions.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True, help='Private calibration archive root.')
    parser.add_argument('--out', type=Path, required=True, help='New directory outside the archive.')
    args = parser.parse_args()
    root, out = args.root.resolve(), args.out.resolve()
    if out == root or root in out.parents:
        raise ValueError('Output must be outside the archive.')
    folders = (
        ('minilab/results/calibration_03', 'minilab/pcap/calibration_03.pcap'),
        ('c2_measurement/minilab_e2e_01', 'minilab/pcap/c2_local_e2e_01.pcap'),
    )
    all_rows, runs = [], []
    for folder, pcap in folders:
        rows, summary = replay(root, root / folder, root / pcap)
        all_rows.extend(rows)
        runs.append(summary)
    result = {
        'status': 'OFFLINE_PCAP_REPLAY_PASS',
        'passed': len(all_rows),
        'packets': sum(run['packets'] for run in runs),
        'runs': runs,
        'scope': 'Captured loopback queries and responses only. No new queries, pacing, retries or TCP fallback.',
    }
    out.mkdir(parents=True, exist_ok=False)
    with (out / 'replay_cases.csv').open('x', newline='') as file:
        writer = csv.DictWriter(file, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)
    report = json.dumps(result, indent=2)
    (out / 'replay_summary.json').write_text(report + '\n', encoding='utf-8')
    print(report)


if __name__ == '__main__':
    main()
