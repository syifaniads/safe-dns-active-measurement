"""Classify previously recorded DNSKEY and SOA exchanges using parent evidence."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset


def epoch(s):return datetime.fromisoformat(s).timestamp()


def enc(w):return base64.b64encode(w).decode('ascii')


def dec(s):return dns.message.from_wire(base64.b64decode(s,validate=True))


def query(d,t):
    q=dns.message.make_query(d+'.',t,use_edns=0,want_dnssec=True,payload=1232);q.flags=0;return q


def check_exchange(e,d,t):
    q=dec(e['Query_Wire_B64']);assert q.question==query(d,t).question and q.flags==0 and q.edns==0 and q.ednsflags&dns.flags.DO and q.payload==1232
    if not e['Response_Wire_B64']:
        assert e['Error'];return 'NO_RESPONSE',None
    assert not e['Error'];r=dec(e['Response_Wire_B64'])
    if r.id!=q.id or r.question!=q.question or not r.flags&dns.flags.QR or r.opcode()!=dns.opcode.QUERY or r.flags&dns.flags.RD:return 'INVALID_RESPONSE',r
    if r.flags&dns.flags.TC:return 'TRUNCATED',r
    if r.rcode()!=dns.rcode.NOERROR:return 'RCODE_'+dns.rcode.to_text(r.rcode()),r
    if not r.flags&dns.flags.AA:return 'NON_AUTHORITATIVE',r
    return 'VALID_HEADER',r


def interpret(ex,d,t):
    assert len(ex) in (1,2) and ex[0]['Transport']=='UDP'
    if len(ex)==2:assert ex[1]['Transport']=='TCP' and check_exchange(ex[0],d,t)[0]=='TRUNCATED'
    st,r=check_exchange(ex[-1],d,t);return st,r,epoch(ex[-1]['Completed_UTC'])


def rr(section,name,t):
    found=[x for x in section if x.name==name and x.rdtype==t and x.rdclass==dns.rdataclass.IN]
    return found[0] if len(found)==1 and len(found[0]) else None


def sig(section,name,t):
    found=[x for x in section if x.name==name and x.rdtype==dns.rdatatype.RRSIG and x.rdclass==dns.rdataclass.IN and x.covers==t]
    return found[0] if len(found)==1 and len(found[0]) else None


def validate(rrset,signature,name,keys,now):
    if rrset is None or signature is None:raise ValueError('RRset or RRSIG missing')
    dns.dnssec.validate(rrset,signature,{name:keys},now=now)


def classify(d,pstatus,ds_text,key_ex,soa_ex):
    name=dns.name.from_text(d+'.');ks,kr,kt=interpret(key_ex,d,'DNSKEY');ss,sr,st=interpret(soa_ex,d,'SOA')
    o=dict(Status='CHILD_EVIDENCE_INCOMPLETE',DNSKEY_Status=ks,SOA_Status=ss,DS_Matches=0,DO_DNSKEY='',DO_SOA='',DNSKEY_RRSIG='',SOA_RRSIG='',Key_Fingerprint='',Notes='')
    if kr is not None:o['DO_DNSKEY']=int(bool(kr.ednsflags&dns.flags.DO))
    if sr is not None:o['DO_SOA']=int(bool(sr.ednsflags&dns.flags.DO))
    if ks!='VALID_HEADER' or ss!='VALID_HEADER':return o
    keys=rr(kr.answer,name,dns.rdatatype.DNSKEY);soa=rr(sr.answer,name,dns.rdatatype.SOA);ksig=sig(kr.answer,name,dns.rdatatype.DNSKEY);ssig=sig(sr.answer,name,dns.rdatatype.SOA)
    o.update(DNSKEY_RRSIG=int(ksig is not None),SOA_RRSIG=int(ssig is not None),SOA_Status='APEX_SOA' if soa else 'APEX_SOA_MISSING')
    if soa is None:return o
    if pstatus not in {'DS_CRYPTO_VERIFIED','DS_DENIAL_CRYPTO_VERIFIED'}:o['Status']='PARENT_EVIDENCE_REVIEW';return o
    if keys is None:
        # Require empty answer and apex SOA in authority. No inference from errors or referral.
        neg=not kr.answer and rr(kr.authority,name,dns.rdatatype.SOA) is not None
        o['DNSKEY_Status']='APEX_DNSKEY_NODATA' if neg else 'DNSKEY_MISSING_OR_INVALID'
        material=any(x.rdtype in {dns.rdatatype.RRSIG,dns.rdatatype.NSEC,dns.rdatatype.NSEC3,dns.rdatatype.DNSKEY} for m in (kr,sr) for sec in (m.answer,m.authority) for x in sec)
        if neg and pstatus=='DS_DENIAL_CRYPTO_VERIFIED' and not material:
            o['Status']='UNSIGNED_OPERATIONALLY_VERIFIED' if o['DO_DNSKEY'] and o['DO_SOA'] else 'UNSIGNED_DO_NOT_ECHOED_REVIEW'
        elif neg and pstatus=='DS_CRYPTO_VERIFIED':o['Status']='DS_PRESENT_DNSKEY_NODATA_REVIEW'
        elif neg and material:o['Status']='DNSSEC_MATERIAL_WITHOUT_DNSKEY_REVIEW'
        return o
    o['DNSKEY_Status']='APEX_DNSKEY';o['Key_Fingerprint']=hashlib.sha256('\n'.join(sorted(x.to_text() for x in keys)).encode()).hexdigest()
    try:
        trusted=keys
        if pstatus=='DS_CRYPTO_VERIFIED':
            ds=[dns.rdata.from_text('IN','DS',x) for x in ds_text];matched=dns.rrset.RRset(name,dns.rdataclass.IN,dns.rdatatype.DNSKEY);unsupported=[]
            for key in keys:
                for item in ds:
                    if item.algorithm!=key.algorithm or item.key_tag!=dns.dnssec.key_id(key):continue
                    try:
                        if dns.dnssec.make_ds(name,key,item.digest_type,validating=True)==item:matched.add(key,keys.ttl)
                    except (dns.exception.DNSException,ValueError,NotImplementedError) as e:unsupported.append(str(e))
            o['DS_Matches']=len(matched)
            if not matched:o['Status']='DS_MATCH_UNSUPPORTED_REVIEW' if unsupported else 'DS_DNSKEY_NO_MATCH_REVIEW';o['Notes']='; '.join(unsupported);return o
            trusted=matched
        # A DS-matching key must authenticate the entire DNSKEY RRset, not just be present.
        validate(keys,ksig,name,trusted,kt);validate(soa,ssig,name,keys,st)
        o['Status']='DELEGATED_SIGNED_VERIFIED' if pstatus=='DS_CRYPTO_VERIFIED' else 'ISLAND_SIGNED_VERIFIED_LOCAL'
    except (dns.exception.DNSException,ValueError,NotImplementedError) as e:o['Status']='CHILD_SIGNATURE_REVIEW';o['Notes']=f'{type(e).__name__}: {e}'
    return o


def selftest():
    from cryptography.hazmat.primitives.asymmetric import ec
    d='example.test';name=dns.name.from_text(d+'.');now=int(time.time()); ts=datetime.fromtimestamp(now,timezone.utc).isoformat()
    def pack(q,r):return [dict(Transport='UDP',Started_UTC=ts,Completed_UTC=ts,Query_Wire_B64=enc(q.to_wire()),Response_Wire_B64=enc(r.to_wire()),Error='',Elapsed_ms=1)]
    def response(t):
        q=query(d,t);r=dns.message.make_response(q);r.flags|=dns.flags.AA;return q,r
    soa=dns.rrset.from_text(name,300,'IN','SOA','ns.example.test. admin.example.test. 1 3600 600 86400 300')
    private=ec.generate_private_key(ec.SECP256R1());key=dns.dnssec.make_dnskey(private.public_key(),13,flags=257);keys=dns.rrset.RRset(name,1,dns.rdatatype.DNSKEY);keys.add(key,300)
    def signature(rrset):
        s=dns.dnssec.sign(rrset,private,name,key,inception=now-60,expiration=now+600);return dns.rrset.from_rdata(name,300,s)
    qk,rk=response('DNSKEY');rk.answer=[keys,signature(keys)];qs,rs=response('SOA');rs.answer=[soa,signature(soa)];ds=dns.dnssec.make_ds(name,key,'SHA256').to_text()
    def run(ps,dsx,k=rk,s=rs):return classify(d,ps,dsx,pack(qk,k),pack(qs,s))['Status']
    assert run('DS_CRYPTO_VERIFIED',[ds])=='DELEGATED_SIGNED_VERIFIED';assert run('DS_DENIAL_CRYPTO_VERIFIED',[])=='ISLAND_SIGNED_VERIFIED_LOCAL'
    assert run('DS_CRYPTO_VERIFIED',[ds[:-1]+('0' if ds[-1]!='0' else '1')])=='DS_DNSKEY_NO_MATCH_REVIEW'
    # DS matches a key present in the RRset, but a different key signs that RRset.
    other=ec.generate_private_key(ec.SECP256R1());otherkey=dns.dnssec.make_dnskey(other.public_key(),13,flags=257);both=dns.rrset.RRset(name,1,dns.rdatatype.DNSKEY);both.add(key,300);both.add(otherkey,300);q,r=response('DNSKEY');r.id=qk.id;r.answer=[both,signature(both)];otherds=dns.dnssec.make_ds(name,otherkey,'SHA256').to_text();assert run('DS_CRYPTO_VERIFIED',[otherds],r)=='CHILD_SIGNATURE_REVIEW'
    q,r=response('DNSKEY');r.id=qk.id;r.authority=[soa];q,s=response('SOA');s.id=qs.id;s.answer=[soa];r.ednsflags|=dns.flags.DO;s.ednsflags|=dns.flags.DO;assert run('DS_DENIAL_CRYPTO_VERIFIED',[],r,s)=='UNSIGNED_OPERATIONALLY_VERIFIED';assert run('DS_CRYPTO_VERIFIED',[ds],r,s)=='DS_PRESENT_DNSKEY_NODATA_REVIEW'
    r.ednsflags&=~dns.flags.DO;assert run('DS_DENIAL_CRYPTO_VERIFIED',[],r,s)=='UNSIGNED_DO_NOT_ECHOED_REVIEW';r.set_rcode(dns.rcode.REFUSED);assert run('DS_DENIAL_CRYPTO_VERIFIED',[],r,s)=='CHILD_EVIDENCE_INCOMPLETE'
    print('DNSSEC EVIDENCE SELF-TEST PASSED: 8 offline cases')


def main():
    if not __debug__:
        raise RuntimeError('Do not use -O because evidence checks use assertions.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', nargs='?', type=Path,
                        help='Archived evidence JSON with domain, parent_status, DS, DNSKEY and SOA.')
    args = parser.parse_args()
    if args.evidence is None:
        selftest()
        return
    data = json.loads(args.evidence.read_text(encoding='utf-8'))
    result = classify(data['domain'].strip().lower().rstrip('.'), data['parent_status'],
                      data['ds'], data['dnskey_exchanges'], data['soa_exchanges'])
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
