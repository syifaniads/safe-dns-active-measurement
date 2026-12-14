"""Check DS, DNSKEY and signatures from stored DNSSEC evidence."""

import argparse
from datetime import datetime
import json
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.name
import dns.rrset


FIXTURE = Path(__file__).resolve().parent / 'data' / 'synthetic_dnssec_evidence.json'


def classify_rrsets(data):
    observation_time = datetime.fromisoformat(data['observed_at'])
    if observation_time.tzinfo is None:
        raise ValueError('The observation timestamp must include a time zone.')
    zone = dns.name.from_text(data['zone'])
    parent_status = data['parent_evidence_status']
    ds = data.get('ds', [])
    types = {'dnskey': 'DNSKEY', 'rrsig_dnskey': 'RRSIG', 'soa': 'SOA', 'rrsig_soa': 'RRSIG'}
    evidence = {k: data.get(k, []) for k in types}
    if parent_status == 'ds_absence_confirmed' and not ds:
        if data.get('child_material_absence_confirmed') is True:
            if not (evidence['dnskey'] or evidence['rrsig_dnskey'] or evidence['rrsig_soa']):
                return 'Unsigned'
            return 'Review required'
    if parent_status not in ('ds_absence_confirmed', 'parent_ds_verified') or not all(evidence.values()):
        return 'Review required'
    rr = {k: dns.rrset.from_text_list(zone, 300, 'IN', t, evidence[k]) for k, t in types.items()}
    trusted = rr['dnskey']
    if parent_status == 'parent_ds_verified':
        parent_ds = dns.rrset.from_text_list(zone, 300, 'IN', 'DS', ds)
        trusted = dns.rrset.RRset(zone, rr['dnskey'].rdclass, rr['dnskey'].rdtype)
        for key in rr['dnskey']:
            for item in parent_ds:
                try:
                    candidate_ds = dns.dnssec.make_ds(zone, key, item.digest_type, validating=True)
                except (dns.exception.DNSException, ValueError):
                    continue
                if candidate_ds == item:
                    trusted.add(key, rr['dnskey'].ttl)
        if not trusted:
            return 'Review required'
    elif ds:
        return 'Review required'
    try:
        dns.dnssec.validate(rr['dnskey'], rr['rrsig_dnskey'], {zone: trusted}, now=observation_time.timestamp())
        dns.dnssec.validate(rr['soa'], rr['rrsig_soa'], {zone: rr['dnskey']}, now=observation_time.timestamp())
    except dns.exception.DNSException:
        return 'Review required'
    return 'Delegated-Signed' if parent_status == 'parent_ds_verified' else 'Island-Signed'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('json', type=Path, nargs='?', default=FIXTURE,
                        help='Local DNSSEC evidence JSON or the bundled synthetic example.')
    args = parser.parse_args()
    data = json.loads(args.json.read_text(encoding='utf-8'))
    print(classify_rrsets(data))


if __name__ == '__main__':
    main()
