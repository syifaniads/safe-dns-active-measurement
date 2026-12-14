"""Periksa DS, DNSKEY, dan tanda tangan dari bukti DNSSEC yang tersimpan."""

import argparse
from datetime import datetime
import json
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.name
import dns.rrset


FIXTURE = Path(__file__).resolve().parent / 'data' / 'bukti_dnssec_sintetis.json'


def klasifikasikan(data):
    waktu = datetime.fromisoformat(data['waktu_pengamatan'])
    if waktu.tzinfo is None:
        raise ValueError('Waktu pengamatan harus memiliki zona waktu.')
    nama = dns.name.from_text(data['zona'])
    status_induk = data['status_bukti_induk']
    ds = data.get('ds', [])
    jenis = {'dnskey': 'DNSKEY', 'rrsig_dnskey': 'RRSIG', 'soa': 'SOA', 'rrsig_soa': 'RRSIG'}
    bukti = {k: data.get(k, []) for k in jenis}
    if status_induk == 'ds_tidak_ada_terkonfirmasi' and not ds:
        if data.get('material_anak_tidak_ada_terkonfirmasi') is True:
            if not (bukti['dnskey'] or bukti['rrsig_dnskey'] or bukti['rrsig_soa']):
                return 'Unsigned'
            return 'Perlu ditelaah'
    if status_induk not in ('ds_tidak_ada_terkonfirmasi', 'ds_induk_terverifikasi') or not all(bukti.values()):
        return 'Perlu ditelaah'
    rr = {k: dns.rrset.from_text_list(nama, 300, 'IN', t, bukti[k]) for k, t in jenis.items()}
    dipercaya = rr['dnskey']
    if status_induk == 'ds_induk_terverifikasi':
        ds_induk = dns.rrset.from_text_list(nama, 300, 'IN', 'DS', ds)
        dipercaya = dns.rrset.RRset(nama, rr['dnskey'].rdclass, rr['dnskey'].rdtype)
        for key in rr['dnskey']:
            for item in ds_induk:
                try:
                    cocok = dns.dnssec.make_ds(nama, key, item.digest_type, validating=True)
                except (dns.exception.DNSException, ValueError):
                    continue
                if cocok == item:
                    dipercaya.add(key, rr['dnskey'].ttl)
        if not dipercaya:
            return 'Perlu ditelaah'
    elif ds:
        return 'Perlu ditelaah'
    try:
        dns.dnssec.validate(rr['dnskey'], rr['rrsig_dnskey'], {nama: dipercaya}, now=waktu.timestamp())
        dns.dnssec.validate(rr['soa'], rr['rrsig_soa'], {nama: rr['dnskey']}, now=waktu.timestamp())
    except dns.exception.DNSException:
        return 'Perlu ditelaah'
    return 'Delegated-Signed' if status_induk == 'ds_induk_terverifikasi' else 'Island-Signed'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('json', type=Path, nargs='?', default=FIXTURE,
                        help='Bukti DNSSEC lokal atau contoh sintetis bawaan.')
    args = parser.parse_args()
    data = json.loads(args.json.read_text(encoding='utf-8'))
    print(klasifikasikan(data))


if __name__ == '__main__':
    main()
