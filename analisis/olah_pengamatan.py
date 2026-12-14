"""Hitung ringkasan RM1–RM3 dari satu berkas CSV pengamatan lokal."""

import argparse
from collections import Counter, defaultdict
import csv
from fractions import Fraction
import json
from pathlib import Path
from statistics import mean, median


FIXTURE = Path(__file__).resolve().parent / 'data' / 'pengamatan_sintetis.csv'
STATUS = ('delegated-signed', 'island-signed', 'unsigned')
OPERASIONAL = ('A', 'AAAA', 'NS', 'MX', 'TXT')
KOLOM_DASAR = {
    'domain', 'status', 'measurement_group', 'query_type', 'endpoint_label',
    'do', 'included_in_analysis', 'query_bytes', 'response_bytes',
}


def kelompok(skenario, kueri):
    if skenario in ('diagnostic_negative', 'respons_negatif') and kueri == 'A':
        return 'respons_negatif'
    if skenario in ('diagnostic_any', 'pemeriksaan_any') and kueri == 'ANY':
        return 'pemeriksaan_any'
    if skenario in ('main', 'pendukung_kriptografi') and kueri == 'DNSKEY':
        return 'pendukung_kriptografi'
    if skenario in ('main', 'operasional') and kueri in OPERASIONAL:
        return 'operasional'
    raise ValueError('Kelompok pengukuran dan tipe kueri tidak sesuai.')


def baca_pengamatan(berkas):
    status_domain = {}
    pengamatan = {}
    with berkas.open(encoding='utf-8-sig', newline='') as file:
        reader = csv.DictReader(file)
        if not KOLOM_DASAR.issubset(reader.fieldnames or ()):
            raise ValueError('Kolom CSV pengamatan tidak lengkap.')
        for row in reader:
            domain = row['domain'].strip().rstrip('.').lower()
            status = row['status'].strip().lower()
            endpoint = row['endpoint_label'].strip()
            kueri = row['query_type'].strip().upper()
            kondisi_do = row['do'].strip()
            layak = row['included_in_analysis'].strip().lower()
            blok = kelompok(row['measurement_group'].strip(), kueri)
            key = (domain, status, blok, kueri, endpoint, kondisi_do)
            if (not domain or not endpoint or status not in STATUS or kondisi_do not in ('0', '1')
                    or layak not in ('true', 'false', '0', '1') or key in pengamatan
                    or status_domain.get(domain, status) != status):
                raise ValueError(f'Identitas atau status pengamatan tidak sah pada baris {reader.line_num}.')
            status_domain[domain] = status
            if layak in ('false', '0'):
                pengamatan[key] = None
                continue
            kueri_b = int(row['query_bytes'])
            respons_b = int(row['response_bytes'])
            if kueri_b <= 0 or respons_b <= 0:
                raise ValueError(f'Ukuran pesan harus positif pada baris {reader.line_num}.')
            pengamatan[key] = (Fraction(respons_b, kueri_b), respons_b)
    return status_domain, pengamatan


def ringkas_rm2(pengamatan):
    nilai = defaultdict(list)
    direncanakan = defaultdict(set)
    for (domain, status, blok, kueri, _, kondisi_do), observasi in pengamatan.items():
        sel = (status, blok, kueri, kondisi_do)
        direncanakan[sel].add(domain)
        if observasi is not None:
            nilai[domain, *sel].append(observasi)
    maksimum = defaultdict(list)
    for (_, *sel), observasi in nilai.items():
        maksimum[tuple(sel)].append((max(v[0] for v in observasi), max(v[1] for v in observasi)))
    tabel = []
    for sel, domain in sorted(direncanakan.items()):
        status, blok, kueri, kondisi_do = sel
        af = maksimum[sel]
        tabel.append(dict(
            status=status, kelompok=blok, kueri=kueri, do=int(kondisi_do),
            domain_tercatat=len(domain), domain_valid=len(af),
            median_af_maksimum=float(median(v[0] for v in af)) if af else None,
            median_ukuran_respons_byte=float(median(v[1] for v in af)) if af else None,
        ))
    return tabel


def ringkas_rm3(pengamatan):
    endpoint = defaultdict(dict)
    direncanakan = defaultdict(set)
    for (domain, status, blok, kueri, label, kondisi_do), observasi in pengamatan.items():
        direncanakan[status, blok, kueri].add(domain)
        if observasi is not None:
            endpoint[domain, status, blok, kueri, label][kondisi_do] = observasi
    selisih = defaultdict(list)
    for key, kondisi in endpoint.items():
        if kondisi.keys() == {'0', '1'}:
            af0, b0 = kondisi['0']
            af1, b1 = kondisi['1']
            selisih[key[:-1]].append((af1 - af0, b1 - b0))
    rata_rata_domain = defaultdict(list)
    for (_, *sel), nilai in selisih.items():
        rata_rata_domain[tuple(sel)].append((mean(v[0] for v in nilai), mean(v[1] for v in nilai)))
    tabel = []
    for sel, domain in sorted(direncanakan.items()):
        status, blok, kueri = sel
        pasangan = rata_rata_domain[sel]
        tabel.append(dict(
            status=status, kelompok=blok, kueri=kueri, domain_tercatat=len(domain),
            domain_berpasangan=len(pasangan),
            median_rerata_delta_af=float(median(v[0] for v in pasangan)) if pasangan else None,
            median_rerata_delta_byte=float(median(v[1] for v in pasangan)) if pasangan else None,
        ))
    return tabel


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path, nargs='?', default=FIXTURE,
                        help='Berkas lokal atau contoh sintetis bawaan.')
    args = parser.parse_args()
    status_domain, pengamatan = baca_pengamatan(args.csv)
    hitung = Counter(status_domain.values())
    hasil = {
        'cakupan': {
            'domain_tercatat': len(status_domain),
            'pengamatan': len(pengamatan),
            'masuk_analisis': sum(v is not None for v in pengamatan.values()),
        },
        'rm1': {status: hitung[status] for status in STATUS},
        'ringkasan_af': ringkas_rm2(pengamatan),
        'ringkasan_pasangan_do': ringkas_rm3(pengamatan),
    }
    print(json.dumps(hasil, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
