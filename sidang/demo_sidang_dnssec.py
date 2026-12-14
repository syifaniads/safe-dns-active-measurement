"""Demonstrasi DNSSEC lima tahap dari data lokal."""

import argparse
from collections import Counter
from fractions import Fraction
from ipaddress import ip_address
import json
from pathlib import Path
from statistics import median, mean


DATA = Path(__file__).resolve().parent / 'data'
STATUS = ('Delegated-Signed', 'Island-Signed', 'Unsigned')
BLOK_KUERI = {
    'A': 'operasional', 'AAAA': 'operasional', 'NS': 'operasional',
    'MX': 'operasional', 'TXT': 'operasional', 'DNSKEY': 'pendukung kriptografi',
    'ANY': 'pemeriksaan tambahan ANY', 'A_NEGATIF': 'pemeriksaan respons negatif',
}


def angka(value, digit=3, bertanda=False):
    return format(float(value), f'{"+" if bertanda else ""}.{digit}f').replace('.', ',')


def baca_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def nama_baku(label):
    return label.strip().removesuffix('.').upper()


def bentuk_kerangka(sumber):
    nama = {nama_baku(label) for daftar in sumber.values()
            for label in daftar}
    if '' in nama:
        raise ValueError('Nama kandidat kosong.')
    return sorted(nama)


def klasifikasikan(bukti):
    if any(type(nilai) is not bool for nilai in bukti.values()):
        raise ValueError('Indikator bukti harus bernilai true atau false.')
    if ((bukti.get('ds_cocok') and bukti.get('ds_tidak_ada'))
            or (bukti.get('tanda_tangan_valid') and bukti.get('material_tidak_ada'))):
        return None
    if bukti.get('tanda_tangan_valid'):
        if bukti.get('ds_cocok'):
            return 'Delegated-Signed'
        if bukti.get('ds_tidak_ada'):
            return 'Island-Signed'
    if bukti.get('ds_tidak_ada') and bukti.get('material_tidak_ada'):
        return 'Unsigned'
    return None


def pilih_endpoint(kandidat):
    def urutan(endpoint):
        ip = ip_address(endpoint['alamat'])
        return ip.version, endpoint['nama'].lower(), int(ip)

    terpilih = []
    alamat = set()
    for endpoint in sorted((e for e in kandidat if e['soa_valid'] is True), key=urutan):
        ip = ip_address(endpoint['alamat'])
        if ip not in alamat:
            alamat.add(ip)
            terpilih.append(endpoint['label'])
        if len(terpilih) == 2:
            break
    if len(terpilih) != len(set(terpilih)):
        raise ValueError('Label endpoint terpilih ganda.')
    return terpilih


def ukur_af(observasi, endpoint_terpilih, jenis_kueri):
    hasil = {}
    for row in observasi:
        domain, endpoint, kueri, do = (row[key] for key in ('domain', 'endpoint', 'kueri', 'do'))
        domain = nama_baku(domain)
        key = (domain, endpoint, kueri, do)
        if (endpoint not in endpoint_terpilih.get(domain, ()) or kueri not in jenis_kueri
                or type(do) is not int or do not in (0, 1) or key in hasil):
            raise ValueError(f'Identitas observasi tidak sesuai atau ganda: {key}')
        if row.get('status') == 'hilang':
            hasil[key] = None
            continue
        kueri_b, respons_b = row['kueri_byte'], row['respons_byte']
        bagian = row['bagian_byte']
        if (row.get('status') != 'valid' or type(kueri_b) is not int
                or type(respons_b) is not int or kueri_b <= 0 or respons_b <= 0
                or len(bagian) != 5 or any(type(x) is not int or x < 0 for x in bagian)
                or bagian[0] != 12 or sum(bagian) != respons_b):
            raise ValueError(f'Ukuran bagian pesan tidak sesuai: {key}')
        af = Fraction(respons_b, kueri_b)
        hasil[key] = (af, respons_b)
        print(f'  {domain}/{endpoint} {kueri} DO={do}: '
              f'{" + ".join(map(str, bagian))} = {respons_b} B, '
              f'AF {respons_b}/{kueri_b} = {angka(af)}×')
    expected = {(d, e, q, do) for d, endpoints in endpoint_terpilih.items()
                for e in endpoints for q in jenis_kueri for do in (0, 1)}
    if set(hasil) != expected:
        raise ValueError('Tandai observasi yang hilang dengan status "hilang".')
    return hasil


def agregasi_domain(hasil, endpoint_terpilih, jenis_kueri):
    maksimum_kelompok = {q: [] for q in jenis_kueri if BLOK_KUERI[q] == 'operasional'}
    for kueri in jenis_kueri:
        for domain, endpoints in endpoint_terpilih.items():
            af_do1 = []
            selisih_af, selisih_byte = [], []
            if len(jenis_kueri) > 1:
                print(f'  {domain}, kueri {kueri} ({BLOK_KUERI[kueri]})')
            for endpoint in endpoints:
                do0, do1 = (hasil[domain, endpoint, kueri, do] for do in (0, 1))
                if do1 is not None:
                    af_do1.append(do1[0])
                if do0 is None or do1 is None:
                    kosong = '/'.join(str(i) for i, obs in enumerate((do0, do1)) if obs is None)
                    print(f'  {domain}/{endpoint}: pasangan tidak lengkap (DO={kosong} hilang)')
                    continue
                delta_af = do1[0] - do0[0]
                delta_byte = do1[1] - do0[1]
                selisih_af.append(delta_af)
                selisih_byte.append(delta_byte)
                print(f'  {domain}/{endpoint}: ΔS {delta_byte:+} B, ΔAF {angka(delta_af, bertanda=True)}×')
            if af_do1:
                maksimum = max(af_do1)
                if BLOK_KUERI[kueri] == 'operasional':
                    maksimum_kelompok[kueri].append((domain, maksimum))
                print(f'  {domain}: maksimum AF DO=1 {angka(maksimum)}×')
            else:
                print(f'  {domain}: maksimum AF DO=1 tidak tersedia')
            if selisih_af:
                print(f'  {domain}: {len(selisih_af)} pasangan, rata-rata ΔAF '
                      f'{angka(mean(selisih_af), bertanda=True)}× dan ΔS '
                      f'{angka(mean(selisih_byte), 1, bertanda=True)} B')
            else:
                print(f'  {domain}: 0 pasangan, selisih tidak tersedia')
    return maksimum_kelompok


def tampilkan_agregat_historis(ringkasan):
    print('\nAgregat historis dari naskah (Revisi P2)')
    cakupan = ringkasan['cakupan']
    print(f"  Kerangka {cakupan['kandidat']}, di luar sampel {cakupan['eksklusi']}, "
          f"sampel {cakupan['domain']}, endpoint {cakupan['endpoint']}.")
    print(f"  {cakupan['selesai']}/{cakupan['direncanakan']} pengamatan selesai, "
          f"{cakupan['masuk_analisis']} masuk analisis.")
    for status, row in ringkasan['rm1'].items():
        print(f"  RM1 {status}: {row['domain']}/{cakupan['domain']} ({row['persen']}%).")
    for row in ringkasan['rm2']:
        print(f"  RM2 {row['kueri']} DO=1, {row['status']}: {row['domain_valid']} domain valid, "
              f"median AF maksimum {row['median_af_maksimum']}×, median ukuran {row['median_byte']} B.")
    for row in ringkasan['rm3']:
        print(f"  RM3 {row['kueri']}, {row['status']}: {row['domain_berpasangan']} domain berpasangan, "
              f"median ΔAF {row['median_delta_af']}×, median ΔS {row['median_delta_byte']} B.")


def jalankan(data, ringkasan):
    print('Tahap 1 | Kerangka kandidat')
    print(f"  Masukan: {data['keterangan']}")
    kerangka = bentuk_kerangka(data['sumber'])
    print(f'  {len(kerangka)} nama unik setelah penyeragaman nama.')
    print('\nTahap 2 | Klasifikasi DNSSEC')
    bukti = {nama_baku(nama): nilai for nama, nilai in data['bukti'].items()}
    kandidat_endpoint = {nama_baku(nama): opsi for nama, opsi in data['endpoint'].items()}
    status = {}
    for domain in kerangka:
        status[domain] = klasifikasikan(bukti.get(domain, {}))
        print(f'  {domain}: {status[domain] or "di luar sampel karena bukti belum cukup"}')
    hitungan = Counter(status.values())
    for kelompok in STATUS:
        print(f'  {kelompok}: {hitungan[kelompok]}')
    print('\nTahap 3 | Pemilihan endpoint dan kelompok kueri')
    endpoint_terpilih = {
        d: pilih_endpoint(kandidat_endpoint.get(d, [])) for d in kerangka if status[d]
    }
    for domain, endpoints in endpoint_terpilih.items():
        print(f'  {domain}: {", ".join(endpoints) or "tidak ada endpoint valid"}')
    for kueri, blok in BLOK_KUERI.items():
        print(f'  {kueri} → {blok}')
    print('\nTahap 4 | Rekonsiliasi ukuran pesan dan AF')
    jenis_kueri = data['jenis_kueri']
    if (not jenis_kueri or len(jenis_kueri) != len(set(jenis_kueri))
            or any(q not in BLOK_KUERI for q in jenis_kueri)):
        raise ValueError('Daftar tipe kueri tidak valid.')
    hasil = ukur_af(data['observasi'], endpoint_terpilih, jenis_kueri)
    print('\nTahap 5 | Agregasi domain dan pasangan DO')
    maksimum = agregasi_domain(hasil, endpoint_terpilih, jenis_kueri)
    for kueri, nilai in maksimum.items():
        for kelompok in STATUS:
            daftar = [af for domain, af in nilai if status[domain] == kelompok]
            if hitungan[kelompok]:
                median_teks = f'{angka(median(daftar))}×' if daftar else 'tidak tersedia'
                print(f'  RM2 {kueri} {kelompok}: {len(daftar)}/{hitungan[kelompok]} domain valid, '
                      f'median maksimum {median_teks}')
    tampilkan_agregat_historis(ringkasan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=DATA / 'skenario_dnssec_sintetis.json',
                        help='Berkas JSON lokal dengan format demonstrasi.')
    args = parser.parse_args()
    jalankan(baca_json(args.data), baca_json(DATA / 'ringkasan_historis_publik.json'))


if __name__ == '__main__':
    main()
