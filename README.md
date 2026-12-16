# Lima modul penelitian DNSSEC pada domain .ac.id

Tabel 4.1 memetakan modul berikut ke Algoritma 5.1–5.5. Jalankan perintah dari direktori utama dengan Python 3.12. Skrip pada direktori `analysis/` menyediakan fungsi pendukung. Semua contoh publik menggunakan data sintetis atau arsip lokal.

| Modul | Skrip utama | Masukan dan keluaran |
| --- | --- | --- |
| 1 · Pembentukan sampel | [combine_openintel.py](combine_openintel.py) | Gabungkan Tranco dan OpenINTEL, normalkan nama, simpan satu baris CSV per kandidat dengan penanda sumber. |
| 2 · Klasifikasi DNSSEC | [classify_dnssec.py](classify_dnssec.py) | Periksa kecocokan DS dan tanda tangan pada bukti zona anak menggunakan status bukti induk yang telah direkam. Mode arsip mengonsolidasikan hasil audit historis serta eksklusi. |
| 3 · Seleksi endpoint | [select_endpoints.py](select_endpoints.py) | Baca hasil SOA yang sudah diaudit. Pilih maksimal dua IP unik per domain menurut keluarga IP, nama peladen dan nilai numerik IP. Cetak hash CSV hasil seleksi. |
| 4 · Pengukuran | [measure_dns.py](measure_dns.py) | Edisi publik membaca ulang hasil instrumen lapangan dari SQLite dan mengekspor transaksi serta observasi. Instrumen yang mengirim kueri disimpan di arsip penelitian. |
| 5 · Pengolahan dan analisis | [analyze_measurement.py](analyze_measurement.py) | Periksa keunikan observasi, status kelayakan dan ukuran pesan. Hitung median AF per tipe dan per domain lengkap, selisih pasangan DO, dan perbandingan DNSKEY jika metadata tersedia. Keluaran berupa CSV dan JSON. |

## Contoh yang dapat langsung dijalankan

Analisis contoh menggunakan pustaka standar Python. Pilih direktori keluaran baru.

```bash
python3 analyze_measurement.py --out output/contoh
python3 active_measurement_simulation/simulate_dnssec_active_measurement.py
```

Keluaran pertama berisi `rm2_by_query.csv`, `rm2_distribution.json`, dan `paired_do.csv`. Median keseluruhan contoh sintetis adalah 2,50×, 4,80×, dan 5,10×. Program kedua menampilkan contoh kelima tahap dengan data sintetis.

## Reproduksi dengan arsip penelitian

Pasang dependensi dalam lingkungan virtual. Contoh klasifikasi memeriksa rekaman DNSSEC sintetis pada waktu pengamatan.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r analysis/requirements.txt
python classify_dnssec.py
```

Sesuaikan lokasi sumber dengan penyimpanan lokal. Setiap modul memakai masukan arsip yang tercantum. Hasil observasi modul 4 dapat langsung dibaca modul 5.

```bash
base=../research
archive="$base/refactored"
field="$archive/results/field_measurement/main_02_wire_audit"
python combine_openintel.py --source "$base" --tranco ../tranco_N2V3W-1m.csv.zip --out output/frame.csv
python classify_dnssec.py --root "$archive" --out output/classification
python select_endpoints.py "$archive/c1_preflight/main_01/endpoint_summary.csv" --out output/selected.csv
python measure_dns.py --measurement "$field" --out output/replay
python analyze_measurement.py output/replay/measurement_results.csv --dataset historical \
  --keys "$archive/results/analysis/metadata_supplement/historical_unique_key_lengths.csv" --out output/historical
```

`--source` menerima lima bagian Parquet atau satu berkas Parquet gabungan. Modul 2 menerima bukti JSON untuk pemeriksaan satu zona atau beberapa zona. Mode `--root` menggunakan struktur audit historis. Modul 3 memakai keputusan SOA dalam kolom `Final_Status`. Modul 4 memerlukan arsip SQLite dan daftar cakupan pengamatan. Berkas individual tersimpan di lingkungan penelitian.

## Hasil pembanding

Kerangka mencakup 1.056 kandidat, dengan 1.010 domain terklasifikasi dan 1.952 endpoint terpilih. Dari 31.232 pengamatan, 27.236 layak untuk analisis. Untuk RM2 gunakan kelompok main, DO=1 dan A, AAAA, NS, MX, TXT. Setelah mengambil AF maksimum antar-endpoint per domain dan tipe, ambil median kelima tipe pada domain dengan cakupan lengkap. Median antardomain adalah 2,37× (Unsigned, 855 domain), 5,29× (Island-Signed, 124), dan 5,33× (Delegated-Signed, 28). Lihat [agregat historis](analysis/expected/historical_rm2/rm2_distribution.json).

RM3 memasangkan dua kondisi DO pada domain, endpoint dan tipe yang sama dalam satu kelompok pengukuran. Respons hilang tetap hilang. Tabel 6.3 menggunakan respons UDP DNSKEY utuh. Pada kelompok satu keluarga algoritma, median AF adalah 18,48× untuk RSA (8 domain) dan 7,54× untuk ECDSA P-256 (141 domain). Arsip mencatat 144 domain ECDSA P-256. Statistik kelompok dan data sintetis dapat dibaca langsung dari repositori.

[Lisensi MIT](LICENSE)
