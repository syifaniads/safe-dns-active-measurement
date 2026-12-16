# Lima modul penelitian DNSSEC pada domain .ac.id

Tabel 4.1 memetakan modul berikut ke Algoritma 5.1–5.5. Jalankan perintah dari direktori utama dengan Python 3.12. Skrip pada direktori `analysis/` menyediakan fungsi pendukung. Contoh publik mencakup pengukuran aktif di loopback, data sintetis, dan analisis arsip lokal.

| Modul | Skrip utama | Masukan dan keluaran |
| --- | --- | --- |
| 1 · Pembentukan sampel | [combine_openintel.py](combine_openintel.py) | Gabungkan Tranco dan OpenINTEL, normalkan nama, simpan satu baris CSV per kandidat dengan penanda sumber. |
| 2 · Klasifikasi DNSSEC | [classify_dnssec.py](classify_dnssec.py) | Periksa kecocokan DS dan tanda tangan pada bukti zona anak menggunakan status bukti induk yang telah direkam. Mode arsip mengonsolidasikan hasil audit historis serta eksklusi. |
| 3 · Seleksi endpoint | [select_endpoints.py](select_endpoints.py) | Baca hasil SOA yang sudah diaudit. Pilih maksimal dua IP unik per domain menurut keluarga IP, nama peladen dan nilai numerik IP. Cetak hash CSV hasil seleksi. |
| 4 · Pengukuran | [measure_dns.py](measure_dns.py) | Kirim kueri UDP langsung ke peladen otoritatif lokal. Catat ukuran pesan dari datagram aktual, kelayakan respons dan AF ke CSV. |
| 5 · Pengolahan dan analisis | [analyze_measurement.py](analyze_measurement.py) | Periksa keunikan observasi, status kelayakan dan ukuran pesan. Hitung median AF per tipe dan per domain lengkap, selisih pasangan DO, dan perbandingan DNSKEY jika metadata tersedia. Keluaran berupa CSV dan JSON. |

Seluruh berkas publik yang dirujuk dalam Tabel 5.2 dapat dibuka melalui [berkas_penelitian/](berkas_penelitian/). Indeks di sana menghubungkan tiap modul dengan skrip, contoh keluaran, dan hasil agregat penelitian.

## Contoh yang dapat langsung dijalankan

Analisis contoh menggunakan pustaka standar Python. Pilih direktori keluaran baru.

```bash
python3 analyze_measurement.py --out output/contoh
python3 active_measurement_simulation/simulate_dnssec_active_measurement.py
```

Keluaran pertama berisi `rm2_by_query.csv`, `rm2_distribution.json`, dan `paired_do.csv`. Median keseluruhan contoh sintetis adalah 2,50×, 4,80×, dan 5,10×. Program kedua menampilkan contoh kelima tahap dengan data sintetis.

## Pengukuran aktif yang bisa dicoba penguji

Pasang dependensi di bawah terlebih dahulu. Perintah pertama menjalankan peladen otoritatif contoh untuk zona unsigned `contoh.test.` pada port loopback sementara. Instrumen mengirim sepuluh kueri UDP (lima tipe × dua kondisi DO), memeriksa identitas dan status otoritatif respons, lalu menghitung AF dari panjang pesan DNS yang dikirim dan diterima.

```bash
python measure_dns.py --out output/local-observations.csv
python analyze_measurement.py output/local-observations.csv --dataset local --out output/local-analysis
```

Untuk peladen otoritatif milik penguji yang sudah berjalan di 127.0.0.1, tentukan port, zona di bawah `.test`, dan status yang sudah diperiksa. Contoh: `python measure_dns.py --port 15353 --zone lab.test --status unsigned --out output/lab.csv`. Respons hilang dicatat dengan ukuran respons kosong. Instrumen publik menjalankan satu transaksi UDP untuk tiap kombinasi. Instrumen lapangan historis memiliki seleksi endpoint, percobaan ulang, dan tindak lanjut TCP sebagaimana dijelaskan di Bab 4–5.

## Reproduksi dengan arsip penelitian

Pasang dependensi dalam lingkungan virtual. Contoh klasifikasi memeriksa rekaman DNSSEC sintetis pada waktu pengamatan.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r analysis/requirements.txt
python classify_dnssec.py
```

Sesuaikan lokasi sumber dengan penyimpanan lokal. Setiap modul memakai masukan arsip yang tercantum. Modul 5 menerima CSV dari pengukuran aktif lokal atau dari ekspor arsip lapangan.

```bash
base=../research
archive="$base/refactored"
field="$archive/results/field_measurement/main_02_wire_audit"
python combine_openintel.py --source "$base" --tranco ../tranco_N2V3W-1m.csv.zip --out output/domain_candidates.csv
python classify_dnssec.py --root "$archive" --out output/classification
python select_endpoints.py "$archive/c1_preflight/main_01/endpoint_summary.csv" --out output/dataset_SOA_endpoints.csv
python analysis/export_archived_observations.py --measurement "$field" --out output/replay
python analyze_measurement.py output/replay/measurement_results.csv --dataset historical \
  --keys "$archive/results/analysis/metadata_supplement/historical_unique_key_lengths.csv" --out output/historical
```

`--source` menerima lima bagian Parquet atau satu berkas Parquet gabungan. Modul 2 menerima bukti JSON untuk pemeriksaan satu zona atau beberapa zona. Mode `--root` menggunakan struktur audit historis. Modul 3 memakai keputusan SOA dalam kolom `Final_Status`. Ekspor pengukuran historis memakai arsip SQLite dan daftar cakupan pengamatan. Berkas individual tersimpan di lingkungan penelitian.

## Hasil pembanding

Kerangka mencakup 1.056 kandidat, dengan 1.010 domain terklasifikasi dan 1.952 endpoint terpilih. Dari 31.232 pengamatan, 27.236 layak untuk analisis. Untuk RM2 gunakan kelompok main, DO=1 dan A, AAAA, NS, MX, TXT. Setelah mengambil AF maksimum antar-endpoint per domain dan tipe, ambil median kelima tipe pada domain dengan cakupan lengkap. Median antardomain adalah 2,37× (Unsigned, 855 domain), 5,29× (Island-Signed, 124), dan 5,33× (Delegated-Signed, 28). Lihat [agregat historis](analysis/expected/historical_rm2/rm2_distribution.json).

RM3 memasangkan dua kondisi DO pada domain, endpoint dan tipe yang sama dalam satu kelompok pengukuran. Respons hilang tetap hilang. Tabel 6.3 menggunakan respons UDP DNSKEY utuh. Pada kelompok satu keluarga algoritma, median AF adalah 18,48× untuk RSA (8 domain) dan 7,54× untuk ECDSA P-256 (141 domain). Arsip mencatat 144 domain ECDSA P-256. Statistik kelompok dan data sintetis dapat dibaca langsung dari repositori.

[Lisensi MIT](LICENSE)
