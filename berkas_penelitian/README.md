# Berkas penelitian untuk Bab 4 dan Bab 5

Nomor modul mengikuti Tabel 4.1 dan Algoritma 5.1–5.5. Kolom terakhir memuat berkas yang bisa dibuka dari Tabel 5.2.

| Modul | Skrip | Berkas |
| --- | --- | --- |
| 1. Pembentukan sampel | [combine_openintel.py](../combine_openintel.py) | [Daftar kandidat dan sumbernya](contoh/domain_candidates.csv) |
| 2. Klasifikasi DNSSEC | [classify_dnssec.py](../classify_dnssec.py) | [Klasifikasi domain](contoh/domain_classification.csv) |
| 3. Seleksi endpoint | [select_endpoints.py](../select_endpoints.py) | [Endpoint yang lolos pemeriksaan SOA](contoh/dataset_SOA_endpoints.csv) |
| 4. Pengukuran aktif lokal | [measure_dns.py](../measure_dns.py) | [Contoh data pengamatan](contoh/measurement_results.csv) |
| 5. Pengolahan dan analisis | [analyze_measurement.py](../analyze_measurement.py) | [Median per tipe](hasil/rm2_by_query.csv), [median keseluruhan dan sebaran](hasil/rm2_distribution.json), [pasangan DO](hasil/paired_do.csv), [perbandingan DNSKEY](hasil/dnskey_families.csv) |

**contoh/** memuat data sintetis untuk empat domain dengan label D01, I01, U01 dan U02. Daftar kandidat memakai penanda sumber ilustratif, tabel klasifikasi menampilkan dua kolom utama, dan tabel endpoint memakai alamat dokumentasi. Contoh pengamatan bisa langsung dianalisis dari direktori utama repositori dengan `python analyze_measurement.py berkas_penelitian/contoh/measurement_results.csv --dataset synthetic --out output/contoh-tabel-52`.

**hasil/** memuat agregat historis dari pengukuran skripsi. Data per domain, alamat endpoint lapangan, transaksi mentah, dan basis data SQLite tersimpan dalam arsip lokal penelitian.

Pada keluaran konsolidasi, **domain_classification.csv** menggantikan nama historis **domain_master_B10.csv**. **dataset_SOA_endpoints.csv** adalah nama keluaran seleksi SOA yang memuat domain, nama peladen, dan alamat IP. Berkas instrumen historis **dataset_b_endpoints.csv** juga memuat atribut rencana pengukuran dan dipertahankan dalam arsip aslinya.
