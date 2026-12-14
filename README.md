# Safe DNS Active Measurement

Kode analisis dan demonstrasi luring untuk skripsi evaluasi faktor amplifikasi (AF) respons DNS. Paket menjalankan lima tahap pada data sintetis dan menyediakan skrip analisis untuk pengamatan, bukti DNSSEC, dan pesan DNS yang sudah tersimpan.

## Simulasi pengukuran aktif DNSSEC

Dari direktori paket, gunakan Python 3.12.

```bash
python3 simulasi_pengukuran_aktif/simulasi_pengukuran_aktif_dnssec.py
```

1. Seragamkan nama kandidat dan gabungkan nama yang sama.
2. Klasifikasikan status DNSSEC dari indikator bukti yang disediakan di data.
3. Pilih maksimal dua endpoint sah per domain dan tampilkan kelompok kueri. A, AAAA, NS, MX, dan TXT adalah kueri operasional. DNSKEY masuk kelompok pendukung kriptografi. ANY dan respons negatif adalah pemeriksaan tambahan.
4. Jumlahkan byte dari lima bagian respons dan hitung AF sebagai byte respons dibagi byte kueri.
5. Ambil maksimum AF per domain untuk RM2. Untuk RM3, hitung selisih DO=1 dikurangi DO=0 pada endpoint yang sama, lalu ambil rata-ratanya per domain.

Contoh sintetis menggunakan kueri 40 B serta respons 72 B dan 176 B. Hasil pasangan E01 adalah ΔS +104 B dan ΔAF +2,600×. E02 hanya memiliki respons DO=1, sehingga AF 5,000× tetap ikut dalam maksimum per domain dan E02 tidak memiliki pasangan untuk RM3.

Bagian **Agregat historis dari naskah** menampilkan cakupan keseluruhan dan distribusi status RM1, serta hasil A dan TXT dari Tabel 6.2 dan 6.3. Sumbernya adalah *Evaluasi Faktor Amplifikasi Respons DNS pada Domain .ac.id Berdasarkan Status Implementasi DNSSEC dan Tipe Kueri*, Revisi P2, Syifani Adillah Salsabila. Angka ini disalin sesuai presisi tampilan naskah.

## Kode analisis luring

| Skrip | Masukan dan keluaran |
| --- | --- |
| `simulasi_pengukuran_aktif/simulasi_pengukuran_aktif_dnssec.py` | Peragaan lima tahap dari persiapan kandidat hingga agregasi. Contoh bawaan memakai pustaka standar Python. |
| `analisis/olah_pengamatan.py` | CSV pengamatan lokal. Keluaran berupa hitungan RM1 dan ringkasan kelompok untuk AF serta selisih pasangan DO. Nama domain dan alamat endpoint tidak ditampilkan. |
| `analisis/validasi_bukti_dnssec.py` | Bukti DS, DNSKEY, tanda tangan DNSKEY, dan SOA yang telah disimpan. Algoritma memeriksa bukti pada waktu pengamatan yang diberikan. Status bukti dari zona induk diberikan melalui masukan. |
| `analisis/periksa_ukuran_pesan.py` | Byte pesan DNS dalam teks heksadesimal. Skrip menghitung ukuran tiap bagian berdasarkan posisinya dalam pesan dan memeriksa kesesuaiannya. |

Jalankan ringkasan dari CSV sintetis bawaan, atau berikan jalur ke CSV pengamatan yang kamu miliki.

```bash
python3 analisis/olah_pengamatan.py
python3 analisis/olah_pengamatan.py /jalur/pribadi/measurement_results.csv
```

Skema CSV dicontohkan di `analisis/data/pengamatan_sintetis.csv`. ID domain dipakai sebagai kunci pengelompokan. Baris yang tidak layak dapat mengosongkan panjang pesan. RR tambahan DNSKEY dipisahkan dari lima kueri operasional saat pengelompokan. Hasil dari CSV pemilik data dibaca secara lokal.

Untuk memeriksa contoh pesan dan bukti kriptografi, pasang dependensi pilihan di lingkungan Python terpisah.

```bash
python3 -m pip install -r analisis/requirements.txt
python3 analisis/periksa_ukuran_pesan.py
python3 analisis/validasi_bukti_dnssec.py
```

Proses yang disertakan dimulai dari data yang sudah tersedia di komputer. Semua masukan bawaan dibuat secara sintetis. Ringkasan yang dikutip dari skripsi berada di `simulasi_pengukuran_aktif/data/ringkasan_historis_publik.json`.

## Verifikasi

Dari checkout bersih, jalankan perintah berikut dengan jaringan dinonaktifkan dan Python 3.12 sudah terpasang.

```bash
set -eu
root=$(pwd)
output=$(mktemp)
trap 'rm -f "$output"' EXIT
git ls-tree -r --name-only HEAD > "$output"
diff -u "$output" - <<'FILES'
.gitignore
LICENSE
README.md
analisis/data/bukti_dnssec_sintetis.json
analisis/data/pengamatan_sintetis.csv
analisis/data/pesan_sintetis.hex
analisis/olah_pengamatan.py
analisis/periksa_ukuran_pesan.py
analisis/requirements.txt
analisis/validasi_bukti_dnssec.py
simulasi_pengukuran_aktif/data/ringkasan_historis_publik.json
simulasi_pengukuran_aktif/data/skenario_dnssec_sintetis.json
simulasi_pengukuran_aktif/expected/simulasi_pengukuran_aktif_dnssec.txt
simulasi_pengukuran_aktif/simulasi_pengukuran_aktif_dnssec.py
FILES
python3 -I -B simulasi_pengukuran_aktif/simulasi_pengukuran_aktif_dnssec.py > "$output"
diff -u simulasi_pengukuran_aktif/expected/simulasi_pengukuran_aktif_dnssec.txt "$output"
(cd "${TMPDIR:-/tmp}" && python3 -I -B "$root/simulasi_pengukuran_aktif/simulasi_pengukuran_aktif_dnssec.py") > "$output"
diff -u simulasi_pengukuran_aktif/expected/simulasi_pengukuran_aktif_dnssec.txt "$output"
python3 -I -B analisis/olah_pengamatan.py > "$output"
test -s "$output"
test -z "$(git status --porcelain)"
```

Keluaran terminal yang sama dan status Git kosong menunjukkan pemeriksaan lulus.

## Lisensi

Kode dan data sintetis dalam paket ini memakai lisensi MIT. Angka yang dikutip dari naskah memiliki sumber yang disebutkan di atas.
