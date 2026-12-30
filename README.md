# GembokDigital — Penyempurnaan Implementasi & Pengujian (Tugas 6 Kriptografi)

Aplikasi web satu layar untuk mengunci (enkripsi) dan membuka (dekripsi) berkas dengan kata sandi menggunakan **PBKDF2-HMAC-SHA256** dan **AES-256-GCM**. Proyek capstone kelompok **GembokDigital** — Teknik Informatika S1, Universitas Dian Nuswantoro.

* **Anggota Tim:**
  * Rama Adhi Saputra (`A11.2024.15847`) — *Project Lead, Back-End / Crypto Developer*
  * Muhammad Fauzil Adhim (`A11.2024.15853`) — *Front-End, UI/UX & Dokumentasi*
* **Repositori:** https://github.com/ramayy-do/GembokDigital

---

## Ringkasan Penyempurnaan pada Tugas 6 (Dari Hasil Evaluasi Tugas 5)

1. **Penolakan kata sandi hanya spasi:** Baik *backend* (`crypto_utils.py` & `app.py`) maupun *frontend* (`static/app.js`) kini menolak kata sandi yang seluruhnya spasi/whitespace (frasa sandi dengan spasi di antara kata tetap diizinkan), serta indikator kekuatan bernilai `0%` bila hanya spasi.
2. **Peringatan ukuran berlebih di tab `Buka file`:** Menambahkan elemen pesan peringatan dinamis (`#h2`) bila berkas `.enc` melebihi kapasitas maksimal (`~25 MB` berkas asli).
3. **Penyempurnaan UX:** Menambahkan tombol **Reset** pada kedua tab, dukungan kirim formulir dengan tombol **Enter** (`<form>`), tombol ganti tema terang/gelap manual (`#themeToggle`, tersimpan di `localStorage`), dan sinkronisasi konfigurasi aktif dari `/api/health`.
4. **Perbaikan pengelolaan koneksi & error handler:** Koneksi SQLite kini ditutup eksplisit dengan `contextlib.closing` agar tidak bocor, dan logging HTTP `413` dibatasi khusus untuk `/api/kunci` dan `/api/buka`.
5. **Pengujian otomatis & skrip benchmark baru:** Suite `tests/test_gembok.py` diperluas dari 9 menjadi **16 fungsi uji komprehensif** (multi-format, berkas terpotong, versi tidak didukung, `413`, `405`, `404` DB, *header* keamanan, dan audit biner SQLite), serta tambahan `benchmark_uji.py` + berkas uji multi-format di `data_uji/`.

---

## Kebutuhan Perangkat & Dependensi

* Python **3.10+** (diuji di Python 3.14 pada Linux dan kompatibel dengan Python 3.11+)
* `pip` dan modul `venv`
* Dependensi Python (`requirements.txt`):
  * `Flask>=3.0,<4.0`
  * `cryptography>=42.0`
  * `pytest>=8.0`
* Peramban modern (Brave, Chrome, Firefox, Edge)

---

## Cara Instalasi & Menjalankan

### 1. Linux — CachyOS / Fish Shell (tanpa perlu `source`)

```fish
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

*(Jika tetap ingin mengaktifkan venv di shell `fish`, gunakan `source .venv/bin/activate.fish`.)*

### 2. Linux / macOS — Bash / Zsh

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### 3. Windows — PowerShell / CMD

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python app.py
```

Setelah server aktif, buka peramban dan akses: **http://127.0.0.1:5000**

*(Basis data `data/gembok_digital.db` dibuat otomatis saat pertama kali `app.py` dijalankan.)*

### Konfigurasi Opsional (Variabel Lingkungan)

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `GDGM_KDF_ITERATIONS` | `600000` | Jumlah iterasi PBKDF2 untuk enkripsi baru (`100000`–`2000000`) |
| `GDGM_PORT` | `5000` | Port server lokal Flask (mis. `GDGM_PORT=5050` bila port 5000 terpakai) |
| `GDGM_DB_PATH` | `data/gembok_digital.db` | Lokasi berkas basis data SQLite |

---

## Menjalankan Bukti Uji, Benchmark & Pengujian Otomatis

```bash
# 1. Bukti uji data sebelum/sesudah enkripsi dan 3 uji negatif (CLI)
.venv/bin/python demo_uji.py --demo

# 2. Uji multi-format (.txt, .pdf, .png, .zip, 0-byte, Unicode), benchmark 1 KB-25 MB & audit DB sementara
.venv/bin/python benchmark_uji.py

# 3. Audit langsung berkas database lokal Anda (pastikan tidak ada sandi/nama berkas bocor)
.venv/bin/python benchmark_uji.py --audit-db data/gembok_digital.db --check-secret ContohSandiUji#2026 --check-name pesan_uji_dummy.txt

# 4. Seluruh pengujian otomatis (unit, integrasi, keamanan, SQLite)
.venv/bin/pytest -v
```

*(Di Windows, ganti `.venv/bin/...` menjadi `.venv\Scripts\...`.)*

---

## Pengelolaan Kunci & Keterbatasan

* **Kata sandi tidak pernah disimpan** di basis data, berkas konfigurasi, maupun *log* server.
* Kunci 256-bit hanya diturunkan sementara di memori (RAM) selama satu permintaan lalu dilepas kembali.
* Setiap proses enkripsi membangkitkan `salt` 16 byte dan `IV` 12 byte acak baru (`os.urandom`), dengan seluruh *header* 37 byte diautentikasi sebagai *Additional Authenticated Data* (AAD).
* **Keterbatasan yang dicatat terbuka:** pemrosesan penuh dilakukan di RAM (sehingga dibatasi maks. 25 MB), nama berkas luar `<nama_asli>.enc` tetap terlihat demi kemudahan pengguna awam, tidak tersedia pemulihan kata sandi, dan untuk penggunaan di jaringan publik aplikasi **wajib** dipasang di balik **HTTPS**.
