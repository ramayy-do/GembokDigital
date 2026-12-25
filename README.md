# GembokDigital — Implementasi Awal (Tugas 5 Kriptografi)

Aplikasi web satu layar untuk mengunci (enkripsi) dan membuka (dekripsi) berkas dengan kata sandi menggunakan **PBKDF2-HMAC-SHA256** dan **AES-256-GCM**. Proyek capstone kelompok **GembokDigital** — Teknik Informatika S1, Universitas Dian Nuswantoro.

* **Anggota Tim:**
  * Rama Adhi Saputra (`A11.2024.15847`) — *Project Lead, Back-End / Crypto Developer*
  * Muhammad Fauzil Adhim (`A11.2024.15853`) — *Front-End, UI/UX & Dokumentasi*

---

## Fitur yang Sudah Berjalan

1. **Kunci File (`POST /api/kunci`)** — Unggah berkas (maks. 25 MB), validasi kata sandi minimal 12 karakter & konfirmasi, derivasi kunci **PBKDF2-HMAC-SHA256** (600.000 iterasi, `salt` 16 byte acak), enkripsi **AES-256-GCM** (`IV` 12 byte acak, *header* sebagai AAD, `tag` 16 byte), dan unduh `<nama_asli>.enc`.
2. **Buka File (`POST /api/buka`)** — Unggah berkas `.enc`, verifikasi *magic bytes* `GDGM`, versi, batas iterasi KDF, serta autentikasi tag GCM. Nama berkas asli pulih dari muatan terenkripsi meskipun berkas `.enc` sempat diubah namanya.
3. **Log Transaksi SQLite (`GET /api/riwayat`)** — Menyimpan **metadata non-sensitif saja** (waktu, aksi, status, ukuran, versi format, jumlah iterasi, durasi, kode galat). Kata sandi, kunci turunan, *salt*, *IV*, isi berkas, dan nama asli berkas **tidak pernah disimpan**.
4. **Antarmuka Prototipe Terintegrasi** — Tampilan identik dengan prototipe Tugas 4 (dukungan mode terang/gelap, *drag-and-drop*, indikator kekuatan kata sandi, tombol tampilkan sandi, serta panel riwayat SQLite pada tab **Cara kerja**).

---

## Perubahan & Penyempurnaan dari Rancangan Tugas 4

* **Pesan galat generik pada AES-GCM:** Menyamakan perilaku dengan teori kriptografi; kata sandi salah dan berkas rusak/dimodifikasi mengembalikan satu pesan generik yang sama.
* **Struktur *inner payload*:** Menetapkan `[2 byte panjang nama][UTF-8 nama tersanitasi][isi berkas]` agar nama asli aman dipulihkan dan terhindar dari *path traversal*.
* **Validasi rentang iterasi KDF:** Mencegah serangan *DoS* dari nilai iterasi ekstrem pada *header* `.enc` unggahan (rentang aman: `100.000` – `2.000.000`).
* **Keputusan arsitektur & basis data:** Mengunci arsitektur **HTML/CSS/JS ↔ Python Flask ↔ SQLite** agar alur *end-to-end* terhubung sesuai kebutuhan Tugas 5.
* **Penamaan berkas unduhan:** Memakai `<nama_asli>.enc` demi kemudahan pengguna awam; oleh karena itu nama berkas luar dicatat jujur sebagai metadata yang tidak disembunyikan.

---

## Kebutuhan Perangkat & Dependensi

* Python **3.10+** (direkomendasikan 3.11 atau lebih baru)
* `pip` dan modul `venv`
* Dependensi Python (lihat `requirements.txt`):
  * `Flask>=3.0,<4.0`
  * `cryptography>=42.0`
  * `pytest>=8.0` (untuk pengujian otomatis)
* Peramban modern (Brave, Chrome, Firefox, Edge)

---

## Cara Instalasi & Menjalankan

### 1. Linux (CachyOS / Arch / Ubuntu)

```bash
cd GembokDigital_Tugas5
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### 2. Windows (PowerShell)

```powershell
cd GembokDigital_Tugas5
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Setelah server aktif, buka peramban dan akses: **http://127.0.0.1:5000**

*(Basis data `data/gembok_digital.db` dibuat otomatis saat pertama kali dijalankan.)*

### Konfigurasi Opsional (Variabel Lingkungan)

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `GDGM_KDF_ITERATIONS` | `600000` | Jumlah iterasi PBKDF2 untuk enkripsi baru (`100000`–`2000000`) |
| `GDGM_PORT` | `5000` | Port server lokal Flask |
| `GDGM_DB_PATH` | `data/gembok_digital.db` | Lokasi berkas basis data SQLite |

---

## Menjalankan Bukti Uji & Pengujian Otomatis

```bash
# 1. Cetak bukti uji sebelum/sesudah enkripsi dan uji negatif di terminal
python demo_uji.py --demo

# 2. Jalankan seluruh pengujian unit & integrasi (pytest)
pytest -v
```

---

## Pengelolaan Kunci & Catatan Keamanan

* **Kata sandi tidak pernah disimpan** di basis data, berkas konfigurasi, maupun *log* server.
* Kunci 256-bit hanya diturunkan sementara di memori (RAM) selama satu permintaan lalu dilepas kembali.
* Setiap proses enkripsi membangkitkan `salt` 16 byte dan `IV` 12 byte acak baru dari CSPRNG (`os.urandom`).
* Seluruh *header* (37 byte: `GDGM`, versi, iterasi, `salt`, `IV`) ikut diautentikasi sebagai *Additional Authenticated Data* (AAD).
* **Penting:** Untuk deployment di jaringan publik/hosting, aplikasi **wajib** berjalan di balik **HTTPS** (mis. reverse proxy Caddy/Nginx) agar kata sandi terenkripsi selama transit.
