<div align="center">

# 🔐 GembokDigital

**Aplikasi Web Enkripsi & Dekripsi Berkas Lokal berbasis PBKDF2-HMAC-SHA256 & AES-256-GCM**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Web_Framework-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Pytest](https://img.shields.io/badge/Pytest-16%20Passed-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Security](https://img.shields.io/badge/Crypto-AES--256--GCM-2EA043?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/ramayy-do/GembokDigital)

*Proyek Capstone UAS Mata Kuliah Kriptografi — Jalur 2: Implementasi Kriptografi pada Aplikasi*  
**Universitas Dian Nuswantoro (UDINUS), Semarang**

[Fitur Utama](#-fitur-utama) • [Arsitektur Kriptografi](#-arsitektur-kriptografi) • [Instalasi & Menjalankan](#-instalasi--menjalankan-lintas-sistem-operasi) • [Pengujian & Benchmark](#-pengujian-benchmark--audit-database) • [Tim Pengembang](#-tim-pengembang)

</div>

---

## 📌 Ringkasan Proyek

**GembokDigital** adalah aplikasi web lokal satu layar yang dirancang untuk mengunci (enkripsi) dan membuka (dekripsi) berbagai format berkas digital menggunakan kata sandi. Aplikasi ini menerapkan prinsip **zero-storage**: kata sandi, kunci turunan, salt, IV, maupun isi dan nama asli berkas tidak pernah disimpan di server atau basis data.

---

## ✨ Fitur Utama

- **Enkripsi Terautentikasi (AEAD):** Menggunakan `AES-256-GCM` dengan `PBKDF2-HMAC-SHA256` (`600.000` iterasi) untuk menjamin kerahasiaan sekaligus keutuhan data.
- **Anti-Tamper & Verifikasi Integritas:** Header AAD (`37 byte`) dan tag autentikasi GCM (`16 byte`) mendeteksi modifikasi 1 byte sekalipun pada berkas `.enc`.
- **Validasi Kata Sandi Ketat:** Menolak kata sandi kurang dari 12 karakter maupun kata sandi yang hanya berisi spasi, namun tetap mendukung *passphrase* dengan spasi di antara kata.
- **Antarmuka Ramah Pengguna:** Mendukung *drag & drop*, tombol **Reset**, pengiriman formulir via tombol **Enter**, indikator kekuatan kata sandi, peringatan batas ukuran berkas (`.enc` maks. `25 MB` berkas asli), serta pengubah **Tema Terang/Gelap** (`localStorage`).
- **Audit-Friendly Metadata Logging:** Basis data SQLite lokal (`data/gembok_digital.db`) hanya mencatat metadata teknis non-sensitif (waktu, jenis aksi, status, ukuran, versi format, iterasi KDF, durasi, dan kode error).

---

## 🔒 Arsitektur Kriptografi

| Komponen | Spesifikasi |
| :--- | :--- |
| **Fungsi Derivasi Kunci (KDF)** | `PBKDF2-HMAC-SHA256` (`600.000` iterasi, default OWASP) |
| **Algoritma Enkripsi** | `AES-256-GCM` (Authenticated Encryption with Associated Data) |
| **Salt & IV (Nonce)** | Acak kriptografis per transaksi (`Salt: 16 byte`, `IV: 12 byte`) |
| **Header AAD** | `37 byte` (`magic`, versi format, iterasi KDF, salt, IV) |
| **Tag Autentikasi GCM** | `16 byte` |
| **Batas Ukuran Berkas** | Maksimal `25 MB` (berkas asli) |
| **Overhead Ukuran Berkas `.enc`** | Konstan ~`66–67 byte` (+ panjang nama berkas) |

---

## 📁 Struktur Repositori

```text
GembokDigital/
├── app.py                  # Server Flask, endpoint API & header keamanan HTTP
├── crypto_utils.py         # Modul enkripsi/dekripsi (PBKDF2 + AES-256-GCM)
├── db.py                   # Manajemen koneksi SQLite & logging metadata non-sensitif
├── schema.sql              # Skema tabel log_transaksi
├── demo_uji.py             # Skrip demonstrasi CLI & 3 skenario uji negatif
├── benchmark_uji.py        # Uji multi-format, benchmark 1 KB–25 MB & audit biner DB
├── requirements.txt        # Daftar dependensi Python (Flask, cryptography, pytest)
├── templates/
│   └── index.html          # Antarmuka web satu layar (Kunci file / Buka file / Cara kerja)
├── static/
│   ├── app.js              # Logika validasi, submit Enter, tema & sinkronisasi /api/health
│   └── style.css           # Desain antarmuka responsif (Mode Terang & Gelap)
├── data_uji/               # Berkas dummy pengujian (.txt, .pdf, .png, .zip)
└── tests/
    └── test_gembok.py      # 16 pengujian otomatis berbasis pytest
```

---

## 💻 Instalasi & Menjalankan (Lintas Sistem Operasi)

### Prasyarat
- **Python 3.10+** (disarankan Python 3.11+)
- **Git**

### 1. Clone Repositori
```bash
git clone https://github.com/ramayy-do/GembokDigital.git
cd GembokDigital
```

---

### 2. Linux — CachyOS / Arch Linux (`fish` shell)
> Tidak perlu menjalankan `source .venv/bin/activate` — langsung panggil biner di dalam `.venv/bin/`.

```fish
# Pasang Python & venv jika belum tersedia
sudo pacman -S --needed python git

# Buat virtual environment & pasang dependensi
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# Jalankan server web lokal
.venv/bin/python app.py
```

### 3. Linux — Bash / Zsh (Ubuntu, Debian, Fedora, Arch)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### 4. macOS (Terminal / Zsh)
```zsh
# Pastikan Python 3 terpasang (mis. via Homebrew: brew install python)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### 5. Windows (PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```
> Jika PowerShell menampilkan *execution policy error*, jalankan `.\.venv\Scripts\python.exe app.py` secara langsung tanpa aktivasi.

### 6. Windows (Command Prompt / CMD)
```cmd
py -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
python app.py
```

---

### Akses Aplikasi
Setelah server berjalan, buka peramban Anda di:
```text
http://127.0.0.1:5000
```
*(Peringatan `WARNING: This is a development server` dari Flask bersifat normal untuk pengujian lokal. Untuk deployment publik, gunakan server WSGI produksi seperti Gunicorn atau Waitress di balik HTTPS.)*

---

## 🧪 Pengujian, Benchmark & Audit Database

Gunakan perintah berikut sesuai sistem operasi Anda untuk menjalankan **16 pengujian otomatis**, **demo CLI**, **benchmark kinerja**, dan **audit biner SQLite**:

### Linux (CachyOS / Arch — `fish`)
```fish
# 1. Jalankan 16 pengujian otomatis (pytest)
.venv/bin/pytest -v

# 2. Jalankan demonstrasi CLI & uji negatif
.venv/bin/python demo_uji.py --demo

# 3. Jalankan uji multi-format & benchmark (1 KB–25 MB, variasi iterasi)
.venv/bin/python benchmark_uji.py

# 4. Audit biner database lokal (pastikan 0 kebocoran)
.venv/bin/python benchmark_uji.py --audit-db data/gembok_digital.db --check-secret ContohSandiUji#2026
```

### Linux (Bash/Zsh) & macOS
```bash
# Dengan .venv aktif:
pytest -v
python demo_uji.py --demo
python benchmark_uji.py
python benchmark_uji.py --audit-db data/gembok_digital.db --check-secret ContohSandiUji#2026
```

### Windows (PowerShell / CMD)
```powershell
# Dengan .venv aktif (atau ganti dengan .\.venv\Scripts\python.exe):
pytest -v
python demo_uji.py --demo
python benchmark_uji.py
python benchmark_uji.py --audit-db data\gembok_digital.db --check-secret ContohSandiUji#2026
```

---

## 📊 Ringkasan Hasil Pengujian Terbaru (Tugas 6)

- **Pytest:** `16 passed in 3.26s` (Linux x86_64, Python 3.14.10).
- **Round-Trip Multi-Format:** `.txt`, `.pdf`, `.png`, `.zip`, berkas kosong `0 byte`, dan nama Unicode/spasi seluruhnya **LULUS (SHA-256 identik)**.
- **Benchmark (`600.000` iterasi PBKDF2):**
  - `1 KB`: `371 ms` enkripsi / `388 ms` dekripsi (`overhead 66 B`)
  - `25 MB`: `402 ms` enkripsi / `403 ms` dekripsi (`overhead 67 B`)
- **Audit Biner SQLite (`data/gembok_digital.db`):** `5 baris` tercatat, `16.384 byte` dipindai, **0 kebocoran data (AMAN)**.

---

## 👥 Tim Pengembang

**Mata Kuliah:** Kriptografi (Semester 5) — Universitas Dian Nuswantoro  
**Dosen Pengampu:** Adhitya Nugraha S.Kom, M.CS.

| Nama | NIM | Peran |
| :--- | :--- | :--- |
| **Rama Adhi Saputra** | `A11.2024.15847` | Project Lead, Back-End Flask, Modul Kriptografi & Pengujian Otomatis |
| **Muhammad Fauzil Adhim** | `A11.2024.15853` | Front-End UI/UX, Dokumentasi Pengujian & Penyusunan Laporan |

---

<div align="center">

<sub>© 2026 Tim GembokDigital — Teknik Informatika, Universitas Dian Nuswantoro</sub>

</div>