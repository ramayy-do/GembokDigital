"""Skrip CLI untuk menghasilkan bukti uji data sebelum, sesudah enkripsi, dan uji negatif.

Jalankan:
    .venv/bin/python demo_uji.py --demo
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import time
from pathlib import Path

from crypto_utils import (
    HEADER_SIZE,
    CryptoAuthError,
    decrypt_file,
    encrypt_file,
    parse_enc_header,
)

SAMPLE_FILE = Path(__file__).resolve().parent / "data_uji" / "pesan_uji_dummy.txt"
DUMMY_TEST_PASS = "ContohSandiUji#2026"  # HANYA data uji fiktif, bukan kredensial asli!


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo bukti uji enkripsi & dekripsi GembokDigital")
    parser.add_argument("--demo", action="store_true", help="Gunakan kata sandi dummy uji coba otomatis")
    parser.add_argument("--file", type=Path, default=SAMPLE_FILE, help="Berkas uji masukan")
    args = parser.parse_args()

    if not args.file.exists():
        raise SystemExit(f"Berkas uji tidak ditemukan: {args.file}")

    password = DUMMY_TEST_PASS if args.demo else getpass.getpass("Masukkan kata sandi uji (>= 12 karakter): ")
    raw_bytes = args.file.read_bytes()
    sha_awal = hashlib.sha256(raw_bytes).hexdigest()

    print("=== 1. DATA SEBELUM ENKRIPSI (PLAINTEXT) ===")
    print(f"Nama berkas : {args.file.name}")
    print(f"Ukuran      : {len(raw_bytes)} byte")
    print(f"SHA-256     : {sha_awal}")
    print("Cuplikan isi:")
    print(raw_bytes.decode("utf-8", errors="replace").strip())

    print("\n=== 2. PROSES ENKRIPSI (PBKDF2-HMAC-SHA256 + AES-256-GCM) ===")
    t0 = time.perf_counter()
    enc_bytes, enc_name, _meta = encrypt_file(raw_bytes, args.file.name, password)
    dur_enc = int((time.perf_counter() - t0) * 1000)
    hdr = parse_enc_header(enc_bytes)

    print(f"Nama keluaran : {enc_name}")
    print(f"Ukuran .enc   : {len(enc_bytes)} byte (header {HEADER_SIZE} byte + ciphertext + tag 16 byte)")
    print(f"Magic         : {hdr['magic'].decode('ascii')}")
    print(f"Versi format  : {hdr['versi_format']}")
    print(f"Iterasi KDF   : {hdr['iterasi_kdf']:,}")
    print(f"Salt (hex)    : {hdr['salt'].hex()}")
    print(f"IV (hex)      : {hdr['iv'].hex()}")
    print(f"Ciphertext+Tag (64 byte pertama hex): {enc_bytes[HEADER_SIZE:HEADER_SIZE+64].hex()}")
    print(f"Waktu enkripsi: {dur_enc} ms")
    print(f"Plaintext bocor di ciphertext? : {b'DOKUMEN UJI COBA' in enc_bytes}")

    print("\n=== 3. DEKRIPSI BERHASIL (KATA SANDI BENAR) ===")
    t1 = time.perf_counter()
    dec_bytes, dec_name, _ = decrypt_file(enc_bytes, password)
    dur_dec = int((time.perf_counter() - t1) * 1000)
    sha_akhir = hashlib.sha256(dec_bytes).hexdigest()
    print(f"Nama pulih    : {dec_name}")
    print(f"Ukuran pulih  : {len(dec_bytes)} byte")
    print(f"SHA-256       : {sha_akhir}")
    print(f"Identik 100%? : {sha_awal == sha_akhir}")
    print(f"Waktu dekripsi: {dur_dec} ms")

    print("\n=== 4. UJI NEGATIF A: KATA SANDI SALAH ===")
    try:
        decrypt_file(enc_bytes, password + "X")
        print("GAGAL: seharusnya ditolak!")
    except CryptoAuthError as exc:
        print(f"DITOLAK [{exc.code}]: {exc.message}")

    print("\n=== 5. UJI NEGATIF B: MODIFIKASI 1 BYTE CIPHERTEXT ===")
    tampered = bytearray(enc_bytes)
    tampered[-1] ^= 0x01
    try:
        decrypt_file(bytes(tampered), password)
        print("GAGAL: seharusnya ditolak!")
    except CryptoAuthError as exc:
        print(f"DITOLAK [{exc.code}]: {exc.message}")

    print("\n=== 6. UJI NEGATIF C: MODIFIKASI 1 BYTE HEADER (AAD) ===")
    tampered_hdr = bytearray(enc_bytes)
    tampered_hdr[HEADER_SIZE - 1] ^= 0x01  # ubah 1 byte pada IV
    try:
        decrypt_file(bytes(tampered_hdr), password)
        print("GAGAL: seharusnya ditolak!")
    except CryptoAuthError as exc:
        print(f"DITOLAK [{exc.code}]: {exc.message}")


if __name__ == "__main__":
    main()
