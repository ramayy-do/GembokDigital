"""Skrip pengujian terstruktur Tugas 6 untuk GembokDigital:
1. Uji round-trip multi-format (.txt, .pdf, .png, .zip, 0-byte, nama Unicode/spasi).
2. Benchmark kinerja PBKDF2-HMAC-SHA256 + AES-256-GCM (ukuran 1 KB - 25 MB & variasi iterasi).
3. Audit biner basis data SQLite (memastikan nol kebocoran sandi, kunci, maupun nama berkas asli).

Contoh pemakaian:
    .venv/bin/python benchmark_uji.py
    .venv/bin/python benchmark_uji.py --audit-db data/gembok_digital.db --check-secret ContohSandiUji#2026 --check-name pesan_uji_dummy.txt
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from crypto_utils import (
    DEFAULT_ITERATIONS,
    decrypt_file,
    derive_key,
    encrypt_file,
    parse_enc_header,
)
from db import ambil_riwayat, catat_transaksi, checkpoint_wal, init_db

ROOT = Path(__file__).resolve().parent
DATA_UJI = ROOT / "data_uji"
DUMMY_PASS = "ContohSandiUji#2026"
FORBIDDEN_COLS = {
    "password", "kata_sandi", "sandi", "key", "kunci",
    "salt", "iv", "nonce", "filename", "nama_berkas", "content", "isi",
}


def sha256_short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16] + "..."


def run_multiformat_tests(iterations: int = DEFAULT_ITERATIONS) -> None:
    print("=== 1. UJI ROUND-TRIP MULTI-FORMAT ===")
    print(f"Iterasi KDF: {iterations:,}")
    print(f"{'Berkas Uji':<34} | {'Asli':>9} | {'Terenkripsi':>11} | {'Enc ms':>6} | {'Dec ms':>6} | {'Status'}")
    print("-" * 92)

    cases: list[tuple[str, bytes, str]] = []
    for fname in ["pesan_uji_dummy.txt", "dokumen_uji_dummy.pdf", "gambar_uji_dummy.png", "arsip_uji_dummy.zip"]:
        fp = DATA_UJI / fname
        if fp.exists():
            cases.append((fname, fp.read_bytes(), fname))

    cases.append(("berkas_kosong_0byte.txt", b"", "berkas_kosong_0byte.txt"))
    cases.append(("Laporan Kripto — é (spasi).txt", b"Uji nama Unicode & spasi! 12345", "Laporan Kripto — é (spasi).txt"))

    for label, raw, orig_name in cases:
        t0 = time.perf_counter()
        enc, _enc_name, _meta = encrypt_file(raw, orig_name, DUMMY_PASS, iterations=iterations)
        t_enc = int((time.perf_counter() - t0) * 1000)

        t1 = time.perf_counter()
        dec, dec_name, _ = decrypt_file(enc, DUMMY_PASS)
        t_dec = int((time.perf_counter() - t1) * 1000)

        ok = (sha256_short(raw) == sha256_short(dec)) and (raw == dec) and (dec_name == orig_name)
        status = "LULUS (SHA identik)" if ok else "GAGAL"
        print(f"{label:<34} | {len(raw):>7} B | {len(enc):>9} B | {t_enc:>6} | {t_dec:>6} | {status}")


def run_size_benchmark(iterations: int = DEFAULT_ITERATIONS) -> None:
    print("\n=== 2. BENCHMARK UKURAN BERKAS (ITERASI TETAP) ===")
    print(f"Lingkungan : Python {platform.python_version()} | {platform.system()} {platform.machine()} | Iterasi: {iterations:,}")
    print(f"{'Ukuran Input':<14} | {'Ukuran .enc':>12} | {'Overhead':>9} | {'Enc ms':>7} | {'Dec ms':>7} | {'Total ms':>8}")
    print("-" * 74)

    sizes = [
        ("1 KB", 1024),
        ("1 MB", 1 * 1024 * 1024),
        ("10 MB", 10 * 1024 * 1024),
        ("25 MB", 25 * 1024 * 1024),
    ]
    for label, nbytes in sizes:
        payload = os.urandom(nbytes)
        t0 = time.perf_counter()
        enc, _, _ = encrypt_file(payload, f"uji_{label.replace(' ', '')}.bin", DUMMY_PASS, iterations=iterations)
        t_enc = int((time.perf_counter() - t0) * 1000)

        t1 = time.perf_counter()
        dec, _, _ = decrypt_file(enc, DUMMY_PASS)
        t_dec = int((time.perf_counter() - t1) * 1000)

        assert dec == payload
        overhead = len(enc) - len(payload)
        print(f"{label:<14} | {len(enc):>10} B | {overhead:>7} B | {t_enc:>7} | {t_dec:>7} | {t_enc + t_dec:>8}")


def run_iteration_benchmark() -> None:
    print("\n=== 3. BENCHMARK VARIASI ITERASI PBKDF2-HMAC-SHA256 (BERKAS 1 MB) ===")
    payload = os.urandom(1 * 1024 * 1024)
    print(f"{'Iterasi KDF':<14} | {'KDF ms':>8} | {'Enc ms':>8} | {'Dec ms':>8} | {'Total ms':>8}")
    print("-" * 58)

    for iters in (300_000, 600_000, 1_000_000):
        salt = os.urandom(16)
        tk0 = time.perf_counter()
        _ = derive_key(DUMMY_PASS, salt, iters)
        t_kdf = int((time.perf_counter() - tk0) * 1000)

        t0 = time.perf_counter()
        enc, _, _ = encrypt_file(payload, "bench_1mb.bin", DUMMY_PASS, iterations=iters)
        t_enc = int((time.perf_counter() - t0) * 1000)

        t1 = time.perf_counter()
        dec, _, _ = decrypt_file(enc, DUMMY_PASS)
        t_dec = int((time.perf_counter() - t1) * 1000)

        assert dec == payload
        print(f"{iters:>14,} | {t_kdf:>8} | {t_enc:>8} | {t_dec:>8} | {t_enc + t_dec:>8}")


def audit_sqlite_file(db_path: Path, secrets: list[str], names: list[str], extra_bytes: list[bytes] | None = None) -> bool:
    print(f"\n=== 4. AUDIT SKEMA & BINER BASIS DATA SQLITE ({db_path.name}) ===")
    if not db_path.exists():
        print(f"PERINGATAN: berkas basis data tidak ditemukan di {db_path}")
        return False

    checkpoint_wal(db_path)

    with closing(sqlite3.connect(str(db_path))) as conn:
        cols_info = conn.execute("PRAGMA table_info(log_transaksi);").fetchall()
        col_names = [row[1] for row in cols_info]
        row_count = conn.execute("SELECT COUNT(*) FROM log_transaksi;").fetchone()[0]

    bad_cols = sorted(set(c.lower() for c in col_names) & FORBIDDEN_COLS)
    print(f"Kolom tabel log_transaksi : {', '.join(col_names)}")
    print(f"Jumlah baris tercatat     : {row_count}")
    print(f"Kolom sensitif terdeteksi : {bad_cols if bad_cols else 'TIDAK ADA (AMAN)'}")

    raw_blobs = [db_path.read_bytes()]
    for suffix in ("-wal", "-shm"):
        side = Path(str(db_path) + suffix)
        if side.exists():
            raw_blobs.append(side.read_bytes())
    combined = b"".join(raw_blobs)

    leaks: list[str] = []
    for s in secrets:
        if s and s.encode("utf-8") in combined:
            leaks.append(f"secret:{s[:4]}***")
    for n in names:
        if n and n.encode("utf-8") in combined:
            leaks.append(f"filename:{n}")
    for b in extra_bytes or []:
        if b and b in combined:
            leaks.append(f"binary_len:{len(b)}")

    print(f"Total ukuran biner diaudit: {len(combined)} byte")
    print(f"Temuan kebocoran data     : {leaks if leaks else '0 kebocoran (AMAN)'}")
    return (not bad_cols) and (not leaks)


def run_temp_sqlite_audit() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "audit_uji.db"
        init_db(tmp_db)
        raw = b"DATA_RAHASIA_AUDIT_DUMMY_XYZ"
        secret = "SandiAuditUnik#2026!"
        fname = "berkas_rahasia_audit.txt"
        enc, _, meta = encrypt_file(raw, fname, secret, iterations=DEFAULT_ITERATIONS)
        hdr = parse_enc_header(enc)
        key = derive_key(secret, hdr["salt"], hdr["iterasi_kdf"])

        catat_transaksi(
            jenis_aksi="KUNCI",
            status="BERHASIL",
            ukuran_input_byte=meta["ukuran_input_byte"],
            ukuran_output_byte=meta["ukuran_output_byte"],
            versi_format=meta["versi_format"],
            iterasi_kdf=meta["iterasi_kdf"],
            durasi_ms=420,
            db_path=tmp_db,
        )
        _ = ambil_riwayat(limit=5, db_path=tmp_db)
        return audit_sqlite_file(tmp_db, [secret], [fname], [raw, key, hdr["salt"], hdr["iv"]])


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark & Audit Terstruktur GembokDigital (Tugas 6)")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="Iterasi KDF untuk uji multi-format & ukuran")
    parser.add_argument("--audit-db", type=Path, help="Path ke berkas SQLite yang ingin diaudit (mis. data/gembok_digital.db)")
    parser.add_argument("--check-secret", action="append", default=[], help="Kata sandi dummy untuk dicek ketiadaannya di DB")
    parser.add_argument("--check-name", action="append", default=[], help="Nama berkas uji untuk dicek ketiadaannya di DB")
    parser.add_argument("--skip-bench", action="store_true", help="Lewati benchmark ukuran & iterasi")
    args = parser.parse_args()

    if args.audit_db:
        ok = audit_sqlite_file(args.audit_db, args.check_secret, args.check_name)
        raise SystemExit(0 if ok else 1)

    run_multiformat_tests(iterations=args.iterations)
    if not args.skip_bench:
        run_size_benchmark(iterations=args.iterations)
        run_iteration_benchmark()
    ok = run_temp_sqlite_audit()
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
