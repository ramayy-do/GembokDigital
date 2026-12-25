"""Pengujian otomatis (pytest) untuk modul kripto, SQLite, dan endpoint Flask GembokDigital."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Gunakan iterasi minimum valid saat pengujian otomatis agar test berjalan cepat
os.environ["GDGM_KDF_ITERATIONS"] = "100000"

from crypto_utils import (
    HEADER_SIZE,
    CryptoAuthError,
    CryptoFormatError,
    CryptoValidationError,
    decrypt_file,
    encrypt_file,
    sanitize_filename,
)
from db import ambil_riwayat, catat_transaksi, init_db

TEST_PASS = "SandiPengujian#2026"


def test_roundtrip_text_and_binary():
    raw = b"Halo GembokDigital! \x00\xff\xfe" + os.urandom(2048)
    enc, enc_name, meta = encrypt_file(raw, "laporan uji.pdf", TEST_PASS, iterations=100_000)
    assert enc_name == "laporan uji.pdf.enc"
    assert enc.startswith(b"GDGM")
    assert b"Halo GembokDigital" not in enc

    dec, dec_name, _ = decrypt_file(enc, TEST_PASS)
    assert dec == raw
    assert dec_name == "laporan uji.pdf"
    assert meta["iterasi_kdf"] == 100_000


def test_roundtrip_empty_file():
    enc, _, _ = encrypt_file(b"", "kosong.txt", TEST_PASS, iterations=100_000)
    dec, dec_name, _ = decrypt_file(enc, TEST_PASS)
    assert dec == b""
    assert dec_name == "kosong.txt"


def test_unique_salt_and_iv_each_encryption():
    raw = b"Isi file identik"
    enc1, _, _ = encrypt_file(raw, "a.txt", TEST_PASS, iterations=100_000)
    enc2, _, _ = encrypt_file(raw, "a.txt", TEST_PASS, iterations=100_000)
    assert enc1 != enc2


def test_wrong_password_rejected_generically():
    enc, _, _ = encrypt_file(b"rahasia uji", "a.txt", TEST_PASS, iterations=100_000)
    with pytest.raises(CryptoAuthError) as exc:
        decrypt_file(enc, "SandiSalah#2026")
    assert exc.value.code == "DEKRIPSI_GAGAL"


def test_tampered_ciphertext_tag_and_header_rejected():
    enc, _, _ = encrypt_file(b"rahasia uji integritas", "a.txt", TEST_PASS, iterations=100_000)

    for idx in (HEADER_SIZE - 1, HEADER_SIZE, len(enc) - 1):
        mod = bytearray(enc)
        mod[idx] ^= 0x01
        with pytest.raises(CryptoAuthError):
            decrypt_file(bytes(mod), TEST_PASS)


def test_invalid_magic_and_dos_iteration_rejected():
    with pytest.raises(CryptoFormatError):
        decrypt_file(b"NOPE" + b"\x00" * 80, TEST_PASS)

    # Iterasi diubah menjadi angka ekstrem (melebihi MAX_ITERATIONS)
    enc, _, _ = encrypt_file(b"data", "a.txt", TEST_PASS, iterations=100_000)
    bad_iter = bytearray(enc)
    bad_iter[5:9] = (99_999_999).to_bytes(4, "big")
    with pytest.raises(CryptoFormatError) as exc:
        decrypt_file(bytes(bad_iter), TEST_PASS)
    assert exc.value.code == "PARAMETER_KDF_INVALID"


def test_password_min_length_and_filename_sanitize():
    with pytest.raises(CryptoValidationError):
        encrypt_file(b"data", "a.txt", "pendek", iterations=100_000)

    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("C:\\Windows\\System32\\uji.txt") == "uji.txt"


def test_sqlite_metadata_logging(tmp_path):
    db_file = tmp_path / "test.db"
    init_db(db_file)
    catat_transaksi(
        jenis_aksi="KUNCI",
        status="BERHASIL",
        ukuran_input_byte=120,
        ukuran_output_byte=190,
        versi_format=1,
        iterasi_kdf=100_000,
        durasi_ms=42,
        db_path=db_file,
    )
    catat_transaksi(
        jenis_aksi="BUKA",
        status="GAGAL",
        ukuran_input_byte=190,
        versi_format=1,
        iterasi_kdf=100_000,
        durasi_ms=38,
        kode_error="DEKRIPSI_GAGAL",
        db_path=db_file,
    )
    res = ambil_riwayat(limit=10, db_path=db_file)
    assert res["ringkasan"]["total_kunci"] == 1
    assert res["ringkasan"]["total_buka"] == 0
    assert res["ringkasan"]["total_gagal"] == 1
    assert len(res["data"]) == 2


def test_flask_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("GDGM_DB_PATH", str(tmp_path / "api.db"))
    import importlib
    import app as app_module

    importlib.reload(app_module)
    client = app_module.app.test_client()

    # 1. Health check
    h = client.get("/api/health")
    assert h.status_code == 200

    # 2. Enkripsi
    r_enc = client.post(
        "/api/kunci",
        data={
            "file": (io.BytesIO(b"isi berkas e2e uji"), "catatan uji.txt"),
            "password": TEST_PASS,
            "password_confirm": TEST_PASS,
        },
        content_type="multipart/form-data",
    )
    assert r_enc.status_code == 200
    enc_data = r_enc.data
    assert enc_data.startswith(b"GDGM")

    # 3. Dekripsi sukses
    r_dec = client.post(
        "/api/buka",
        data={"file": (io.BytesIO(enc_data), "ganti_nama.enc"), "password": TEST_PASS},
        content_type="multipart/form-data",
    )
    assert r_dec.status_code == 200
    assert r_dec.data == b"isi berkas e2e uji"
    assert r_dec.headers["X-Filename-Utf8"] == "catatan%20uji.txt"

    # 4. Dekripsi gagal (kata sandi salah)
    r_bad = client.post(
        "/api/buka",
        data={"file": (io.BytesIO(enc_data), "ganti_nama.enc"), "password": "SalahPassword123!"},
        content_type="multipart/form-data",
    )
    assert r_bad.status_code == 400

    # 5. Riwayat SQLite mencatat 3 transaksi tanpa menyimpan kata sandi/nama asli
    hist = client.get("/api/riwayat").get_json()
    assert hist["ringkasan"]["total_kunci"] == 1
    assert hist["ringkasan"]["total_buka"] == 1
    assert hist["ringkasan"]["total_gagal"] == 1
    assert TEST_PASS not in str(hist)
    assert "catatan uji.txt" not in str(hist)
