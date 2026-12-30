"""Pengujian otomatis (pytest) lengkap Tugas 6 untuk GembokDigital.

Mencakup modul kriptografi, multi-format, validasi batas, anti-tamper,
keamanan endpoint HTTP, kontrol akses/metode, audit SQLite biner, dan alur E2E.
"""

from __future__ import annotations

import importlib
import io
import os
import sqlite3
import sys
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Iterasi minimum valid (100.000) agar suite pengujian berjalan cepat
os.environ["GDGM_KDF_ITERATIONS"] = "100000"

from crypto_utils import (
    HEADER_SIZE,
    MAX_FILE_SIZE,
    CryptoAuthError,
    CryptoFormatError,
    CryptoValidationError,
    decrypt_file,
    derive_key,
    encrypt_file,
    parse_enc_header,
    sanitize_filename,
)
from db import ambil_riwayat, catat_transaksi, checkpoint_wal, init_db

TEST_PASS = "SandiPengujian#2026"
PASSPHRASE_WITH_SPACES = "kopi panas pagi di semarang"


def make_flask_client(tmp_path, monkeypatch):
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("GDGM_DB_PATH", str(db_file))
    import app as app_module

    importlib.reload(app_module)
    return app_module.app.test_client(), db_file


def make_sample_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("isi.txt", "Berkas dummy di dalam arsip ZIP.")
    return buf.getvalue()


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


def test_roundtrip_multiformat_and_unicode_filename():
    samples = [
        ("pesan_uji_dummy.txt", (ROOT / "data_uji" / "pesan_uji_dummy.txt").read_bytes()),
        ("dokumen_uji_dummy.pdf", (ROOT / "data_uji" / "dokumen_uji_dummy.pdf").read_bytes()),
        ("gambar_uji_dummy.png", (ROOT / "data_uji" / "gambar_uji_dummy.png").read_bytes()),
        ("arsip_uji_dummy.zip", make_sample_zip()),
        ("Laporan Kripto — é (2026).txt", b"Konten uji Unicode"),
    ]
    for fname, raw in samples:
        enc, enc_name, _ = encrypt_file(raw, fname, TEST_PASS, iterations=100_000)
        assert enc_name == f"{fname}.enc"
        dec, dec_name, _ = decrypt_file(enc, TEST_PASS)
        assert dec == raw
        assert dec_name == fname


def test_unique_salt_and_iv_each_encryption():
    raw = b"Isi file identik"
    enc1, _, _ = encrypt_file(raw, "a.txt", TEST_PASS, iterations=100_000)
    enc2, _, _ = encrypt_file(raw, "a.txt", TEST_PASS, iterations=100_000)
    assert enc1 != enc2
    assert parse_enc_header(enc1)["salt"] != parse_enc_header(enc2)["salt"]
    assert parse_enc_header(enc1)["iv"] != parse_enc_header(enc2)["iv"]


def test_whitespace_only_password_rejected_but_passphrase_allowed():
    with pytest.raises(CryptoValidationError) as exc:
        encrypt_file(b"data", "a.txt", " " * 14, iterations=100_000)
    assert exc.value.code == "VALIDASI_SANDI"

    with pytest.raises(CryptoValidationError):
        encrypt_file(b"data", "a.txt", "\t\n  " * 4, iterations=100_000)

    # Frasa sandi dengan spasi di antara kata tetap valid
    enc, _, _ = encrypt_file(b"data", "a.txt", PASSPHRASE_WITH_SPACES, iterations=100_000)
    dec, _, _ = decrypt_file(enc, PASSPHRASE_WITH_SPACES)
    assert dec == b"data"


def test_password_min_length_and_filename_sanitize():
    with pytest.raises(CryptoValidationError):
        encrypt_file(b"data", "a.txt", "pendek", iterations=100_000)

    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("C:\\Windows\\System32\\uji.txt") == "uji.txt"
    assert sanitize_filename("file\x00nama<buruk>?.txt") == "file_nama_buruk_.txt"
    assert sanitize_filename("..") == "berkas"

    long_name = "a" * 300 + ".pdf"
    sanitized = sanitize_filename(long_name)
    assert len(sanitized.encode("utf-8")) <= 255
    assert sanitized.endswith(".pdf")


def test_wrong_password_rejected_generically():
    enc, _, _ = encrypt_file(b"rahasia uji", "a.txt", TEST_PASS, iterations=100_000)
    with pytest.raises(CryptoAuthError) as exc:
        decrypt_file(enc, "SandiSalah#2026")
    assert exc.value.code == "DEKRIPSI_GAGAL"


def test_tampered_header_ciphertext_and_tag_rejected():
    enc, _, _ = encrypt_file(b"rahasia uji integritas", "a.txt", TEST_PASS, iterations=100_000)

    # Offset: magic(0), salt(9), iv(HEADER_SIZE-1), ciphertext(HEADER_SIZE), tag(len-1)
    for idx in (0, 9, HEADER_SIZE - 1, HEADER_SIZE, len(enc) - 1):
        mod = bytearray(enc)
        mod[idx] ^= 0x01
        with pytest.raises((CryptoAuthError, CryptoFormatError)):
            decrypt_file(bytes(mod), TEST_PASS)


def test_truncated_file_and_invalid_magic_rejected():
    enc, _, _ = encrypt_file(b"rahasia uji potong", "a.txt", TEST_PASS, iterations=100_000)

    with pytest.raises(CryptoFormatError) as exc_short:
        decrypt_file(enc[:20], TEST_PASS)
    assert exc_short.value.code == "FORMAT_INVALID"

    with pytest.raises(CryptoAuthError):
        decrypt_file(enc[:-5], TEST_PASS)

    with pytest.raises(CryptoFormatError):
        decrypt_file(b"NOPE" + b"\x00" * 80, TEST_PASS)


def test_unsupported_version_and_dos_iteration_rejected():
    enc, _, _ = encrypt_file(b"data", "a.txt", TEST_PASS, iterations=100_000)

    bad_ver = bytearray(enc)
    bad_ver[4] = 2
    with pytest.raises(CryptoFormatError) as exc_ver:
        decrypt_file(bytes(bad_ver), TEST_PASS)
    assert exc_ver.value.code == "VERSI_TIDAK_DIDUKUNG"

    for invalid_iter in (1_000, 99_999_999):
        bad_iter = bytearray(enc)
        bad_iter[5:9] = invalid_iter.to_bytes(4, "big")
        with pytest.raises(CryptoFormatError) as exc_iter:
            decrypt_file(bytes(bad_iter), TEST_PASS)
        assert exc_iter.value.code == "PARAMETER_KDF_INVALID"


def test_raw_file_over_25mb_rejected_in_crypto_module():
    oversized = b"x" * (MAX_FILE_SIZE + 1)
    with pytest.raises(CryptoValidationError) as exc:
        encrypt_file(oversized, "besar.bin", TEST_PASS, iterations=100_000)
    assert exc.value.code == "UKURAN_TERLALU_BESAR"


def test_sqlite_metadata_logging_and_schema(tmp_path):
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

    with closing(sqlite3.connect(str(db_file))) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(log_transaksi)").fetchall()}
    assert not (cols & {"password", "kata_sandi", "key", "salt", "iv", "filename", "nama_berkas"})


def test_flask_end_to_end_and_binary_db_audit(tmp_path, monkeypatch):
    client, db_file = make_flask_client(tmp_path, monkeypatch)

    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.get_json()["max_file_mb"] == 25

    secret_name = "catatan rahasia uji.txt"
    secret_body = b"isi berkas e2e sangat rahasia uji tugas 6"

    r_enc = client.post(
        "/api/kunci",
        data={
            "file": (io.BytesIO(secret_body), secret_name),
            "password": TEST_PASS,
            "password_confirm": TEST_PASS,
        },
        content_type="multipart/form-data",
    )
    assert r_enc.status_code == 200
    enc_data = r_enc.data
    assert enc_data.startswith(b"GDGM")
    hdr = parse_enc_header(enc_data)
    derived = derive_key(TEST_PASS, hdr["salt"], hdr["iterasi_kdf"])

    # Dekripsi dengan nama .enc yang diubah tetap mengembalikan nama asli
    r_dec = client.post(
        "/api/buka",
        data={"file": (io.BytesIO(enc_data), "ganti_nama.enc"), "password": TEST_PASS},
        content_type="multipart/form-data",
    )
    assert r_dec.status_code == 200
    assert r_dec.data == secret_body
    assert r_dec.headers["X-Filename-Utf8"] == "catatan%20rahasia%20uji.txt"

    # Dekripsi gagal (kata sandi salah)
    r_bad = client.post(
        "/api/buka",
        data={"file": (io.BytesIO(enc_data), "ganti_nama.enc"), "password": "SalahPassword123!"},
        content_type="multipart/form-data",
    )
    assert r_bad.status_code == 400

    # Audit respons JSON
    hist = client.get("/api/riwayat").get_json()
    assert hist["ringkasan"]["total_kunci"] == 1
    assert hist["ringkasan"]["total_buka"] == 1
    assert hist["ringkasan"]["total_gagal"] == 1
    assert TEST_PASS not in str(hist)
    assert secret_name not in str(hist)

    # Audit biner langsung pada berkas .db (setelah checkpoint WAL)
    checkpoint_wal(db_file)
    raw_db = db_file.read_bytes()
    assert TEST_PASS.encode("utf-8") not in raw_db
    assert secret_name.encode("utf-8") not in raw_db
    assert secret_body not in raw_db
    assert derived not in raw_db
    assert hdr["salt"] not in raw_db
    assert hdr["iv"] not in raw_db


def test_flask_validation_errors_logged(tmp_path, monkeypatch):
    client, _ = make_flask_client(tmp_path, monkeypatch)

    # 1. Unggahan kosong di /api/kunci dan /api/buka
    assert client.post("/api/kunci", data={"password": TEST_PASS, "password_confirm": TEST_PASS}).status_code == 400
    assert client.post("/api/buka", data={"password": TEST_PASS}).status_code == 400

    # 2. Kata sandi hanya spasi di /api/kunci
    r_sp = client.post(
        "/api/kunci",
        data={"file": (io.BytesIO(b"abc"), "u.txt"), "password": " " * 12, "password_confirm": " " * 12},
        content_type="multipart/form-data",
    )
    assert r_sp.status_code == 400
    assert "spasi" in r_sp.get_json()["error"].lower()

    # 3. Konfirmasi kata sandi tidak cocok
    r_mm = client.post(
        "/api/kunci",
        data={"file": (io.BytesIO(b"abc"), "u.txt"), "password": TEST_PASS, "password_confirm": TEST_PASS + "!"},
        content_type="multipart/form-data",
    )
    assert r_mm.status_code == 400

    # 4. Parameter limit tidak valid di /api/riwayat tidak menyebabkan error 500
    r_lim = client.get("/api/riwayat?limit=bukan_angka")
    assert r_lim.status_code == 200
    hist = r_lim.get_json()
    assert hist["ringkasan"]["total_gagal"] == 4
    codes = {row["kode_error"] for row in hist["data"]}
    assert {"BERKAS_KOSONG", "VALIDASI_SANDI", "KONFIRMASI_TIDAK_COCOK"} == codes


def test_flask_oversized_upload_returns_413_and_logs(tmp_path, monkeypatch):
    client, _ = make_flask_client(tmp_path, monkeypatch)

    # > 26 MB memicu Flask MAX_CONTENT_LENGTH -> HTTP 413
    too_big = b"0" * (MAX_FILE_SIZE + 2 * 1024 * 1024)
    r_413 = client.post(
        "/api/kunci",
        data={"file": (io.BytesIO(too_big), "raksasa.bin"), "password": TEST_PASS, "password_confirm": TEST_PASS},
        content_type="multipart/form-data",
    )
    assert r_413.status_code == 413
    hist = client.get("/api/riwayat").get_json()
    assert hist["data"][0]["kode_error"] == "UKURAN_TERLALU_BESAR"


def test_flask_security_headers_and_access_boundaries(tmp_path, monkeypatch):
    client, _ = make_flask_client(tmp_path, monkeypatch)

    # Header keamanan pada halaman utama dan API
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert r_home.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_home.headers.get("X-Frame-Options") == "DENY"
    assert r_home.headers.get("Referrer-Policy") == "no-referrer"

    r_api = client.get("/api/health")
    assert "no-store" in (r_api.headers.get("Cache-Control") or "")

    # Metode HTTP salah harus 405
    assert client.get("/api/kunci").status_code == 405
    assert client.get("/api/buka").status_code == 405

    # Berkas internal database & schema tidak boleh dapat diakses langsung
    assert client.get("/data/gembok_digital.db").status_code == 404
    assert client.get("/schema.sql").status_code == 404
