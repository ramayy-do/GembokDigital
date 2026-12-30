"""Aplikasi Web Backend Flask untuk GembokDigital (Tugas 6 Kriptografi)."""

from __future__ import annotations

import io
import os
import time
from urllib.parse import quote

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge

from crypto_utils import (
    MAX_ENC_SIZE,
    MAX_FILE_SIZE,
    MIN_PASSWORD_LEN,
    CryptoError,
    decrypt_file,
    encrypt_file,
    get_configured_iterations,
)
from db import ambil_riwayat, catat_transaksi, init_db

app = Flask(__name__)
# Batas 26 MB memberi ruang multipart overhead di atas berkas asli 25 MB,
# header 37 byte, nama berkas terenkripsi, dan authentication tag 16 byte.
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE + (1024 * 1024)

init_db()


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_err):
    if request.path in ("/api/kunci", "/api/buka"):
        aksi = "BUKA" if request.path == "/api/buka" else "KUNCI"
        catat_transaksi(
            jenis_aksi=aksi,
            status="GAGAL",
            ukuran_input_byte=request.content_length or 0,
            durasi_ms=0,
            kode_error="UKURAN_TERLALU_BESAR",
        )
    return jsonify({"error": "Ukuran berkas melebihi batas maksimal 25 MB."}), 413


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def api_health():
    return jsonify(
        {
            "status": "ok",
            "app": "GembokDigital",
            "max_file_bytes": MAX_FILE_SIZE,
            "max_enc_bytes": MAX_ENC_SIZE,
            "max_file_mb": MAX_FILE_SIZE // (1024 * 1024),
            "min_password_len": MIN_PASSWORD_LEN,
            "kdf_iterations": get_configured_iterations(),
        }
    )


@app.get("/api/riwayat")
def api_riwayat():
    raw_limit = request.args.get("limit", "15")
    try:
        limit = int(raw_limit)
    except (ValueError, TypeError):
        limit = 15
    return jsonify(ambil_riwayat(limit=limit))


@app.post("/api/kunci")
def api_kunci():
    t0 = time.perf_counter()
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    password_confirm = request.form.get("password_confirm", "")

    if uploaded is None or not uploaded.filename:
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="KUNCI",
            status="GAGAL",
            ukuran_input_byte=0,
            durasi_ms=durasi_ms,
            kode_error="BERKAS_KOSONG",
        )
        return jsonify({"error": "Silakan pilih berkas yang ingin dikunci."}), 400

    if not password or not password.strip():
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="KUNCI",
            status="GAGAL",
            ukuran_input_byte=0,
            durasi_ms=durasi_ms,
            kode_error="VALIDASI_SANDI",
        )
        return jsonify({"error": "Kata sandi tidak boleh kosong atau hanya berisi spasi."}), 400

    if password != password_confirm:
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="KUNCI",
            status="GAGAL",
            ukuran_input_byte=0,
            durasi_ms=durasi_ms,
            kode_error="KONFIRMASI_TIDAK_COCOK",
        )
        return jsonify({"error": "Kedua kata sandi belum sama."}), 400

    file_bytes = uploaded.read()
    try:
        enc_bytes, enc_filename, meta = encrypt_file(
            file_bytes=file_bytes,
            original_filename=uploaded.filename,
            password=password,
        )
    except CryptoError as exc:
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="KUNCI",
            status="GAGAL",
            ukuran_input_byte=len(file_bytes),
            durasi_ms=durasi_ms,
            kode_error=exc.code,
        )
        return jsonify({"error": exc.message}), 400

    durasi_ms = int((time.perf_counter() - t0) * 1000)
    catat_transaksi(
        jenis_aksi="KUNCI",
        status="BERHASIL",
        ukuran_input_byte=meta["ukuran_input_byte"],
        ukuran_output_byte=meta["ukuran_output_byte"],
        versi_format=meta["versi_format"],
        iterasi_kdf=meta["iterasi_kdf"],
        durasi_ms=durasi_ms,
    )

    resp = send_file(
        io.BytesIO(enc_bytes),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=enc_filename,
    )
    resp.headers["X-Filename-Utf8"] = quote(enc_filename, safe="")
    resp.headers["X-Process-Ms"] = str(durasi_ms)
    resp.headers["X-Kdf-Iterations"] = str(meta["iterasi_kdf"])
    resp.headers["X-Output-Size"] = str(meta["ukuran_output_byte"])
    resp.headers["Access-Control-Expose-Headers"] = (
        "Content-Disposition, X-Filename-Utf8, X-Process-Ms, X-Kdf-Iterations, X-Output-Size"
    )
    return resp


@app.post("/api/buka")
def api_buka():
    t0 = time.perf_counter()
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if uploaded is None or not uploaded.filename:
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="BUKA",
            status="GAGAL",
            ukuran_input_byte=0,
            durasi_ms=durasi_ms,
            kode_error="BERKAS_KOSONG",
        )
        return jsonify({"error": "Silakan pilih berkas .enc yang ingin dibuka."}), 400

    enc_bytes = uploaded.read()
    try:
        file_bytes, orig_filename, meta = decrypt_file(
            enc_bytes=enc_bytes,
            password=password,
        )
    except CryptoError as exc:
        durasi_ms = int((time.perf_counter() - t0) * 1000)
        catat_transaksi(
            jenis_aksi="BUKA",
            status="GAGAL",
            ukuran_input_byte=len(enc_bytes),
            versi_format=exc.meta.get("versi_format"),
            iterasi_kdf=exc.meta.get("iterasi_kdf"),
            durasi_ms=durasi_ms,
            kode_error=exc.code,
        )
        return jsonify({"error": exc.message}), 400

    durasi_ms = int((time.perf_counter() - t0) * 1000)
    catat_transaksi(
        jenis_aksi="BUKA",
        status="BERHASIL",
        ukuran_input_byte=meta["ukuran_input_byte"],
        ukuran_output_byte=meta["ukuran_output_byte"],
        versi_format=meta["versi_format"],
        iterasi_kdf=meta["iterasi_kdf"],
        durasi_ms=durasi_ms,
    )

    resp = send_file(
        io.BytesIO(file_bytes),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=orig_filename,
    )
    resp.headers["X-Filename-Utf8"] = quote(orig_filename, safe="")
    resp.headers["X-Process-Ms"] = str(durasi_ms)
    resp.headers["X-Kdf-Iterations"] = str(meta["iterasi_kdf"])
    resp.headers["X-Output-Size"] = str(meta["ukuran_output_byte"])
    resp.headers["Access-Control-Expose-Headers"] = (
        "Content-Disposition, X-Filename-Utf8, X-Process-Ms, X-Kdf-Iterations, X-Output-Size"
    )
    return resp


if __name__ == "__main__":
    host = os.environ.get("GDGM_HOST", "127.0.0.1")
    port = int(os.environ.get("GDGM_PORT", "5000"))
    debug = os.environ.get("GDGM_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
