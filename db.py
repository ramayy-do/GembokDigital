"""Modul basis data SQLite untuk menyimpan metadata log transaksi non-sensitif."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "gembok_digital.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def get_db_path() -> Path:
    env_path = os.environ.get("GDGM_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with closing(get_connection(db_path)) as conn:
        with conn:
            conn.executescript(schema_sql)


def catat_transaksi(
    *,
    jenis_aksi: str,
    status: str,
    ukuran_input_byte: int,
    durasi_ms: int,
    ukuran_output_byte: int | None = None,
    versi_format: int | None = None,
    iterasi_kdf: int | None = None,
    kode_error: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Mencatat satu transaksi ke SQLite tanpa menyimpan kata sandi, kunci, atau isi berkas."""
    waktu_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with closing(get_connection(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO log_transaksi (
                    waktu, jenis_aksi, status, ukuran_input_byte,
                    ukuran_output_byte, versi_format, iterasi_kdf,
                    durasi_ms, kode_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    waktu_utc,
                    jenis_aksi,
                    status,
                    int(ukuran_input_byte),
                    int(ukuran_output_byte) if ukuran_output_byte is not None else None,
                    int(versi_format) if versi_format is not None else None,
                    int(iterasi_kdf) if iterasi_kdf is not None else None,
                    int(durasi_ms),
                    kode_error,
                ),
            )
            return int(cur.lastrowid)


def ambil_riwayat(limit: int = 20, db_path: Path | None = None) -> Dict:
    """Mengambil ringkasan statistik dan daftar log transaksi terbaru."""
    safe_limit = max(1, min(int(limit), 100))
    with closing(get_connection(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT id, waktu, jenis_aksi, status, ukuran_input_byte,
                   ukuran_output_byte, versi_format, iterasi_kdf,
                   durasi_ms, kode_error
            FROM log_transaksi
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

        agg = conn.execute(
            """
            SELECT
                SUM(CASE WHEN jenis_aksi = 'KUNCI' AND status = 'BERHASIL' THEN 1 ELSE 0 END) AS total_kunci,
                SUM(CASE WHEN jenis_aksi = 'BUKA'  AND status = 'BERHASIL' THEN 1 ELSE 0 END) AS total_buka,
                SUM(CASE WHEN status = 'GAGAL' THEN 1 ELSE 0 END) AS total_gagal
            FROM log_transaksi
            """
        ).fetchone()

    items: List[Dict] = [dict(r) for r in rows]
    return {
        "ringkasan": {
            "total_kunci": int(agg["total_kunci"] or 0),
            "total_buka": int(agg["total_buka"] or 0),
            "total_gagal": int(agg["total_gagal"] or 0),
        },
        "data": items,
    }


def checkpoint_wal(db_path: Path | None = None) -> None:
    """Memindahkan data WAL ke berkas .db utama (berguna sebelum audit biner)."""
    with closing(get_connection(db_path)) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
