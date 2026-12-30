"""Modul kriptografi inti untuk GembokDigital (Tugas 6).

Format biner berkas .enc (total header = 37 byte, dipakai sebagai AAD GCM):
  - Magic       : 4 byte  (ASCII "GDGM")
  - Versi       : 1 byte  (unsigned char, saat ini = 1)
  - Iterasi KDF : 4 byte  (unsigned int big-endian)
  - Salt        : 16 byte (acak CSPRNG, unik per enkripsi)
  - IV / Nonce  : 12 byte (acak CSPRNG, unik per enkripsi)
  - Ciphertext  : N byte  (AES-256-GCM dari inner payload)
  - Auth Tag    : 16 byte (authentication tag GCM, ditempel otomatis oleh AESGCM)

Struktur inner payload (di dalam ciphertext, ikut terlindungi):
  - Panjang nama berkas : 2 byte (unsigned short big-endian)
  - Nama berkas UTF-8   : L byte (sudah disanitasi)
  - Isi berkas asli     : sisa byte
"""

from __future__ import annotations

import os
import posixpath
import re
import struct
from typing import Dict, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"GDGM"
FORMAT_VERSION = 1
HEADER_FMT = ">4sBI16s12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 37 byte
SALT_SIZE = 16
IV_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # 256 bit

DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000

MIN_PASSWORD_LEN = 12
MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB
MAX_FILENAME_BYTES = 255
MIN_ENC_SIZE = HEADER_SIZE + 2 + TAG_SIZE  # minimal untuk inner payload 0-byte nama/isi
MAX_ENC_SIZE = MAX_FILE_SIZE + HEADER_SIZE + 2 + MAX_FILENAME_BYTES + TAG_SIZE

_UNSAFE_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]+')


class CryptoError(Exception):
    """Kelas dasar galat proses kriptografi."""

    def __init__(self, message: str, code: str = "CRYPTO_ERROR", meta: Dict | None = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.meta = meta or {}


class CryptoValidationError(CryptoError):
    """Galat validasi masukan (kata sandi/ukuran berkas)."""


class CryptoFormatError(CryptoError):
    """Galat format header berkas .enc tidak dikenali atau tidak didukung."""


class CryptoAuthError(CryptoError):
    """Galat autentikasi AES-GCM (kata sandi salah atau berkas berubah/rusak)."""


def get_configured_iterations() -> int:
    """Membaca jumlah iterasi PBKDF2 dari variabel lingkungan GDGM_KDF_ITERATIONS."""
    raw = os.environ.get("GDGM_KDF_ITERATIONS", "").strip()
    if not raw:
        return DEFAULT_ITERATIONS
    try:
        val = int(raw)
    except ValueError:
        return DEFAULT_ITERATIONS
    if MIN_ITERATIONS <= val <= MAX_ITERATIONS:
        return val
    return DEFAULT_ITERATIONS


def sanitize_filename(raw_name: str | None, fallback: str = "berkas") -> str:
    """Membersihkan nama berkas agar aman dari path traversal dan karakter ilegal."""
    if not raw_name:
        return fallback
    normalized = raw_name.replace("\\", "/")
    base = posixpath.basename(normalized).strip()
    cleaned = _UNSAFE_CHARS_RE.sub("_", base).strip(" .")
    if not cleaned or cleaned in {".", ".."}:
        return fallback

    # Potong nama bila lebih dari 255 byte UTF-8 dengan mempertahankan ekstensi
    encoded = cleaned.encode("utf-8")
    if len(encoded) > MAX_FILENAME_BYTES:
        stem, ext = posixpath.splitext(cleaned)
        ext_bytes = ext.encode("utf-8")[:64]
        allowed_stem = MAX_FILENAME_BYTES - len(ext_bytes)
        stem_bytes = stem.encode("utf-8")[: max(1, allowed_stem)]
        cleaned = stem_bytes.decode("utf-8", errors="ignore") + ext_bytes.decode("utf-8", errors="ignore")
        cleaned = cleaned.strip(" .") or fallback

    return cleaned


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Menurunkan kunci 256-bit dari kata sandi menggunakan PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def parse_enc_header(enc_bytes: bytes) -> Dict:
    """Memvalidasi dan mengurai header berkas .enc (37 byte)."""
    if len(enc_bytes) < MIN_ENC_SIZE:
        raise CryptoFormatError(
            "Berkas tidak valid atau terlalu kecil untuk format GembokDigital (.enc).",
            code="FORMAT_INVALID",
        )
    if len(enc_bytes) > MAX_ENC_SIZE:
        raise CryptoValidationError(
            "Ukuran berkas .enc melebihi batas yang didukung (maks. ~25 MB berkas asli).",
            code="UKURAN_TERLALU_BESAR",
        )

    header_bytes = enc_bytes[:HEADER_SIZE]
    magic, version, iterations, salt, iv = struct.unpack(HEADER_FMT, header_bytes)

    if magic != MAGIC:
        raise CryptoFormatError(
            "Format berkas tidak dikenali. Pastikan ini adalah berkas .enc dari GembokDigital.",
            code="FORMAT_INVALID",
        )
    if version != FORMAT_VERSION:
        raise CryptoFormatError(
            f"Versi format berkas ({version}) tidak didukung oleh aplikasi ini.",
            code="VERSI_TIDAK_DIDUKUNG",
            meta={"versi_format": version},
        )
    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise CryptoFormatError(
            "Parameter iterasi KDF pada berkas di luar batas aman.",
            code="PARAMETER_KDF_INVALID",
            meta={"versi_format": version, "iterasi_kdf": iterations},
        )

    return {
        "header_bytes": header_bytes,
        "magic": magic,
        "versi_format": version,
        "iterasi_kdf": iterations,
        "salt": salt,
        "iv": iv,
    }


def encrypt_file(
    file_bytes: bytes,
    original_filename: str,
    password: str,
    iterations: int | None = None,
) -> Tuple[bytes, str, Dict]:
    """Mengenkripsi berkas di memori memakai PBKDF2-HMAC-SHA256 + AES-256-GCM."""
    if len(file_bytes) > MAX_FILE_SIZE:
        raise CryptoValidationError(
            "Ukuran berkas melebihi batas maksimal 25 MB.",
            code="UKURAN_TERLALU_BESAR",
        )
    # Perbaikan Tugas 6: tolak kata sandi kosong atau hanya berisi spasi/whitespace
    # (frasa sandi yang mengandung spasi di antara kata tetap diizinkan)
    if not password or not password.strip():
        raise CryptoValidationError(
            "Kata sandi tidak boleh kosong atau hanya berisi spasi.",
            code="VALIDASI_SANDI",
        )
    if len(password) < MIN_PASSWORD_LEN:
        raise CryptoValidationError(
            f"Kata sandi minimal {MIN_PASSWORD_LEN} karakter.",
            code="VALIDASI_SANDI",
        )

    iter_count = get_configured_iterations() if iterations is None else iterations
    if not (MIN_ITERATIONS <= iter_count <= MAX_ITERATIONS):
        raise CryptoValidationError(
            "Jumlah iterasi KDF berada di luar rentang yang diizinkan.",
            code="PARAMETER_KDF_INVALID",
        )

    safe_name = sanitize_filename(original_filename)
    name_bytes = safe_name.encode("utf-8")
    inner_payload = struct.pack(">H", len(name_bytes)) + name_bytes + file_bytes

    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    header_bytes = struct.pack(HEADER_FMT, MAGIC, FORMAT_VERSION, iter_count, salt, iv)

    key = derive_key(password, salt, iter_count)
    try:
        ciphertext_and_tag = AESGCM(key).encrypt(iv, inner_payload, header_bytes)
    finally:
        del key

    enc_bytes = header_bytes + ciphertext_and_tag
    enc_filename = f"{safe_name}.enc"
    meta = {
        "versi_format": FORMAT_VERSION,
        "iterasi_kdf": iter_count,
        "ukuran_input_byte": len(file_bytes),
        "ukuran_output_byte": len(enc_bytes),
    }
    return enc_bytes, enc_filename, meta


def decrypt_file(enc_bytes: bytes, password: str) -> Tuple[bytes, str, Dict]:
    """Mendekripsi berkas .enc di memori dengan verifikasi tag AES-GCM & AAD header."""
    # Tetap cek `not password` agar kompatibel dengan berkas uji lama bila ada,
    # sementara enkripsi baru sudah menolak kata sandi hanya spasi.
    if not password:
        raise CryptoValidationError(
            "Kata sandi wajib diisi.",
            code="VALIDASI_SANDI",
        )

    header = parse_enc_header(enc_bytes)
    version = header["versi_format"]
    iter_count = header["iterasi_kdf"]
    salt = header["salt"]
    iv = header["iv"]
    header_bytes = header["header_bytes"]
    ciphertext_and_tag = enc_bytes[HEADER_SIZE:]

    key = derive_key(password, salt, iter_count)
    try:
        plaintext = AESGCM(key).decrypt(iv, ciphertext_and_tag, header_bytes)
    except InvalidTag as exc:
        # Pesan galat generik: AES-GCM tidak membedakan kata sandi salah vs modifikasi berkas
        raise CryptoAuthError(
            "Gagal membuka berkas. Kata sandi mungkin salah, atau isi berkas sudah berubah/rusak.",
            code="DEKRIPSI_GAGAL",
            meta={"versi_format": version, "iterasi_kdf": iter_count},
        ) from exc
    finally:
        del key

    if len(plaintext) < 2:
        raise CryptoAuthError(
            "Gagal membuka berkas. Struktur isi berkas tidak valid atau sudah rusak.",
            code="DEKRIPSI_GAGAL",
            meta={"versi_format": version, "iterasi_kdf": iter_count},
        )

    name_len = struct.unpack(">H", plaintext[:2])[0]
    if 2 + name_len > len(plaintext):
        raise CryptoAuthError(
            "Gagal membuka berkas. Struktur isi berkas tidak valid atau sudah rusak.",
            code="DEKRIPSI_GAGAL",
            meta={"versi_format": version, "iterasi_kdf": iter_count},
        )

    try:
        raw_name = plaintext[2 : 2 + name_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoAuthError(
            "Gagal membuka berkas. Nama berkas di dalam muatan rusak.",
            code="DEKRIPSI_GAGAL",
            meta={"versi_format": version, "iterasi_kdf": iter_count},
        ) from exc

    safe_name = sanitize_filename(raw_name, fallback="berkas_terbuka")
    file_bytes = plaintext[2 + name_len :]
    meta = {
        "versi_format": version,
        "iterasi_kdf": iter_count,
        "ukuran_input_byte": len(enc_bytes),
        "ukuran_output_byte": len(file_bytes),
    }
    return file_bytes, safe_name, meta
