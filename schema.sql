-- Skema Basis Data SQLite: GembokDigital
-- HANYA menyimpan metadata log transaksi non-sensitif.
-- DILARANG menyimpan kata sandi, kunci enkripsi, salt, IV, isi berkas, atau nama asli berkas.

CREATE TABLE IF NOT EXISTS log_transaksi (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    waktu              TEXT    NOT NULL,
    jenis_aksi         TEXT    NOT NULL CHECK (jenis_aksi IN ('KUNCI', 'BUKA')),
    status             TEXT    NOT NULL CHECK (status IN ('BERHASIL', 'GAGAL')),
    ukuran_input_byte  INTEGER NOT NULL,
    ukuran_output_byte INTEGER,
    versi_format       INTEGER,
    iterasi_kdf        INTEGER,
    durasi_ms          INTEGER NOT NULL,
    kode_error         TEXT
);

CREATE INDEX IF NOT EXISTS idx_log_transaksi_waktu
    ON log_transaksi (id DESC);
