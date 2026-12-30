(function () {
  var MAX_BYTES = 25 * 1024 * 1024;
  var MAX_ENC_BYTES = MAX_BYTES + 37 + 2 + 255 + 16;
  var MIN_PASS_LEN = 12;
  var DEFAULT_KDF_ITER = 600000;

  var file1 = null;
  var file2 = null;
  var encBlobUrl = null;
  var encFilename = "berkas.enc";
  var decBlobUrl = null;
  var decFilename = "berkas";
  var busy1 = false;
  var busy2 = false;

  function $(id) {
    return document.getElementById(id);
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "-";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function revokeUrl(url) {
    if (url) URL.revokeObjectURL(url);
  }

  function triggerDownload(url, filename) {
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function extractFilename(resp, fallback) {
    var custom = resp.headers.get("X-Filename-Utf8");
    if (custom) {
      try {
        return decodeURIComponent(custom);
      } catch (_e) {
        return fallback;
      }
    }
    var cd = resp.headers.get("Content-Disposition") || "";
    var matchUtf8 = /filename\*=UTF-8''([^;]+)/i.exec(cd);
    if (matchUtf8 && matchUtf8[1]) {
      try {
        return decodeURIComponent(matchUtf8[1]);
      } catch (_e) {
        return fallback;
      }
    }
    var matchBasic = /filename="?([^";]+)"?/i.exec(cd);
    return matchBasic && matchBasic[1] ? matchBasic[1] : fallback;
  }

  // --- Tema terang / gelap manual (F7) ---
  function getEffectiveTheme() {
    var explicit = document.documentElement.getAttribute("data-theme");
    if (explicit === "light" || explicit === "dark") return explicit;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function syncThemeButton() {
    var current = getEffectiveTheme();
    var btn = $("themeToggle");
    var lbl = $("themeLabel");
    if (lbl) lbl.textContent = current === "dark" ? "Terang" : "Gelap";
    if (btn) btn.setAttribute("aria-pressed", current === "dark" ? "true" : "false");
  }

  var themeToggle = $("themeToggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", function () {
      var next = getEffectiveTheme() === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        localStorage.setItem("gdgm_theme", next);
      } catch (_e) {}
      syncThemeButton();
    });
  }
  syncThemeButton();

  // --- Sinkronisasi konfigurasi aktif dari /api/health ---
  async function syncHealth() {
    try {
      var resp = await fetch("/api/health");
      if (!resp.ok) return;
      var cfg = await resp.json();
      if (Number.isFinite(cfg.max_file_bytes)) MAX_BYTES = cfg.max_file_bytes;
      if (Number.isFinite(cfg.max_enc_bytes)) MAX_ENC_BYTES = cfg.max_enc_bytes;
      if (Number.isFinite(cfg.min_password_len)) MIN_PASS_LEN = cfg.min_password_len;
      if (Number.isFinite(cfg.kdf_iterations)) {
        DEFAULT_KDF_ITER = cfg.kdf_iterations;
        if ($("kdfIterText")) $("kdfIterText").textContent = Number(cfg.kdf_iterations).toLocaleString("id-ID");
      }
      if (Number.isFinite(cfg.max_file_mb)) {
        if ($("drop1Hint")) $("drop1Hint").textContent = "PDF, DOCX, TXT, gambar, atau ZIP (maks. " + cfg.max_file_mb + " MB)";
        if ($("drop2Hint")) $("drop2Hint").textContent = "Berkas hasil dari GembokDigital (maks. " + cfg.max_file_mb + " MB berkas asli)";
      }
      check1();
      check2();
    } catch (_e) {}
  }

  function route() {
    var h = (location.hash || "#kunci").slice(1);
    if (["kunci", "buka", "cara"].indexOf(h) < 0) h = "kunci";
    ["kunci", "buka", "cara"].forEach(function (v) {
      $("v-" + v).classList.toggle("on", v === h);
    });
    document.querySelectorAll("nav a").forEach(function (a) {
      if (a.dataset.v === h) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    if (h === "cara") loadHistory();
  }

  window.addEventListener("hashchange", route);

  document.querySelectorAll("[data-show]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = $(btn.dataset.show);
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Sembunyikan" : "Tampilkan";
    });
  });

  function resetPasswordVisibility(inputId) {
    var input = $(inputId);
    if (input) input.type = "password";
    var btn = document.querySelector('[data-show="' + inputId + '"]');
    if (btn) btn.textContent = "Tampilkan";
  }

  function setHint(elId, text, isWarn) {
    var el = $(elId);
    if (!el) return;
    el.textContent = text;
    el.classList.toggle("warn", Boolean(isWarn));
  }

  function scorePassword(p) {
    if (!p || p.trim().length === 0) return 0;
    var s = 0;
    if (p.length >= 8) s++;
    if (p.length >= 12) s++;
    if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++;
    if (/\d/.test(p)) s++;
    if (/[^A-Za-z0-9]/.test(p)) s++;
    return s;
  }

  function check1() {
    var p = $("p1").value;
    var q = $("p1b").value;
    var onlySpace = p.length > 0 && p.trim().length === 0;
    var s = scorePassword(p);
    var meter = $("m1");
    meter.style.width = s * 20 + "%";
    meter.style.background = s < 3 ? "var(--bad)" : s < 5 ? "var(--brass)" : "var(--ok)";

    var tooBig = file1 && file1.size > MAX_BYTES;
    var ok = !busy1 && file1 !== null && !tooBig && !onlySpace && p.length >= MIN_PASS_LEN && p === q;
    $("go1").disabled = !ok;

    if (tooBig) {
      setHint("h1", "Ukuran berkas melebihi batas maksimal " + Math.round(MAX_BYTES / (1024 * 1024)) + " MB.", true);
    } else if (onlySpace) {
      setHint("h1", "Kata sandi tidak boleh hanya berisi spasi.", true);
    } else if (q && p !== q) {
      setHint("h1", "Kedua kata sandi belum sama.", true);
    } else if (p.length > 0 && p.length < MIN_PASS_LEN) {
      setHint("h1", "Kata sandi masih kurang dari " + MIN_PASS_LEN + " karakter (" + p.length + "/" + MIN_PASS_LEN + ").", false);
    } else {
      setHint("h1", "Gunakan minimal " + MIN_PASS_LEN + " karakter (tidak boleh hanya spasi). Kata sandi yang hilang tidak bisa dipulihkan.", false);
    }
  }

  function check2() {
    var tooBig = file2 && file2.size > MAX_ENC_BYTES;
    $("go2").disabled = busy2 || !file2 || tooBig || $("p2").value.length === 0;

    if (tooBig) {
      setHint(
        "h2",
        "Ukuran berkas .enc (" + formatBytes(file2.size) + ") melebihi batas maksimal (" + formatBytes(MAX_ENC_BYTES) + ").",
        true
      );
    } else {
      setHint(
        "h2",
        "Ukuran berkas .enc dibatasi sesuai kapasitas berkas asli maksimal " + Math.round(MAX_BYTES / (1024 * 1024)) + " MB.",
        false
      );
    }
  }

  function setResult(prefix, ok, title, text, showDownload) {
    var box = $(prefix);
    box.className = "result show " + (ok ? "ok" : "bad");
    $(prefix + "h").textContent = title;
    $(prefix + "t").textContent = text;
    var act = $(prefix + "a");
    if (act) act.style.display = showDownload ? "flex" : "none";
  }

  function hideResult(prefix) {
    var box = $(prefix);
    box.className = "result";
    var act = $(prefix + "a");
    if (act) act.style.display = "none";
  }

  function setFile1(f) {
    file1 = f || null;
    $("n1").textContent = file1 ? file1.name + " (" + formatBytes(file1.size) + ")" : "";
    revokeUrl(encBlobUrl);
    encBlobUrl = null;
    hideResult("r1");
    check1();
  }

  function setFile2(f) {
    file2 = f || null;
    $("n2").textContent = file2 ? file2.name + " (" + formatBytes(file2.size) + ")" : "";
    revokeUrl(decBlobUrl);
    decBlobUrl = null;
    hideResult("r2");
    check2();
  }

  function setupDropzone(dropId, inputId, onSelect) {
    var drop = $(dropId);
    var input = $(inputId);
    input.addEventListener("change", function () {
      onSelect(this.files && this.files[0]);
    });
    ["dragenter", "dragover"].forEach(function (evName) {
      drop.addEventListener(evName, function (e) {
        e.preventDefault();
        e.stopPropagation();
        drop.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach(function (evName) {
      drop.addEventListener(evName, function (e) {
        e.preventDefault();
        e.stopPropagation();
        drop.classList.remove("dragover");
      });
    });
    drop.addEventListener("drop", function (e) {
      var files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) onSelect(files[0]);
    });
  }

  setupDropzone("drop1", "f1", setFile1);
  setupDropzone("drop2", "f2", setFile2);

  $("p1").addEventListener("input", check1);
  $("p1b").addEventListener("input", check1);
  $("p2").addEventListener("input", check2);

  // --- Tombol Reset / Mulai ulang ---
  $("reset1").addEventListener("click", function () {
    if (busy1) return;
    $("f1").value = "";
    $("p1").value = "";
    $("p1b").value = "";
    resetPasswordVisibility("p1");
    $("s1").textContent = "";
    setFile1(null);
  });

  $("reset2").addEventListener("click", function () {
    if (busy2) return;
    $("f2").value = "";
    $("p2").value = "";
    resetPasswordVisibility("p2");
    $("s2").textContent = "";
    setFile2(null);
  });

  // --- Submit form (mendukung klik tombol maupun tekan Enter) ---
  $("form1").addEventListener("submit", async function (e) {
    e.preventDefault();
    if (!file1 || busy1 || $("go1").disabled) return;
    busy1 = true;
    $("go1").disabled = true;
    $("reset1").disabled = true;
    $("go1").textContent = "Mengunci...";
    $("s1").textContent = "Menurunkan kunci PBKDF2 dan mengenkripsi berkas...";
    hideResult("r1");
    revokeUrl(encBlobUrl);
    encBlobUrl = null;

    var form = new FormData();
    form.append("file", file1, file1.name);
    form.append("password", $("p1").value);
    form.append("password_confirm", $("p1b").value);

    try {
      var resp = await fetch("/api/kunci", { method: "POST", body: form });
      if (!resp.ok) {
        var errData = {};
        try {
          errData = await resp.json();
        } catch (_e) {}
        setResult("r1", false, "Gagal mengunci berkas", errData.error || "Terjadi kesalahan pada server.", false);
        return;
      }

      var blob = await resp.blob();
      encFilename = extractFilename(resp, file1.name + ".enc");
      encBlobUrl = URL.createObjectURL(blob);
      var durasi = resp.headers.get("X-Process-Ms") || "-";
      var iterasi = resp.headers.get("X-Kdf-Iterations") || String(DEFAULT_KDF_ITER);
      setResult(
        "r1",
        true,
        "File berhasil dikunci",
        encFilename + " (" + formatBytes(blob.size) + ") siap diunduh. Diproses dalam " + durasi + " ms (" + Number(iterasi).toLocaleString("id-ID") + " iterasi PBKDF2).",
        true
      );
      if ($("v-cara").classList.contains("on")) loadHistory();
    } catch (_err) {
      setResult("r1", false, "Koneksi gagal", "Tidak dapat menghubungi server backend. Pastikan app.py sedang berjalan.", false);
    } finally {
      busy1 = false;
      $("go1").textContent = "Kunci file";
      $("reset1").disabled = false;
      $("s1").textContent = "";
      check1();
    }
  });

  $("dl1").addEventListener("click", function () {
    if (encBlobUrl) triggerDownload(encBlobUrl, encFilename);
  });

  $("form2").addEventListener("submit", async function (e) {
    e.preventDefault();
    if (!file2 || busy2 || $("go2").disabled) return;
    busy2 = true;
    $("go2").disabled = true;
    $("reset2").disabled = true;
    $("go2").textContent = "Membuka...";
    $("s2").textContent = "Memverifikasi segel keaslian AES-GCM...";
    hideResult("r2");
    revokeUrl(decBlobUrl);
    decBlobUrl = null;

    var form = new FormData();
    form.append("file", file2, file2.name);
    form.append("password", $("p2").value);

    try {
      var resp = await fetch("/api/buka", { method: "POST", body: form });
      if (!resp.ok) {
        var errData = {};
        try {
          errData = await resp.json();
        } catch (_e) {}
        setResult(
          "r2",
          false,
          "File gagal dibuka",
          errData.error || "Kata sandi salah atau isi berkas sudah berubah/rusak.",
          false
        );
        return;
      }

      var blob = await resp.blob();
      decFilename = extractFilename(resp, "berkas_terbuka");
      decBlobUrl = URL.createObjectURL(blob);
      var durasi = resp.headers.get("X-Process-Ms") || "-";
      setResult(
        "r2",
        true,
        "File berhasil dibuka",
        decFilename + " (" + formatBytes(blob.size) + ") terverifikasi asli dan siap diunduh. Diproses dalam " + durasi + " ms.",
        true
      );
      if ($("v-cara").classList.contains("on")) loadHistory();
    } catch (_err) {
      setResult("r2", false, "Koneksi gagal", "Tidak dapat menghubungi server backend. Pastikan app.py sedang berjalan.", false);
    } finally {
      busy2 = false;
      $("go2").textContent = "Buka file";
      $("reset2").disabled = false;
      $("s2").textContent = "";
      check2();
    }
  });

  $("dl2").addEventListener("click", function () {
    if (decBlobUrl) triggerDownload(decBlobUrl, decFilename);
  });

  async function loadHistory() {
    var body = $("logBody");
    try {
      var resp = await fetch("/api/riwayat?limit=15");
      if (!resp.ok) return;
      var payload = await resp.json();
      var ring = payload.ringkasan || {};
      $("stKunci").textContent = String(ring.total_kunci || 0);
      $("stBuka").textContent = String(ring.total_buka || 0);
      $("stGagal").textContent = String(ring.total_gagal || 0);

      var rows = payload.data || [];
      body.textContent = "";
      if (rows.length === 0) {
        var emptyTr = document.createElement("tr");
        var emptyTd = document.createElement("td");
        emptyTd.colSpan = 6;
        emptyTd.className = "empty-cell";
        emptyTd.textContent = "Belum ada transaksi tercatat.";
        emptyTr.appendChild(emptyTd);
        body.appendChild(emptyTr);
        return;
      }

      rows.forEach(function (item) {
        var tr = document.createElement("tr");

        var tdTime = document.createElement("td");
        var dt = new Date(item.waktu);
        tdTime.textContent = isNaN(dt.getTime())
          ? item.waktu
          : dt.toLocaleString("id-ID", {
              day: "2-digit",
              month: "short",
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            });
        tr.appendChild(tdTime);

        var tdAksi = document.createElement("td");
        tdAksi.textContent = item.jenis_aksi;
        tr.appendChild(tdAksi);

        var tdStatus = document.createElement("td");
        var badge = document.createElement("span");
        badge.className = "badge " + (item.status === "BERHASIL" ? "ok" : "bad");
        badge.textContent = item.status === "BERHASIL" ? "BERHASIL" : "GAGAL (" + (item.kode_error || "ERR") + ")";
        tdStatus.appendChild(badge);
        tr.appendChild(tdStatus);

        var tdSize = document.createElement("td");
        tdSize.textContent =
          item.ukuran_output_byte !== null && item.ukuran_output_byte !== undefined
            ? formatBytes(item.ukuran_input_byte) + " → " + formatBytes(item.ukuran_output_byte)
            : formatBytes(item.ukuran_input_byte);
        tr.appendChild(tdSize);

        var tdIter = document.createElement("td");
        tdIter.textContent = item.iterasi_kdf ? Number(item.iterasi_kdf).toLocaleString("id-ID") : "-";
        tr.appendChild(tdIter);

        var tdDur = document.createElement("td");
        tdDur.textContent = item.durasi_ms + " ms";
        tr.appendChild(tdDur);

        body.appendChild(tr);
      });
    } catch (_e) {}
  }

  $("btnRefreshLog").addEventListener("click", loadHistory);

  route();
  check1();
  check2();
  syncHealth();
})();
