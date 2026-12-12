"""Optional OpenSSL-backed envelope encryption for Tier-1 backup exports (E-08).

Design constraints honored:
- ZERO new runtime dependencies: encryption uses the built-in `openssl` binary
  (AES-256-CBC + PBKDF2, 200k iterations, salted) — never age/gpg.
- The passphrase is handed to openssl through a per-process environment
  variable (`-pass env:`), never on the command line (ps-visible) and never
  written to disk. /proc/<pid>/environ is readable by the process owner only.
- Envelope format: fixed magic `APPLNC1\n` followed by raw openssl ciphertext.
  The magic lets import/restore auto-detect encrypted backups; local
  /v2/state.tar.gz is NEVER encrypted (initramfs hydration cannot prompt).
"""

import subprocess

MAGIC = b"APPLNC1\n"
_PASS_ENV = "APPLIANCE_BACKUP_PASSPHRASE"
_OSSL_BASE = [
    "openssl", "enc",
    "-aes-256-cbc",
    "-pbkdf2", "-iter", "200000",
    "-md", "sha256",
    "-salt",
    "-pass", f"env:{_PASS_ENV}",
]


def is_encrypted(data: bytes) -> bool:
    return isinstance(data, (bytes, bytearray)) and bytes(data[: len(MAGIC)]) == MAGIC


def _check_passphrase(passphrase: str) -> None:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Backup passphrase must be at least 8 characters.")


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Encrypt a byte buffer; raises ValueError/RuntimeError on bad input/failure."""
    _check_passphrase(passphrase)
    import os
    env = {**os.environ, _PASS_ENV: passphrase}
    try:
        proc = subprocess.run(
            _OSSL_BASE + ["-in", "-", "-out", "-"],
            input=data,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("openssl not available on this system") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"openssl encryption failed: {(proc.stderr or b'').decode('utf-8', 'ignore').strip()[:160]}")
    return MAGIC + proc.stdout


def decrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Decrypt an APPLNC1 envelope; ValueError on wrong passphrase/format."""
    if not is_encrypted(data):
        raise ValueError("Data is not an encrypted backup envelope.")
    _check_passphrase(passphrase)
    import os
    env = {**os.environ, _PASS_ENV: passphrase}
    try:
        proc = subprocess.run(
            _OSSL_BASE + ["-d", "-in", "-", "-out", "-"],
            input=bytes(data[len(MAGIC):]),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("openssl not available on this system") from exc
    if proc.returncode != 0:
        # openssl exits 1 with 'bad decrypt' for a wrong passphrase
        raise ValueError("Decryption failed — wrong passphrase or corrupted backup.")
    return proc.stdout


def encrypt_stream(src, dst_stream, passphrase: str, chunk: int = 65536):
    """Stream-encrypt a file-like source into dst_stream (socket/wfile safe).

    Uses one openssl process fed by an os.pipe; the main thread pumps openssl
    stdout into dst_stream while a helper thread keeps the gzip/tar writer
    feeding stdin. No full-buffering — safe for large VM-image bundles.
    """
    _check_passphrase(passphrase)
    import os
    import threading
    import shutil

    env = {**os.environ, _PASS_ENV: passphrase}
    r_fd, w_fd = os.pipe()
    try:
        proc = subprocess.Popen(
            _OSSL_BASE + ["-in", "-", "-out", "-"],
            stdin=r_fd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except FileNotFoundError as exc:
        os.close(r_fd)
        os.close(w_fd)
        raise RuntimeError("openssl not available on this system") from exc
    os.close(r_fd)

    err_holder = {}

    def _read_err():
        err_holder["err"] = proc.stderr.read() if proc.stderr else b""
        proc.stderr.close()

    threading.Thread(target=_read_err, daemon=True).start()

    def _pump_out():
        try:
            shutil.copyfileobj(proc.stdout, dst_stream, chunk)
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    pump = threading.Thread(target=_pump_out, daemon=True)
    pump.start()

    writer = os.fdopen(w_fd, "wb")
    try:
        shutil.copyfileobj(src, writer, chunk)
    finally:
        try:
            writer.close()
        except OSError:
            pass
    pump.join(timeout=60)
    rc = proc.wait(timeout=30)
    if rc != 0 or pump.is_alive():
        err = err_holder.get("err") or b""
        raise RuntimeError(f"openssl encryption failed: {err.decode('utf-8', 'ignore').strip()[:160] or 'stream pump stalled'}")
    # Magic header is written first so the envelope is self-describing.
    # (Caller writes MAGIC before invoking this, or see encrypt_stream_headed.)


def encrypt_stream_headed(src, dst_stream, passphrase: str, chunk: int = 65536):
    """encrypt_stream() with the APPLNC1 magic written to dst_stream first."""
    dst_stream.write(MAGIC)
    encrypt_stream(src, dst_stream, passphrase, chunk=chunk)