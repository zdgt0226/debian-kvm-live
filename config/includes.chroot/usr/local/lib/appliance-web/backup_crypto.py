"""Optional OpenSSL-backed envelope encryption for Tier-1 backup exports (E-08 / M1).

Design constraints honored:
- ZERO new runtime dependencies: encryption uses the built-in `openssl` binary
  (AES-256-CBC + PBKDF2, 200k iterations, salted) — never age/gpg.
- The passphrase is handed to openssl through a per-process environment
  variable (`-pass env:`), never on the command line (ps-visible) and never
  written to disk. /proc/<pid>/environ is readable by the process owner only.
- Envelope formats (both 8-byte magics, self-describing for auto-detection):
    APPLNC1\n  legacy envelope: magic + raw openssl ciphertext (no MAC).
               Kept for 100% backward compatibility with existing backups.
    APPLNC2\n  Encrypt-then-MAC envelope (M1): magic + ciphertext + 32-byte
               HMAC-SHA256 tag over (MAGIC_V2 || ciphertext). The MAC key is
               derived with PBKDF2 from a SEPARATE domain (MAC_DOMAIN) than
               the openssl AES key, so decryption verifies authentication
               BEFORE any byte is handed to `openssl -d` — wrong passphrase,
               corrupted or tampered backups are rejected without ever
               decrypting unauthenticated ciphertext.
  Local /v2/state.tar.gz is NEVER encrypted (initramfs hydration cannot prompt).
"""

import hashlib
import hmac
import subprocess

MAGIC_V1 = b"APPLNC1\n"
MAGIC_V2 = b"APPLNC2\n"
MAGIC = MAGIC_V2
MAC_LEN = 32
MAC_DOMAIN = b"APPLNC2-MAC:"
_PASS_ENV = "APPLIANCE_BACKUP_PASSPHRASE"
_OSSL_BASE = [
    "openssl", "enc",
    "-aes-256-cbc",
    "-pbkdf2", "-iter", "200000",
    "-md", "sha256",
    "-salt",
    "-pass", f"env:{_PASS_ENV}",
]


def derive_mac_key(passphrase: str, salt: bytes) -> bytes:
    """Derive the EtM MAC key, domain-separated from the openssl AES-256 key."""
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), MAC_DOMAIN + salt, 200000, dklen=MAC_LEN
    )


def inspect_envelope(data: bytes) -> dict:
    """Identify the encryption envelope of a raw payload.

    Returns {"encrypted": bool, "version": 0|1|2, "authenticated": bool}.
    version 2 = APPLNC2 (Encrypt-then-MAC, authenticated); version 1 = legacy
    APPLNC1 (no MAC, unauthenticated); version 0 = plaintext.
    """
    b = bytes(data) if isinstance(data, (bytes, bytearray)) else b""
    if b.startswith(MAGIC_V2):
        return {"encrypted": True, "version": 2, "authenticated": True}
    if b.startswith(MAGIC_V1):
        return {"encrypted": True, "version": 1, "authenticated": False}
    return {"encrypted": False, "version": 0, "authenticated": False}


def is_encrypted(data: bytes) -> bool:
    return isinstance(data, (bytes, bytearray)) and (
        bytes(data[: len(MAGIC_V2)]) == MAGIC_V2 or bytes(data[: len(MAGIC_V1)]) == MAGIC_V1
    )


def _check_passphrase(passphrase: str) -> None:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Backup passphrase must be at least 8 characters.")


def _openssl_encrypt(data: bytes, passphrase: str) -> bytes:
    """Run openssl enc (encrypt); return the raw 'Salted__<8B salt><ciphertext>' blob."""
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
    ct = proc.stdout
    if len(ct) < 16 or ct[:8] != b"Salted__":
        raise RuntimeError("openssl encryption produced a malformed ciphertext envelope.")
    return ct


def _openssl_decrypt(ct: bytes, passphrase: str) -> bytes:
    """Run openssl enc (decrypt) on a 'Salted__...' ciphertext blob; ValueError on failure."""
    import os
    env = {**os.environ, _PASS_ENV: passphrase}
    try:
        proc = subprocess.run(
            _OSSL_BASE + ["-d", "-in", "-", "-out", "-"],
            input=bytes(ct),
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


def _mac_for_v2(ct: bytes, passphrase: str) -> bytes:
    salt = ct[8:16]
    mac_key = derive_mac_key(passphrase, salt)
    return hmac.new(mac_key, MAGIC_V2 + ct, hashlib.sha256).digest()


def _encrypt_bytes_v1(data: bytes, passphrase: str) -> bytes:
    """Legacy APPLNC1 envelope (magic + raw ciphertext, no MAC) — kept for
    backward-compatibility tests and any future migration tooling."""
    _check_passphrase(passphrase)
    return MAGIC_V1 + _openssl_encrypt(data, passphrase)


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Encrypt a byte buffer into an APPLNC2 (Encrypt-then-MAC) envelope.

    Raises ValueError/RuntimeError on bad input/failure.
    """
    _check_passphrase(passphrase)
    ct = _openssl_encrypt(data, passphrase)
    tag = _mac_for_v2(ct, passphrase)
    return MAGIC_V2 + ct + tag


def decrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Decrypt an APPLNC2 or legacy APPLNC1 envelope; ValueError on any failure.

    APPLNC2: the HMAC tag is verified FIRST (hmac.compare_digest) — tampered
    or wrong-passphrase ciphertext is never handed to `openssl -d`.
    APPLNC1: legacy path retained verbatim for 100% backward compatibility.
    """
    b = bytes(data) if isinstance(data, (bytes, bytearray)) else b""
    if b.startswith(MAGIC_V2):
        _check_passphrase(passphrase)
        min_len = len(MAGIC_V2) + 16 + MAC_LEN
        if len(b) < min_len:
            raise ValueError("Decryption failed — truncated APPLNC2 envelope.")
        ct = b[len(MAGIC_V2):-MAC_LEN]
        expected_tag = b[-MAC_LEN:]
        if ct[:8] != b"Salted__":
            raise ValueError("Decryption failed — malformed APPLNC2 ciphertext envelope.")
        actual_tag = _mac_for_v2(ct, passphrase)
        if not hmac.compare_digest(actual_tag, expected_tag):
            raise ValueError(
                "Decryption failed — authentication tag mismatch "
                "(wrong passphrase or corrupted/tampered backup)."
            )
        return _openssl_decrypt(ct, passphrase)
    if b.startswith(MAGIC_V1):
        _check_passphrase(passphrase)
        return _openssl_decrypt(b[len(MAGIC_V1):], passphrase)
    raise ValueError("Data is not an encrypted backup envelope.")


def encrypt_stream(src, dst_stream, passphrase: str, chunk: int = 65536):
    """Stream-encrypt a file-like source into dst_stream (socket/wfile safe).

    Uses one openssl process fed by an os.pipe; the main thread pumps openssl
    stdout into dst_stream while a helper thread keeps the gzip/tar writer
    feeding stdin. No full-buffering — safe for large VM-image bundles.
    No envelope magic is written (see encrypt_stream_headed for that).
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


def encrypt_stream_headed(src, dst_stream, passphrase: str, chunk: int = 65536):
    """Stream-encrypt into dst_stream with the APPLNC2 magic written first and a
    trailing 32-byte HMAC tag appended after openssl exits cleanly.

    The ciphertext is pumped O(1) in memory: the first 16 bytes are captured to
    validate the 'Salted__' header and extract the salt (the MAC key is derived
    from it); every subsequent chunk feeds the running HMAC. If openssl fails or
    fewer than 16 ciphertext bytes are produced, a RuntimeError is raised and no
    tag is appended.
    """
    _check_passphrase(passphrase)
    import os
    import threading

    dst_stream.write(MAGIC_V2)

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

    state = {"mac": None, "error": ""}

    def _pump_out():
        try:
            header = b""
            total = 0
            while len(header) < 16:
                ck = proc.stdout.read(min(chunk, 16 - len(header)))
                if not ck:
                    break
                header += ck
            if len(header) < 16 or header[:8] != b"Salted__":
                state["error"] = "ciphertext stream too short or missing Salted__ header"
                return
            state["mac"] = hmac.new(derive_mac_key(passphrase, header[8:16]), MAGIC_V2, hashlib.sha256)
            state["mac"].update(header)
            dst_stream.write(header)
            total += len(header)
            while True:
                ck = proc.stdout.read(chunk)
                if not ck:
                    break
                state["mac"].update(ck)
                dst_stream.write(ck)
                total += len(ck)
            state["total"] = total
        except Exception as exc:  # surface pump failures to the join below
            state["error"] = str(exc)
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    pump = threading.Thread(target=_pump_out, daemon=True)
    pump.start()

    writer = os.fdopen(w_fd, "wb")
    try:
        import shutil
        shutil.copyfileobj(src, writer, chunk)
    finally:
        try:
            writer.close()
        except OSError:
            pass
    pump.join(timeout=60)
    rc = proc.wait(timeout=30)
    if rc != 0 or pump.is_alive() or state["mac"] is None or state["error"]:
        err = err_holder.get("err") or b""
        detail = state["error"] or (err.decode("utf-8", "ignore").strip()[:160] or "stream pump stalled")
        raise RuntimeError(f"openssl encryption failed: {detail}")
    dst_stream.write(state["mac"].digest())