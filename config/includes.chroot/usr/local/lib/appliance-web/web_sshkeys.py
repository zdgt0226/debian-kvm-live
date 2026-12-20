"""
Root SSH public-key management: RFC 4253 parsing, authorized_keys atomic writes, listing/add/delete and sshd status.
"""

import base64
import hashlib
import os
import re
import shutil
import struct
import tempfile
import persistence_mgr

import web_common


ALLOWED_SSH_KEY_TYPES = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}

def parse_ssh_pubkey_line(line: str) -> dict:
    """Strictly validate a single OpenSSH public key line (rejects authorized_keys options/injection)."""
    s = str(line or "").strip()
    if not s or s.startswith("#"):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError("SSH public key contains disallowed control characters.")
    if len(s) > 16384:
        raise ValueError("SSH public key line is too long.")
    parts = s.split(None, 2)
    if len(parts) < 2:
        raise ValueError("Invalid SSH public key format (expected '<type> <base64> [comment]').")
    ktype, kb64 = parts[0], parts[1]
    comment = re.sub(r"\s+", " ", parts[2].strip())[:128] if len(parts) > 2 else ""
    if ktype not in ALLOWED_SSH_KEY_TYPES:
        raise ValueError(
            f"Unsupported or unsafe SSH key type/prefix '{ktype}'. "
            "Paste the raw public key starting with ssh-ed25519 / ssh-rsa / ecdsa-sha2-*."
        )
    try:
        blob = base64.b64decode(kb64.encode("ascii"), validate=True)
    except Exception:
        raise ValueError("SSH public key contains invalid base64 payload.")
    if len(blob) < 16:
        raise ValueError("SSH public key blob is too short.")
    # RFC 4253 wire-format header: uint32be length + ASCII key type matching ktype
    try:
        (tlen,) = struct.unpack(">I", blob[:4])
        wire_type = blob[4 : 4 + tlen].decode("ascii")
    except Exception:
        raise ValueError("Malformed SSH public key binary header.")
    if wire_type != ktype:
        raise ValueError(f"SSH key header type mismatch ('{wire_type}' != '{ktype}').")
    if ktype == "ssh-ed25519" and len(blob) != (4 + len(ktype) + 4 + 32):
        raise ValueError("Invalid ssh-ed25519 key payload length.")

    canonical = f"{ktype} {kb64}" + (f" {comment}" if comment else "")
    fp_b64 = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    fp = f"SHA256:{fp_b64}"

    # Additional verification via ssh-keygen when available on host
    if shutil.which("ssh-keygen"):
        fd, tmp_pub = tempfile.mkstemp(prefix="appliance-sshkey-", suffix=".pub")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(canonical + "\n")
            chk = web_common.run_cmd(["ssh-keygen", "-lf", tmp_pub], timeout=10)
            if chk.returncode != 0:
                raise ValueError(f"ssh-keygen rejected public key: {chk.stderr.strip() or 'invalid key'}")
        finally:
            try:
                os.unlink(tmp_pub)
            except OSError:
                pass

    return {
        "type": ktype,
        "b64": kb64,
        "fingerprint": fp,
        "comment": comment,
        "preview": (kb64[:14] + "…" + kb64[-10:]) if len(kb64) > 28 else kb64,
        "line": canonical,
    }

def parse_ssh_pubkeys_text(raw_text: str) -> list:
    if len(str(raw_text or "")) > 64 * 1024:
        raise ValueError("SSH public key payload exceeds 64 KiB limit.")
    parsed = []
    seen = set()
    for idx, ln in enumerate(str(raw_text or "").splitlines(), start=1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        try:
            item = parse_ssh_pubkey_line(s)
        except ValueError as exc:
            raise ValueError(f"Line {idx}: {exc}")
        if item and item["fingerprint"] not in seen:
            seen.add(item["fingerprint"])
            parsed.append(item)
    if not parsed:
        raise ValueError("No valid SSH public keys found in input.")
    return parsed

def _write_authorized_keys_atomic(lines: list):
    web_common.SSH_AUTH_KEYS.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(web_common.SSH_AUTH_KEYS.parent, 0o700)
    tmp = web_common.SSH_AUTH_KEYS.with_name(f".{web_common.SSH_AUTH_KEYS.name}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if lines:
                f.write("\n".join(lines) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, web_common.SSH_AUTH_KEYS)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

def list_ssh_keys() -> list:
    items = []
    if not web_common.SSH_AUTH_KEYS.is_file():
        return items
    seen = set()
    for ln in web_common.SSH_AUTH_KEYS.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        try:
            p = parse_ssh_pubkey_line(s)
        except ValueError:
            # Surface legacy/unparsed line safely so admin can inspect/remove it
            fp = "RAW:" + hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]
            p = {"type": "custom", "fingerprint": fp, "comment": s[:64], "preview": s[:24], "line": s}
        if p and p["fingerprint"] not in seen:
            seen.add(p["fingerprint"])
            items.append({
                "type": p["type"],
                "fingerprint": p["fingerprint"],
                "comment": p["comment"],
                "preview": p["preview"],
            })
    return items

def add_ssh_keys(raw_text: str) -> dict:
    incoming = parse_ssh_pubkeys_text(raw_text)
    with persistence_mgr.config_lock():
        existing_lines = []
        existing_fps = set()
        if web_common.SSH_AUTH_KEYS.is_file():
            for ln in web_common.SSH_AUTH_KEYS.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                existing_lines.append(s)
                try:
                    p = parse_ssh_pubkey_line(s)
                    if p:
                        existing_fps.add(p["fingerprint"])
                except ValueError:
                    pass
        added = 0
        skipped = 0
        for item in incoming:
            if item["fingerprint"] in existing_fps:
                skipped += 1
                continue
            existing_lines.append(item["line"])
            existing_fps.add(item["fingerprint"])
            added += 1
        if added > 0 or not web_common.SSH_AUTH_KEYS.is_file():
            _write_authorized_keys_atomic(existing_lines)
    return {
        "ok": True,
        "added": added,
        "skipped": skipped,
        "keys": list_ssh_keys(),
        "message": (
            f"Added {added} SSH public key(s)"
            + (f" ({skipped} duplicate skipped)" if skipped else "")
            + ". Click Save to USB to persist."
        ),
    }

def delete_ssh_key(fingerprint: str) -> dict:
    target = str(fingerprint or "").strip()
    if not target:
        raise ValueError("Missing SSH key fingerprint.")
    with persistence_mgr.config_lock():
        if not web_common.SSH_AUTH_KEYS.is_file():
            raise ValueError("No authorized_keys file found.")
        kept = []
        removed = 0
        for ln in web_common.SSH_AUTH_KEYS.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            try:
                p = parse_ssh_pubkey_line(s)
                fp = p["fingerprint"] if p else ""
            except ValueError:
                fp = "RAW:" + hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:16]
            if fp == target:
                removed += 1
            else:
                kept.append(s)
        if removed == 0:
            raise ValueError("SSH public key not found.")
        st = get_ssh_status()
        if st.get("password_authentication") == "no" and len(kept) == 0:
            raise ValueError("Cannot delete the last SSH public key while SSH password authentication is disabled.")
        _write_authorized_keys_atomic(kept)
    return {
        "ok": True,
        "removed": removed,
        "keys": list_ssh_keys(),
        "message": "SSH public key removed. Click Save to USB to persist.",
    }

def _sshd_directive_value(raw_value: str) -> str:
    """Audit A-13: sshd directives may carry trailing '#' comments and
    arbitrary capitalization ('PasswordAuthentication  NO # reason'). Strip
    the comment, take the first token and lowercase it, so downstream
    `== "no"` guards (e.g. the last-SSH-key deletion lock) cannot be fooled."""
    val = str(raw_value or "").split("#", 1)[0].strip()
    tok = val.split(None, 1)[0] if val else ""
    return tok.lower()


def get_ssh_status():
    permit_root = "unknown"
    pw_auth = "unknown"
    if web_common.SSHD_CONF.exists():
        for line in web_common.SSHD_CONF.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("PermitRootLogin "):
                permit_root = _sshd_directive_value(s.split(None, 1)[1])
            elif s.startswith("PasswordAuthentication "):
                pw_auth = _sshd_directive_value(s.split(None, 1)[1])
    key_count = 0
    if web_common.SSH_AUTH_KEYS.exists():
        key_count = sum(
            1
            for ln in web_common.SSH_AUTH_KEYS.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )
    return {
        "permit_root_login": permit_root,
        "password_authentication": pw_auth,
        "authorized_key_count": key_count,
    }
