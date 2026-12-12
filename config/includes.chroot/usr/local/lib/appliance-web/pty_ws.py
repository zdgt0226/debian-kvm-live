"""
Pure Python stdlib RFC 6455 WebSocket + PTY Terminal Bridge.
Zero external packages, zero extra daemon processes, zero loopback ports.
Supports:
  - Host root login shell (/bin/bash -l)
  - Libvirt VM Serial Console (virsh console --force <vm_name>) via direct argv exec
  - Dynamic terminal resize via TIOCSWINSZ ioctl (control frame prefix 0x00 + JSON)
  - Immediate process-group cleanup (SIGHUP/SIGTERM) on WebSocket disconnect
"""

import base64
import fcntl
import hashlib
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import struct
import subprocess
import termios
import time

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_accept_key(sec_ws_key: str) -> str:
    digest = hashlib.sha1((sec_ws_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def ws_encode_frame(payload: bytes, opcode: int = 0x2) -> bytes:
    """Encode an unmasked server-to-client WebSocket frame (default binary 0x2)."""
    n = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


def ws_decode_frames(buf: bytearray, require_masked: bool = True, frag: dict = None, max_message: int = 1024 * 1024):
    """
    Parse as many complete RFC 6455 frames as possible from buf (mutating buf in place).
    Returns list of (opcode, payload_bytes). Unmasked client frames raise ValueError when
    require_masked is True. If a frag dict is given, fragmented data messages
    (FIN=0 + continuation 0x0) are reassembled; otherwise frames are returned as-is.
    """
    frames = []
    while True:
        if len(buf) < 2:
            break
        b0, b1 = buf[0], buf[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        if require_masked and not masked:
            raise ValueError("unmasked client frame")
        length = b1 & 0x7F
        idx = 2
        if length == 126:
            if len(buf) < idx + 2:
                break
            length = struct.unpack("!H", buf[idx : idx + 2])[0]
            idx += 2
        elif length == 127:
            if len(buf) < idx + 8:
                break
            length = struct.unpack("!Q", buf[idx : idx + 8])[0]
            idx += 8
        if length > max_message:
            raise ValueError("frame too large")
        mask_key = b""
        if masked:
            if len(buf) < idx + 4:
                break
            mask_key = bytes(buf[idx : idx + 4])
            idx += 4
        if len(buf) < idx + length:
            break
        raw = bytearray(buf[idx : idx + length])
        del buf[: idx + length]
        if masked:
            for i in range(length):
                raw[i] ^= mask_key[i & 3]
        if frag is None or opcode >= 0x8:
            frames.append((opcode, bytes(raw)))
            continue
        if opcode in (0x1, 0x2):
            if frag.get("op") is not None:
                raise ValueError("new data frame inside fragmented message")
            if fin:
                frames.append((opcode, bytes(raw)))
            else:
                frag["op"] = opcode
                frag["buf"] = bytearray(raw)
        elif opcode == 0x0:
            if frag.get("op") is None:
                raise ValueError("unexpected continuation frame")
            frag["buf"].extend(raw)
            if len(frag["buf"]) > max_message:
                raise ValueError("message too large")
            if fin:
                frames.append((frag["op"], bytes(frag["buf"])))
                frag["op"] = None
                frag["buf"] = bytearray()
        else:
            raise ValueError("unsupported opcode")
    return frames


def set_pty_size(fd: int, cols: int, rows: int):
    cols = max(20, min(400, int(cols)))
    rows = max(5, min(200, int(rows)))
    winsz = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsz)


def build_command(mode: str, vm_name: str = ""):
    if mode == "host":
        return ["/bin/bash", "-l"]
    if mode == "vm":
        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$", vm_name or ""):
            raise ValueError("Invalid VM name")
        return ["/usr/bin/virsh", "console", "--force", vm_name]
    raise ValueError(f"Unsupported terminal mode: {mode}")


PTY_EXEC = "/usr/local/sbin/appliance-pty-exec"


def build_spawn_command(cmd: list, use_systemd_scope: bool = True) -> list:
    """Wrap cmd so it gets its own session/controlling tty without preexec_fn."""
    have_exec = os.path.isfile(PTY_EXEC)
    have_setsid = bool(shutil.which("setsid"))
    if use_systemd_scope and shutil.which("systemd-run") and os.path.isdir("/run/systemd/system") and have_exec:
        return [
            "systemd-run", "--scope", "--quiet",
            f"--unit=appliance-pty-{secrets.token_hex(4)}",
            "--property=MemoryMax=1536M",
            "--", PTY_EXEC, *cmd,
        ]
    if have_exec and have_setsid:
        return [PTY_EXEC, *cmd]
    if have_setsid:
        return ["setsid", "-w", "-c", *cmd]
    return list(cmd)


def handle_pty_websocket(handler, mode: str, vm_name: str = "", session_token: str = "", check_session_fn=None, idle_timeout_sec: float = 0):
    """Upgrade handler.connection to WebSocket and bridge bidirectionally to a PTY child."""
    ws_key = handler.headers.get("Sec-WebSocket-Key", "")
    if not ws_key:
        handler.send_response(400)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return

    cmd = build_command(mode, vm_name)

    accept = ws_accept_key(ws_key)
    handshake = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")

    sock = handler.connection
    handler.close_connection = True

    # Audit E-11 (was P2-5): spawn the shell FIRST — if the sandbox/unit setup
    # fails we can still answer with a real HTTP error instead of a 101 that
    # claims a WebSocket session exists while no process backs it.
    master_fd, slave_fd = pty.openpty()
    set_pty_size(master_fd, 100, 30)

    env = os.environ.copy()
    env.update(
        {
            "TERM": "xterm-256color",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": "/root",
            "USER": "root",
        }
    )

    spawn_cmd = build_spawn_command(cmd)
    scope_unit = ""
    for a in spawn_cmd:
        if a.startswith("--unit=appliance-pty-"):
            scope_unit = a.split("=", 1)[1]
    plain = spawn_cmd == cmd

    proc = None
    try:
        try:
            proc = subprocess.Popen(
                spawn_cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                cwd="/root" if os.path.isdir("/root") else "/",
                close_fds=True,
                start_new_session=plain,
            )
            os.close(slave_fd)
            slave_fd = -1
        except Exception as exc:
            # Audit E-11 (was P2-5): spawn failed BEFORE any 101 was sent —
            # answer with a real HTTP error instead of a phantom WebSocket.
            try:
                body = f"terminal spawn failed: {exc}".encode("utf-8")
                handler.send_response(500)
                handler.send_header("Content-Type", "text/plain; charset=utf-8")
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
            except OSError:
                pass
            return

        # Only now (spawn succeeded) upgrade the protocol.
        sock.sendall(handshake)

        os.set_blocking(master_fd, False)
        sock.setblocking(False)
        ws_buf = bytearray()
        frag_state = {"op": None, "buf": bytearray()}
        last_activity = time.monotonic()
        last_session_check = last_activity
        sock_out = bytearray()
        pty_out = bytearray()
        max_sock_buf = 1024 * 1024
        max_pty_buf = 256 * 1024
        max_ws_buf = 1024 * 1024
        closing = False
        close_queued = False
        close_sent = False

        if mode == "vm":
            banner = f"\r\n[Serial Console: {vm_name}] Press Enter if blank. Click 'Ctrl+]' button or press Ctrl+] to detach.\r\n\r\n"
            sock_out.extend(ws_encode_frame(banner.encode("utf-8"), opcode=0x2))

        while True:
            if proc.poll() is not None:
                # Drain any remaining PTY output before closing
                while len(sock_out) < max_sock_buf:
                    try:
                        rem = os.read(master_fd, 16384)
                        if not rem:
                            break
                        sock_out.extend(ws_encode_frame(rem, opcode=0x2))
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                closing = True
                break

            now_m = time.monotonic()
            if idle_timeout_sec and now_m - last_activity >= idle_timeout_sec:
                closing = True
                break
            if check_session_fn is not None and now_m - last_session_check >= 30.0:
                last_session_check = now_m
                try:
                    if not check_session_fn(session_token):
                        closing = True
                        break
                except Exception:
                    closing = True
                    break

            r_watch = []
            if len(pty_out) < max_pty_buf:
                r_watch.append(sock)
            if len(sock_out) < max_sock_buf:
                r_watch.append(master_fd)
            w_watch = []
            if sock_out:
                w_watch.append(sock)
            if pty_out:
                w_watch.append(master_fd)

            rlist, wlist, elist = select.select(r_watch, w_watch, [sock, master_fd], 1.0)
            if elist:
                break

            if sock in wlist and sock_out:
                try:
                    sent = sock.send(sock_out)
                    if sent <= 0:
                        break
                    del sock_out[:sent]
                except BlockingIOError:
                    pass
                except OSError:
                    break

            if master_fd in wlist and pty_out:
                try:
                    written = os.write(master_fd, pty_out)
                    if written > 0:
                        del pty_out[:written]
                except BlockingIOError:
                    pass
                except OSError:
                    break

            if master_fd in rlist:
                try:
                    out = os.read(master_fd, 16384)
                except BlockingIOError:
                    out = b""
                except OSError:
                    break
                if not out:
                    break
                sock_out.extend(ws_encode_frame(out, opcode=0x2))
                last_activity = time.monotonic()

            if sock in rlist:
                try:
                    chunk = sock.recv(16384)
                except BlockingIOError:
                    chunk = b""
                except OSError:
                    break
                if not chunk:
                    break
                last_activity = time.monotonic()
                ws_buf.extend(chunk)
                if len(ws_buf) > max_ws_buf:
                    break
                try:
                    decoded = ws_decode_frames(ws_buf, require_masked=True, frag=frag_state)
                except ValueError:
                    closing = True
                    break
                for opcode, payload in decoded:
                    if opcode == 0x8:  # Close
                        sock_out.extend(ws_encode_frame(b"", opcode=0x8))
                        closing = True
                        close_queued = True
                        break
                    elif opcode == 0x9:  # Ping -> Pong
                        sock_out.extend(ws_encode_frame(payload, opcode=0xA))
                    elif opcode in (0x1, 0x2):
                        # Control resize message starts with 0x00 followed by JSON {"cols":..,"rows":..}
                        if payload.startswith(b"\x00"):
                            try:
                                meta = json.loads(payload[1:].decode("utf-8"))
                                if "cols" in meta and "rows" in meta:
                                    set_pty_size(master_fd, meta["cols"], meta["rows"])
                            except Exception:
                                pass
                        elif payload:
                            pty_out.extend(payload)
                if closing:
                    break

        if sock_out or closing:
            if not close_queued:
                sock_out.extend(ws_encode_frame(b"", opcode=0x8))
                close_queued = True
            deadline = select.select([], [sock], [], 0.5)
            while sock_out and deadline[1]:
                try:
                    sent = sock.send(sock_out)
                    if sent <= 0:
                        break
                    del sock_out[:sent]
                    if not sock_out:
                        close_sent = True
                        break
                    deadline = select.select([], [sock], [], 0.2)
                except (BlockingIOError, OSError):
                    break
    except OSError:
        pass
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc is not None and proc.poll() is None:
            if scope_unit:
                try:
                    subprocess.run(["systemctl", "stop", scope_unit + ".scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                except Exception:
                    pass
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGHUP)
            except OSError:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
        if not close_sent:
            try:
                _, w_ready, _ = select.select([], [sock], [], 0.1)
                if w_ready:
                    sock.send(ws_encode_frame(b"", opcode=0x8))
            except OSError:
                pass
