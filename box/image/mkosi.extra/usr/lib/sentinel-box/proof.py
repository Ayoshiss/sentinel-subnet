"""Asks the chip for a proof about this box. Only the door may ask, and only for one fixed kind of message:
who built the lock (the fingerprint of the https key made in here), whose box it is (the hash of the owner's key) and the visitor's own random number.
The signed message is SHA-512 of "sentinel-box-v1\\n<nonce>\\n<spki>\\n<owner>\\n", all in hex."""
import base64, gzip, hashlib, json, os, pwd, re, socket, struct, sys
sys.path.insert(0, "/usr/lib/sentinel-box")
from tdx import guest
SOCK = "/run/box-proof/sock"; HEX = re.compile(r"[0-9a-f]{64}"); DOOR = pwd.getpwnam("door")

def message(nonce, spki, owner): return f"sentinel-box-v1\n{nonce}\n{spki}\n{owner}\n".encode()

def answer(asked):
    if not isinstance(asked, dict) or set(asked) != {"nonce", "spki", "owner"} or not all(isinstance(v, str) and HEX.fullmatch(v) for v in asked.values()): return {"error": "bad request"}
    if not guest.available(): return {"error": "no chip here that can prove anything"}
    chip = guest.TdxSilicon()
    return {"v": 1, **asked, "quote": chip.sign(message(**asked)), "log": base64.b64encode(gzip.compress(chip.event_log, mtime=0)).decode(), "image": chip.measurement}

def main():
    if os.path.exists(SOCK): os.remove(SOCK)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(SOCK); os.chown(SOCK, 0, DOOR.pw_gid); os.chmod(SOCK, 0o660); s.listen(4)
    print("proof: ready, chip:", "yes" if guest.available() else "NO", flush=True)
    while True:
        c, _ = s.accept()
        with c:
            try:
                c.settimeout(30); uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
                if uid != DOOR.pw_uid: continue
                raw = b""
                while not raw.endswith(b"\n") and len(raw) < 1000:
                    d = c.recv(1000)
                    if not d: break
                    raw += d
                try: out = answer(json.loads(raw))
                except Exception as e: print("proof: failed,", type(e).__name__, str(e)[:200], flush=True); out = {"error": "the chip did not answer"}
                c.sendall(json.dumps(out).encode() + b"\n")
            except OSError: pass

if __name__ == "__main__": main()
