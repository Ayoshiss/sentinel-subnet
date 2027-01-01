"""Gets the key for the sealed AI from our key server. The server gives it only to an image on its approved list, after the chip has proved what runs here, and sealed to
a lock made a moment ago in this program, so nobody on the way can read it (sentinel/kbs.py, sentinel/sealing.py). Only the key is taken from the answer: where it is used
is fixed in the image, so a false key server cannot send the chats anywhere else. Runs once, as root, because only root may ask the chip."""
import base64, dataclasses, json, os, pwd, re, sys, time, urllib.error, urllib.request
sys.path.insert(0, "/usr/lib/sentinel-box/ours")
from sentinel.enclave import Enclave
from sentinel.sealing import SealedCredential
from sentinel.tdx import encode_event_log
from sentinel.tdx.guest import TdxSilicon
META = "http://169.254.169.254/computeMetadata/v1/instance/attributes/sentinel-box"; OUT = "/run/box-key"
NET = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def get(url, body=None, head=None):
    with NET.open(urllib.request.Request(url, body, head or {}), timeout=20) as a: return json.loads(a.read(1 << 20))

class Server:
    """The two questions our key server answers."""
    def __init__(self, url): self.url = url
    def _post(self, path, body):
        try: return get(self.url + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        except urllib.error.HTTPError as e: raise RuntimeError(f"the key server answered {e.code}: {e.read(300).decode(errors='replace')}") from None
    def challenge(self): return str(self._post("/challenge", {})["nonce"])
    def release(self, resource, report, certificates=None, event_log=None, enclave_key=None, tls_key=None):
        body = {"resource": resource, "attestation": dataclasses.asdict(report), "enclave_key": enclave_key}
        if event_log: body["event_log"] = base64.b64encode(encode_event_log(event_log)).decode()
        return SealedCredential.from_dict(self._post("/release", body)["sealed"])

def leave(name, text):
    """Readable by the AI's user only. Appears in one piece, because real.py is waiting for it."""
    who, tmp = pwd.getpwnam("ai"), f"{OUT}/.{name}"
    if os.path.exists(tmp): os.remove(tmp)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "w") as f: f.write(text); os.fchown(f.fileno(), who.pw_uid, who.pw_gid)
    os.rename(tmp, f"{OUT}/{name}")

def fetch(chip, url):
    box = Enclave(chip, chip.measurement); secret = json.loads(box.unlock(Server(url), "chat").dsn); key = str(secret["auth"]["value"]).removeprefix("Bearer ").strip()
    if not re.fullmatch(r"cpk_[\w.-]{20,300}", key): raise ValueError("what came is not a key for the sealed AI")
    leave("key", key); print("key: here, sealed on the way, from key server", box.broker_fingerprint, flush=True)

def main():
    while True:
        try: conf = get(META, head={"Metadata-Flavor": "Google"}); break
        except (OSError, ValueError) as e: print("key: waiting for settings,", type(e).__name__, flush=True); time.sleep(4)
    url = conf.get("keyserver")
    if not url: return print("key: no key server in the settings, so no real AI", flush=True)
    chip, wait = TdxSilicon(), 3
    while True:
        try: return fetch(chip, url)
        except Exception as e: print("key: not yet,", type(e).__name__, re.sub(r"[^ -~]", " ", str(e))[:240], flush=True)
        time.sleep(wait); wait = min(wait * 2, 300)

if __name__ == "__main__": main()
