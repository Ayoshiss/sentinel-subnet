"""python box/check_box.py <address> [owner hash]: checks a box from outside, trusting neither the box nor whoever runs it.
Takes the https key off the wire itself, asks for a proof with a fresh random number, and accepts only: real Intel hardware, the approved image,
started under our signing certificate, holding exactly this https key. With an owner hash: for exactly this owner."""
import base64, gzip, http.client, json, pathlib, secrets, ssl, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from sentinel.tdx.verifier import TdxPolicy, TdxVerifier, VerificationError
from sentinel.tls import cert_fingerprint
host, _, port = sys.argv[1].removeprefix("https://").strip("/").partition(":"); port = int(port or 443); owner = sys.argv[2] if len(sys.argv) > 2 else None
list_ = json.loads((ROOT / "measurements-box.json").read_text()); images = [m["measurement"] for m in list_["measurements"]]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # the chip vouches for the key, not a certificate shop
nonce = secrets.token_hex(32); c = http.client.HTTPSConnection(host, port, timeout=60, context=ctx); c.connect(); wire = cert_fingerprint(c.sock.getpeercert(binary_form=True))
c.request("GET", "/box/proof?nonce=" + nonce); p = json.loads(c.getresponse().read())
if "error" in p: sys.exit("NO PROOF: " + p["error"])
if p["nonce"] != nonce or p["spki"] != wire: sys.exit("REFUSED: the proof is not for this connection")
if owner and p["owner"] != owner: sys.exit("REFUSED: this box belongs to somebody else")
said = f"sentinel-box-v1\n{nonce}\n{wire}\n{p['owner']}\n".encode()
why = e = None
for db in list_["tdx"]["secure_boot_db"]:
    try: e = TdxVerifier(TdxPolicy(images, list_["tdx"]["mrtd"], bytes.fromhex(db))).verify_signed_message(said, p["quote"], gzip.decompress(base64.b64decode(p["log"]))); break
    except VerificationError as x: why = x
if not e: sys.exit(f"REFUSED: {why}")
print(f"PROVEN. Image {e.uki[:16]}, https key {wire[:16]}, owner {p['owner'][:16]}, Intel says {e.tcb_status}, notes: {', '.join(e.advisory_ids) or 'none'}")
