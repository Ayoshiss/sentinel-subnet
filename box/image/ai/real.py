"""The way to the sealed AI, as its own user. It waits for the key that key.py fetches (the agent never sees it) and talks only to Chutes' sealed machines that pass our own check.
How many answers a day, and how many dollars in all, come from the machine's settings: it is our money, and it cannot weaken anything. They are read again every minute, so more can
be added while the box runs, because a restart would empty it. Where the chats go is fixed here and in sealed_ai.py."""
import json, os, re, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); KEYS, MINE = "/run/box-key", "/run/box-ai"; sys.path.insert(0, HERE)
META = "http://169.254.169.254/computeMetadata/v1/instance/attributes/sentinel-box"; FORM = {"answers": ("per_day", r"[1-9]\d{0,3}"), "dollars": ("max_usd", r"[1-9]\d{0,2}")}
def limits():
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(urllib.request.Request(META, headers={"Metadata-Flavor": "Google"}), timeout=5) as a: said = json.loads(a.read(1 << 16))
    return {to: int(said[k]) for k, (to, form) in FORM.items() if isinstance(said.get(k), str) and re.fullmatch(form, said[k])}
while not os.path.exists(KEYS + "/key"): time.sleep(0.5)
cfg = json.load(open(HERE + "/config.json")); cfg.update(key_file=KEYS + "/key", usage_file=MINE + "/usage.jsonl")
with open(MINE + "/config.json", "w") as f: json.dump(cfg, f)
os.environ.update(TOKEN=os.environ["SEALED_AI_PASS"], SENTINEL=HERE + "/ours"); sys.argv = ["ai", MINE + "/config.json", "8802"]
import sealed_ai; sealed_ai.main(limits)
