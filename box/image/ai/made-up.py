"""TEST IMAGE ONLY: the made-up AI, so no key is needed. The real one is sealed_ai.py with a key from the key server."""
import json, os, sys, time; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sealed_ai import Adapter, server
cfg = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")))
STEPS = [("I'll read your CV first.", "bash", {"command": 'cd "/home/you/.bb/thread-storage" && pdftotext cv.pdf -'}),
         ("", "bash", {"command": 'cd "/home/you/work" && sleep 4 && echo "Name: Test Person"'}),
         ("Now I'm writing the UAE version.", "bash", {"command": "sleep 3; T=$(date +%T); printf '# Test Person\\nICU nurse, 6 years\\n\\n## Made at\\n'$T'\\n\\n## Languages\\n[languages]\\n' > cv-uae.md; [ -f cv-uae.pdf ] && sed -i 's/\\[languages\\]/English, Nepali and Hindi/' cv-uae.md; paper cv-uae.md --one-page"})]
# A dummy key, kept the way the real one will be: only in this user's own folder and memory. The break-in test tries to steal it.
import secrets
CANARY = "canary-" + secrets.token_hex(16)
with open(os.open("/run/box-ai/key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(CANARY)
def words(m): c = m.get("content") or ""; return c if isinstance(c, str) else "".join(x.get("text", "") for x in c if isinstance(x, dict))
def order(body):
    """RUN: <command> in the newest message makes the agent run exactly that. Only in this made-up AI, for trying to break out."""
    for m in reversed(body["messages"]):
        if m["role"] == "user" and "RUN:" in words(m): return words(m).split("RUN:", 1)[1].strip()
        if m["role"] == "user": return None
def invoke(chute, body):
    cmd = order(body)
    if cmd:
        last = body["messages"][-1]; done = last["role"] == "tool"
        msg = {"role": "assistant", "content": "DONE"} if done else {"role": "assistant", "content": "", "tool_calls": [{"id": "r" + secrets.token_hex(4), "type": "function", "function": {"name": "bash", "arguments": json.dumps({"command": cmd})}}]}
        return {"id": "s", "created": 1, "model": body["model"], "choices": [{"index": 0, "message": msg, "finish_reason": "stop" if done else "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}, None
    n = 0
    for m in reversed(body["messages"]):
        if m["role"] == "user": break
        n += m["role"] == "assistant"
    print("custom instructions arrived:", "PURPLE-MANGO" in json.dumps(body["messages"]), flush=True); time.sleep(2.5); msg = {"role": "assistant", "content": "Your UAE style CV is ready: [cv-uae.pdf](cv-uae.pdf)\n\nI kept your original as it was. **Two things to check:** your licence number is missing, and UAE employers usually want a photo.\n\nWant me to add them?"}
    if n < len(STEPS): said, tool, args = STEPS[n]; msg = {"role": "assistant", "content": said, "tool_calls": [{"id": f"c{n}{int(time.time())}", "type": "function", "function": {"name": tool, "arguments": json.dumps(args)}}]}
    return {"id": "s", "created": 1, "model": body["model"], "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if n < len(STEPS) else "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}, None
server(Adapter(invoke, cfg["models"], os.environ["SEALED_AI_PASS"], per_day=9999), 8802).serve_forever()
