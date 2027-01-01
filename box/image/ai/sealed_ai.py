"""Sealed AI adapter: an OpenAI-style address on this machine, in front of Chutes' sealed models.

An agent (Hermes, OpenCode, Pi, ...) talks to it like to any OpenAI-compatible server. Every request is encrypted to a
Chutes machine that passed Sentinel's own checks (sentinel.mcp.tools.chutes_tee). If none passes, the request fails:
there is no unsealed way round.

It holds the Chutes key, so it must run where the agent's commands cannot read it: its own container, never the agent's.
The agent only gets a local pass (TOKEN), worth nothing outside. Nothing written or answered is logged.

    SENTINEL=~/Downloads/sentinel TOKEN=... python sealed_ai.py config.json [port]
"""
from __future__ import annotations
import hmac, json, os, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASS = {"messages", "tools", "tool_choice", "parallel_tool_calls", "temperature", "top_p", "stop", "seed", "response_format",
        "frequency_penalty", "presence_penalty", "reasoning_effort", "chat_template_kwargs"}
EFFORT = {"none", "low", "high", "max"}
MAX_BODY = 8 << 20


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message); self.status = status


class Budget:
    """A stop that holds across days and restarts: read back from the usage file, in answers and in dollars."""

    def __init__(self, path: str, prices: dict, max_answers: int, max_usd: float) -> None:
        self.path, self.prices, self.max_answers, self.max_usd, self._lock = path, prices, max_answers, max_usd, threading.Lock()
        self.answers, self.usd, self._open = 0, 0.0, 0
        for line in open(path) if os.path.exists(path) else []:
            row = json.loads(line)
            if "failed" not in row: self.answers += 1; self.usd += self.cost(row)

    def cost(self, row: dict) -> float:
        new, cached, out = self.prices[row["model"]]; k = row.get("cached") or 0
        return (((row.get("in") or 0) - k) * new + k * cached + (row.get("out") or 0) * out) / 1e6

    def start(self) -> None:
        with self._lock:
            if self.answers + self._open >= self.max_answers or self.usd >= self.max_usd: raise Refused(429, "the AI budget is used up")
            self._open += 1  # answers still on their way count too

    def end(self, row: dict) -> None:
        with self._lock:
            self._open -= 1
            if "failed" not in row: self.answers += 1; self.usd += self.cost(row)
            with open(self.path, "a") as f: f.write(json.dumps(row) + "\n")  # counts and reasons only, never words


def patient(invoke, waits=(15, 25, 35), gone=(1, 3, 6), sleep=time.sleep):
    """Chutes limits how often anyone may ask for a machine's proof: wait and ask again. And it swaps machines while they are still listed
    (404, nothing was answered or paid): ask again, which picks among the machines that passed. Never goes on without the proof."""
    def ask(chute, body):
        left = {"answered 429": list(waits), "the model machine answered 404": list(gone)}
        while True:
            try: return invoke(chute, body)
            except Exception as e:
                rest = next((w for end, w in left.items() if str(e).endswith(end)), None)
                if not rest: raise
                sleep(rest.pop(0))
    return ask


class Adapter:
    """`invoke(chute_id, body) -> (reply, verdict)` is ChutesTee.invoke, or a stand-in in tests."""

    def __init__(self, invoke, chutes: dict[str, str], token: str, *, max_tokens: int = 8192, per_day: int = 500, clock=time.time) -> None:
        if len(token) < 16: raise ValueError("the local pass is too short")
        self._invoke, self.chutes, self._token, self.max_tokens, self.per_day, self._clock = invoke, chutes, token, max_tokens, per_day, clock
        self._lock, self._day, self._used = threading.Lock(), None, 0

    def allowed(self, header: str | None) -> bool:
        return hmac.compare_digest((header or "").encode(), f"Bearer {self._token}".encode())

    def _count(self) -> None:
        with self._lock:
            day = int(self._clock() // 86400)
            if day != self._day: self._day, self._used = day, 0
            if self._used >= self.per_day: raise Refused(429, "today's limit of AI answers is used up")
            self._used += 1

    def _give_back(self) -> None:
        """An answer that never came does not use up the day. What was really spent is counted elsewhere, in answers and in dollars."""
        with self._lock:
            if self._used and int(self._clock() // 86400) == self._day: self._used -= 1

    def complete(self, asked: dict) -> dict:
        if not isinstance(asked, dict) or not isinstance(asked.get("messages"), list) or not asked["messages"]: raise Refused(400, "messages are missing")
        model = asked.get("model")
        if model not in self.chutes: raise Refused(404, "this model is not offered sealed")  # never passed on in the clear
        if asked.get("n") not in (None, 1): raise Refused(400, "only one answer at a time")
        want = asked.get("max_completion_tokens") or asked.get("max_tokens") or self.max_tokens
        if not isinstance(want, int) or want < 1: raise Refused(400, "max_tokens must be a whole number above 0")
        body = {k: v for k, v in asked.items() if k in PASS and v is not None}
        # "developer" is OpenAI's newer word for "system". The open models only know "system".
        body["messages"] = [dict(m, role="system") if isinstance(m, dict) and m.get("role") == "developer" else m for m in body["messages"]]
        if body.get("reasoning_effort") not in EFFORT: body.pop("reasoning_effort", None)  # these machines refuse "medium": leave it to the model
        self._count()
        try: reply, _ = self._invoke(self.chutes[model], dict(body, model=model, max_tokens=min(want, self.max_tokens), stream=False))
        except Refused: self._give_back(); raise
        except Exception as e:  # the type only: an error's text could quote what was asked
            self._give_back(); raise Refused(503, f"the sealed AI did not answer ({type(e).__name__})") from None
        if not isinstance(reply, dict) or not isinstance(reply.get("choices"), list) or not reply["choices"]: self._give_back(); raise Refused(502, "the sealed AI gave no answer")
        return reply


def chunks(reply: dict, usage: bool) -> list[dict]:
    """A finished answer in the pieces a streaming client expects."""
    base = {"id": reply.get("id") or f"chatcmpl-{uuid.uuid4().hex}", "object": "chat.completion.chunk", "created": reply.get("created") or int(time.time()), "model": reply.get("model")}
    choice = reply["choices"][0]; message = choice.get("message") or {}
    piece = lambda delta, end=None: dict(base, choices=[{"index": 0, "delta": delta, "finish_reason": end}])
    out = [piece({"role": "assistant"})]
    for k in ("reasoning_content", "reasoning", "content"):
        if message.get(k): out.append(piece({k: message[k]}))
    if message.get("tool_calls"): out.append(piece({"tool_calls": [dict(c, index=i) for i, c in enumerate(message["tool_calls"])]}))
    out.append(piece({}, choice.get("finish_reason") or "stop"))
    if usage: out.append(dict(base, choices=[], usage=reply.get("usage")))
    return out


def server(adapter: Adapter, port: int = 0, host: str = "127.0.0.1", beat: float = 10.0) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        protocol_version, server_version, sys_version = "HTTP/1.1", "sealed-ai", ""
        def log_message(self, *a): pass
        def answer(self, status, obj):
            b = json.dumps(obj).encode(); self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
            if status >= 400: self.send_header("Connection", "close"); self.close_connection = True
            self.end_headers(); self.wfile.write(b)
        def refuse(self, e): self.answer(e.status, {"error": {"message": str(e), "type": "sealed_ai", "code": e.status}})
        def do_GET(self):
            if not adapter.allowed(self.headers.get("Authorization")): return self.refuse(Refused(401, "wrong local pass"))
            if self.path.rstrip("/") != "/v1/models": return self.refuse(Refused(404, "not found"))
            self.answer(200, {"object": "list", "data": [{"id": m, "object": "model", "owned_by": "chutes-tee"} for m in sorted(adapter.chutes)]})
        def do_POST(self):
            try:
                if not adapter.allowed(self.headers.get("Authorization")): raise Refused(401, "wrong local pass")
                if self.path.rstrip("/") != "/v1/chat/completions": raise Refused(404, "not found")
                size = self.headers.get("Content-Length", "")
                if not size.isdigit() or int(size) > MAX_BODY: raise Refused(413, "the request is too large or has no length")
                try: asked = json.loads(self.rfile.read(int(size)))
                except ValueError: raise Refused(400, "not JSON") from None
                if not (isinstance(asked, dict) and asked.get("stream")): return self.answer(200, adapter.complete(asked))
            except Refused as e: return self.refuse(e)
            self.stream(asked)
        def stream(self, asked):
            box = {}
            def work():
                try: box["reply"] = adapter.complete(asked)
                except Refused as e: box["error"] = e
                except Exception: box["error"] = Refused(500, "the adapter failed")
            t = threading.Thread(target=work, daemon=True); t.start(); t.join(0.3)
            if "error" in box: return self.refuse(box["error"])
            self.close_connection = True
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Cache-Control", "no-store"); self.send_header("Connection", "close"); self.end_headers()
            say = lambda s: (self.wfile.write(s.encode()), self.wfile.flush())
            try:
                while t.is_alive():
                    t.join(beat)
                    if t.is_alive(): say(": waiting\n\n")  # keeps the client from giving up
                if "error" in box: return say("data: " + json.dumps({"error": {"message": str(box["error"]), "type": "sealed_ai", "code": box["error"].status}}) + "\n\n")
                for c in chunks(box["reply"], bool((asked.get("stream_options") or {}).get("include_usage"))): say("data: " + json.dumps(c) + "\n\n")
                say("data: [DONE]\n\n")
            except (BrokenPipeError, ConnectionResetError): pass
    s = ThreadingHTTPServer((host, port), H); s.daemon_threads = True
    return s


def follow(limits, adapter: Adapter, budget: Budget, wait: float = 60, sleep=time.sleep) -> None:
    """Limits that may change while it runs. limits() gives {"per_day": 300, "max_usd": 20}, one of them, or fails: then everything stays as it is."""
    told = None
    while True:
        try: new = limits()
        except Exception: new = {}
        adapter.per_day, budget.max_usd = new.get("per_day", adapter.per_day), new.get("max_usd", budget.max_usd)
        if told != (told := (adapter.per_day, budget.max_usd)): print(f"limits: {told[0]} answers a day, {told[1]:g} dollars in all", flush=True)
        sleep(wait)


def main(limits=None) -> None:
    """config: {"key_file": "...", "models": {"name": "chute id"}, "prices": {"name": [new, cached, out]}, "max_answers": 150, "max_usd": 1.36}. The key itself is never in it."""
    sys.path.insert(0, os.path.expanduser(os.environ.get("SENTINEL", "~/Downloads/sentinel")))
    from sentinel.mcp.tools import chat
    chat.TIMEOUT = 300.0  # an agent's long answer takes longer than a chat message
    here = os.path.dirname(os.path.abspath(sys.argv[1])); cfg = json.load(open(sys.argv[1]))
    key = open(os.path.join(here, os.path.expanduser(cfg["key_file"]))).read().strip()
    if not key.startswith("cpk_"): sys.exit("that file does not hold a Chutes key (they start with cpk_), so it was not used")
    spec = chat.ChatSpec("https://llm.chutes.ai", "Authorization", "Bearer " + key, tuple(cfg["models"]), 8192, "https://api.chutes.ai", tuple(sorted(cfg["models"].items())))
    tee = chat.ChatSession(spec, warm=False)._tee
    tee.keep_warm([cfg["models"][n] for n in cfg["warm"]])  # only the model in use: proofs are limited
    budget = Budget(os.path.join(here, cfg.get("usage_file", "usage.jsonl")), cfg["prices"], cfg["max_answers"], cfg["max_usd"])
    ask = patient(tee.invoke)
    def invoke(chute, body):
        budget.start(); t = time.time(); row = {"at": int(t), "model": body["model"]}
        try: reply, verdict = ask(chute, body); u = reply.get("usage") or {}; row.update({"in": u.get("prompt_tokens"), "cached": (u.get("prompt_tokens_details") or {}).get("cached_tokens"), "out": u.get("completion_tokens"), "sealed": bool(verdict)}); return reply, verdict
        except Exception as e: row["failed"] = str(e) if isinstance(e, chat.ToolError) else type(e).__name__; raise  # our connector's own words never quote a request
        finally: row["seconds"] = round(time.time() - t, 1); budget.end(row)
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8801
    adapter = Adapter(invoke, dict(cfg["models"]), os.environ["TOKEN"], max_tokens=cfg.get("max_tokens", 16384), per_day=cfg.get("per_day", 500)); s = server(adapter, port)
    if limits: threading.Thread(target=follow, args=(limits, adapter, budget, cfg.get("look_every", 60)), daemon=True).start()
    print(f"sealed AI on http://127.0.0.1:{port}/v1", flush=True); s.serve_forever()


if __name__ == "__main__": main()
