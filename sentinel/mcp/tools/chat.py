"""
`<scope>.key` and `<scope>.complete`: private AI chat, end to end into the enclave.

The relay between a browser and the miner (a web server, a CDN, the operator's
network) must not read the conversation. TLS alone does not give that when the
relay terminates it. So each message is encrypted in the browser to a key that
exists only inside this enclave:

  1. `<scope>.key` returns this enclave's chat public key. The answer is
     attested like every other tool result, so the browser knows the key was
     made inside an approved image on a genuine chip before it uses it.
  2. The browser makes a fresh key pair per message, derives a shared AES key
     (ECDH P-256, HKDF-SHA256), and sends only ciphertext to `<scope>.complete`.
  3. The enclave decrypts, calls the model API with a key that the customer's
     key server released sealed, and returns the reply encrypted to the same
     shared key. The proof binds that ciphertext, so it cannot be swapped.

Nothing here logs message content. Errors never quote it.

The sealed secret is JSON:

    {
      "kind": "chat",
      "base_url": "https://llm.chutes.ai",
      "auth": {"header": "Authorization", "value": "Bearer cpk_..."},
      "models": ["deepseek-ai/DeepSeek-V3-0324"],
      "max_tokens": 1024
    }

The model API is called at `/v1/chat/completions` (OpenAI-compatible) and only
on `base_url`'s host, which comes from the key server, not from this machine,
so the operator cannot point the key at a server of their own.

Wire format (all byte strings hex unless noted):

  key      -> {"alg": ALG, "pub": <65-byte uncompressed P-256 point>, "models": [...]}
  complete <- {"client_pub": <65 bytes>, "iv": <12 bytes>, "ct": <base64>}
           -> {"iv": <12 bytes>, "ct": <base64>}

  AES key  = HKDF-SHA256(ikm = ECDH(enclave, client), salt = empty,
                         info = INFO || client_pub || enclave_pub, 32 bytes)
  request  plaintext JSON {"model": str, "messages": [{"role", "content"}], "max_tokens"?: int}
           AES-256-GCM, additional data b"sentinel-chat-v1 request"
  response plaintext JSON {"content": str, "model": str, "usage": {...}}
           AES-256-GCM, additional data b"sentinel-chat-v1 response"
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..server import ToolError

KIND = "chat"
ALG = "ECDH-P256+HKDF-SHA256+AES-256-GCM"
INFO = b"sentinel-chat-v1"
AAD_REQUEST = b"sentinel-chat-v1 request"
AAD_RESPONSE = b"sentinel-chat-v1 response"
ROLES = frozenset({"system", "user", "assistant"})
MAX_MESSAGES = 64
MAX_INPUT_CHARS = 32_000
DEFAULT_MAX_TOKENS = 1024
TIMEOUT = 90.0


@dataclass(frozen=True)
class ChatSpec:
    base_url: str
    auth_header: str
    auth_value: str = field(repr=False)
    models: tuple[str, ...]
    max_tokens: int = DEFAULT_MAX_TOKENS

    def __repr__(self) -> str:  # never print the key
        return f"ChatSpec(base_url={self.base_url!r}, models={self.models!r})"


def is_chat_secret(secret: str) -> bool:
    if not secret.lstrip().startswith("{"):
        return False
    try:
        return json.loads(secret).get("kind") == KIND
    except (ValueError, AttributeError):
        return False


def parse_chat_spec(secret: str) -> ChatSpec:
    """Validate a released chat secret. Errors never quote the key."""
    try:
        raw = json.loads(secret)
    except ValueError:
        raise ToolError("the chat secret is not valid JSON") from None
    if not isinstance(raw, dict) or raw.get("kind") != KIND:
        raise ToolError('the chat secret must be a JSON object with "kind": "chat"')
    base = raw.get("base_url")
    if not isinstance(base, str) or not base.startswith("https://") or base.count("/") != 2:
        raise ToolError("base_url must be https://host with no path")
    auth = raw.get("auth") or {}
    if not isinstance(auth.get("header"), str) or not isinstance(auth.get("value"), str):
        raise ToolError("auth needs a header and a value")
    models = raw.get("models")
    if not isinstance(models, list) or not models or not all(isinstance(m, str) and m for m in models):
        raise ToolError("models must be a non-empty list of model names")
    max_tokens = raw.get("max_tokens", DEFAULT_MAX_TOKENS)
    if not isinstance(max_tokens, int) or not 1 <= max_tokens <= 8192:
        raise ToolError("max_tokens must be between 1 and 8192")
    return ChatSpec(base.rstrip("/"), auth["header"], auth["value"], tuple(models), max_tokens)


def _hex(name: str, value: Any, length: int) -> bytes:
    if not isinstance(value, str):
        raise ToolError(f"`{name}` must be a hex string")
    try:
        out = bytes.fromhex(value)
    except ValueError:
        raise ToolError(f"`{name}` is not valid hex") from None
    if len(out) != length:
        raise ToolError(f"`{name}` must be {length} bytes")
    return out


def derive_key(private: ec.EllipticCurvePrivateKey, peer_pub: bytes, client_pub: bytes, enclave_pub: bytes) -> bytes:
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub)
    except ValueError:
        raise ToolError("`client_pub` is not a valid P-256 point") from None
    shared = private.exchange(ec.ECDH(), peer)
    return HKDF(hashes.SHA256(), 32, salt=None, info=INFO + client_pub + enclave_pub).derive(shared)


class ChatSession:
    """The enclave's chat key pair: made in memory at boot, never written out."""

    def __init__(self, spec: ChatSpec, *, post: Callable[[str, dict, dict], dict] | None = None,
                 ssl_context: ssl.SSLContext | None = None) -> None:
        self.spec = spec
        self._private = ec.generate_private_key(ec.SECP256R1())
        self.public = self._private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        if post is None:
            context = ssl_context or ssl.create_default_context()
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),  # ignore *_PROXY from the environment
                urllib.request.HTTPSHandler(context=context),
            )
            post = lambda url, headers, body: _post_json(opener, url, headers, body)  # noqa: E731
        self._post = post

    def open_request(self, arguments: dict[str, Any]) -> tuple[bytes, dict]:
        client_pub = _hex("client_pub", arguments.get("client_pub"), 65)
        iv = _hex("iv", arguments.get("iv"), 12)
        ct = arguments.get("ct")
        if not isinstance(ct, str):
            raise ToolError("`ct` must be base64")
        try:
            ct_bytes = base64.b64decode(ct, validate=True)
        except ValueError:
            raise ToolError("`ct` is not valid base64") from None
        key = derive_key(self._private, client_pub, client_pub, self.public)
        try:
            plain = AESGCM(key).decrypt(iv, ct_bytes, AAD_REQUEST)
        except Exception:
            raise ToolError("could not decrypt the message (wrong key or tampered)") from None
        try:
            payload = json.loads(plain)
        except ValueError:
            raise ToolError("the decrypted message is not JSON") from None
        return key, payload

    def seal_response(self, key: bytes, payload: dict) -> dict[str, str]:
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, json.dumps(payload).encode(), AAD_RESPONSE)
        return {"iv": iv.hex(), "ct": base64.b64encode(ct).decode()}

    def complete(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ToolError("the message must be a JSON object")
        model = payload.get("model") or self.spec.models[0]
        if model not in self.spec.models:
            raise ToolError("that model is not offered here")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
            raise ToolError(f"`messages` must be a list of 1 to {MAX_MESSAGES} messages")
        total = 0
        clean = []
        for m in messages:
            if not isinstance(m, dict) or m.get("role") not in ROLES or not isinstance(m.get("content"), str):
                raise ToolError("each message needs a role (system, user, assistant) and text content")
            total += len(m["content"])
            clean.append({"role": m["role"], "content": m["content"]})
        if total > MAX_INPUT_CHARS:
            raise ToolError("the conversation is too long")
        max_tokens = payload.get("max_tokens", self.spec.max_tokens)
        if not isinstance(max_tokens, int) or max_tokens < 1:
            max_tokens = self.spec.max_tokens
        body = {"model": model, "messages": clean, "max_tokens": min(max_tokens, self.spec.max_tokens), "stream": False}
        headers = {"Content-Type": "application/json", self.spec.auth_header: self.spec.auth_value}
        reply = self._post(self.spec.base_url + "/v1/chat/completions", headers, body)
        try:
            content = reply["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ToolError("the model returned no answer") from None
        if not isinstance(content, str) or not content.strip():
            # Thinking models can spend the whole budget reasoning and return no text.
            raise ToolError("the model returned an empty answer, try again or pick another model")
        usage = reply.get("usage") if isinstance(reply.get("usage"), dict) else {}
        return {"content": content, "model": model,
                "usage": {k: usage[k] for k in ("prompt_tokens", "completion_tokens") if isinstance(usage.get(k), int)}}


def _post_json(opener, url: str, headers: dict, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read(4 << 20))
    except urllib.error.HTTPError as exc:
        # Status only: the body could echo the prompt.
        raise ToolError(f"the model API answered {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise ToolError("the model API did not answer") from None


class ChatKeyTool:
    def __init__(self, session: ChatSession, scope: str) -> None:
        self.session = session
        self.name = f"{scope}.key"
        self.description = ("This enclave's chat public key, attested. Encrypt messages to it; "
                            "only this enclave can read them.")

    def input_schema(self) -> dict[str, Any]:
        return {"type": "object", "properties": {}}

    def call(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return {"alg": ALG, "pub": self.session.public.hex(), "models": list(self.session.spec.models)}


class ChatCompleteTool:
    def __init__(self, session: ChatSession, scope: str) -> None:
        self.session = session
        self.name = f"{scope}.complete"
        self.description = ("Private AI chat. Send a message encrypted to this enclave's chat key; "
                            "the reply comes back encrypted to you. Nothing is logged.")

    def input_schema(self) -> dict[str, Any]:
        return {"type": "object", "properties": {
            "client_pub": {"type": "string"}, "iv": {"type": "string"}, "ct": {"type": "string"}},
            "required": ["client_pub", "iv", "ct"]}

    def call(self, arguments: dict[str, Any]) -> dict[str, str]:
        key, payload = self.session.open_request(arguments)
        try:
            answer = self.session.complete(payload)
        except ToolError as exc:
            # Errors go back encrypted too, so the relay learns nothing from them.
            return self.session.seal_response(key, {"error": str(exc)})
        return self.session.seal_response(key, answer)


def chat_tools(spec: ChatSpec, scope: str, **kwargs) -> list:
    session = ChatSession(spec, **kwargs)
    return [ChatKeyTool(session, scope), ChatCompleteTool(session, scope)]
