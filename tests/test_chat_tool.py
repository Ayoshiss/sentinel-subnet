import base64
import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinel.mcp.server import MCPServer, ToolError
from sentinel.mcp.tools.chat import (
    AAD_REQUEST, AAD_RESPONSE, chat_tools, derive_key, is_chat_secret, parse_chat_spec,
)

SECRET = json.dumps({
    "kind": "chat",
    "base_url": "https://llm.example.com",
    "auth": {"header": "Authorization", "value": "Bearer sk-SEALED"},
    "models": ["model-a", "model-b"],
    "max_tokens": 512,
})


class FakeModel:
    def __init__(self):
        self.calls = []

    def __call__(self, url, headers, body):
        self.calls.append((url, headers, body))
        last = body["messages"][-1]["content"]
        return {"choices": [{"message": {"content": f"echo: {last}"}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 4, "secret_field": "x"}}


def make(post=None):
    model = post or FakeModel()
    mcp = MCPServer()
    for t in chat_tools(parse_chat_spec(SECRET), "chat", post=model):
        mcp.register(t)
    return mcp, model


def client_encrypt(server_pub_hex, payload):
    """What the browser does: fresh key pair, ECDH, HKDF, AES-GCM."""
    server_pub = bytes.fromhex(server_pub_hex)
    priv = ec.generate_private_key(ec.SECP256R1())
    client_pub = priv.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint)
    key = derive_key(priv, server_pub, client_pub, server_pub)
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(payload).encode(), AAD_REQUEST)
    return key, {"client_pub": client_pub.hex(), "iv": iv.hex(), "ct": base64.b64encode(ct).decode()}


def client_decrypt(key, result):
    plain = AESGCM(key).decrypt(bytes.fromhex(result["iv"]), base64.b64decode(result["ct"]), AAD_RESPONSE)
    return json.loads(plain)


def test_round_trip_and_nothing_readable_outside():
    mcp, model = make()
    pub = mcp.call_tool("chat.key")["pub"]
    key, args = client_encrypt(pub, {"model": "model-b", "messages": [{"role": "user", "content": "hi there"}]})
    result = mcp.call_tool("chat.complete", args)
    assert "hi there" not in json.dumps(result)          # the relay only sees ciphertext
    answer = client_decrypt(key, result)
    assert answer == {"content": "echo: hi there", "model": "model-b",
                      "usage": {"prompt_tokens": 3, "completion_tokens": 4}}
    url, headers, body = model.calls[0]
    assert url == "https://llm.example.com/v1/chat/completions"
    assert headers["Authorization"] == "Bearer sk-SEALED"   # key added inside, never sent by the client
    assert body["max_tokens"] == 512


def test_key_tool_lists_models_and_a_p256_point():
    mcp, _ = make()
    out = mcp.call_tool("chat.key")
    assert out["models"] == ["model-a", "model-b"]
    assert len(bytes.fromhex(out["pub"])) == 65 and out["pub"].startswith("04")


def test_unknown_model_error_comes_back_encrypted():
    mcp, model = make()
    pub = mcp.call_tool("chat.key")["pub"]
    key, args = client_encrypt(pub, {"model": "evil", "messages": [{"role": "user", "content": "x"}]})
    result = mcp.call_tool("chat.complete", args)
    assert client_decrypt(key, result) == {"error": "that model is not offered here"}
    assert model.calls == []


def test_tampered_ciphertext_is_refused():
    mcp, _ = make()
    pub = mcp.call_tool("chat.key")["pub"]
    _, args = client_encrypt(pub, {"messages": [{"role": "user", "content": "x"}]})
    ct = bytearray(base64.b64decode(args["ct"])); ct[0] ^= 1
    args["ct"] = base64.b64encode(bytes(ct)).decode()
    with pytest.raises(ToolError):
        mcp.call_tool("chat.complete", args)


def test_encrypted_to_another_key_is_refused():
    mcp, _ = make()
    other, _ = make()
    pub = other.call_tool("chat.key")["pub"]
    _, args = client_encrypt(pub, {"messages": [{"role": "user", "content": "x"}]})
    with pytest.raises(ToolError):
        mcp.call_tool("chat.complete", args)


def test_bad_roles_and_too_long_rejected_without_calling_model():
    mcp, model = make()
    pub = mcp.call_tool("chat.key")["pub"]
    for msgs in ([{"role": "tool", "content": "x"}], [{"role": "user", "content": "x" * 40_000}], []):
        key, args = client_encrypt(pub, {"messages": msgs})
        assert "error" in client_decrypt(key, mcp.call_tool("chat.complete", args))
    assert model.calls == []


def test_spec_never_shows_the_key_and_is_validated():
    spec = parse_chat_spec(SECRET)
    assert "SEALED" not in repr(spec)
    assert is_chat_secret(SECRET) and not is_chat_secret("postgres://x")
    for bad in ({"kind": "chat", "base_url": "http://x", "auth": {"header": "a", "value": "b"}, "models": ["m"]},
                {"kind": "chat", "base_url": "https://x/path", "auth": {"header": "a", "value": "b"}, "models": ["m"]},
                {"kind": "chat", "base_url": "https://x", "auth": {"header": "a", "value": "b"}, "models": []}):
        with pytest.raises(ToolError):
            parse_chat_spec(json.dumps(bad))


def test_empty_answer_from_a_thinking_model_is_an_encrypted_error():
    mcp, _ = make(post=lambda u, h, b: {"choices": [{"message": {"content": None}}]})
    pub = mcp.call_tool("chat.key")["pub"]
    key, args = client_encrypt(pub, {"messages": [{"role": "user", "content": "x"}]})
    assert "empty answer" in client_decrypt(key, mcp.call_tool("chat.complete", args))["error"]


def test_broker_accepts_a_chat_secret_file(tmp_path):
    import importlib.util, pathlib
    spec = importlib.util.spec_from_file_location("run_broker", pathlib.Path(__file__).parent.parent / "scripts" / "run_broker.py")
    rb = importlib.util.module_from_spec(spec); spec.loader.exec_module(rb)
    f = tmp_path / "chat.json"; f.write_text(SECRET)
    assert rb.parse_scopes([f"chat=@{f}"]) == {"chat": SECRET}
