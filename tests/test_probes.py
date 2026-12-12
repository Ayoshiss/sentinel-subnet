"""
v6 random probes: a fresh query per miner per round, checked against an answer
the validator computes itself from the public testnet dataset.

What has to hold:
    * every probe is read-only and runs on the real dataset
    * an honest v6 miner is correct on every draw, alone, with no vote needed
    * a v6 miner with altered rows or a canned answer is caught, also alone
    * a miner that claims v6 in /health but proves another image fails
    * miners on older images keep the fixed probe and the vote, unchanged
"""

import random
import threading

import pytest
from bittensor.sp_core import Keypair

from sentinel.attestation import MockSilicon, sha384
from sentinel.database import Credentials, MockDatabase, SqliteDatabase
from sentinel.enclave import Enclave
from sentinel.kbs import KeyBroker, ReleasePolicy
from sentinel.mcp import MCPServer
from sentinel.mcp.tools import PostgresQueryTool
from sentinel.serving import MinerHandler
from sentinel.serving.server import make_server
from sentinel.validating import MinerEvaluator, MinerTarget
from sentinel.validating.probes import SEED_PATH, GroundTruth, random_probe

V5 = sha384(b"image-v5")
V6 = sha384(b"image-v6")
RESOURCE = "customer-db"
SEED = SEED_PATH.read_text()


def _db(seed=SEED):
    return SqliteDatabase(Credentials(dsn="sqlite:///", resource=RESOURCE), seed_sql=seed)


def build_miner(measurement, database, claim=None):
    """A running miner on `measurement`; `claim` is what /health says it runs."""
    broker = KeyBroker(policy=ReleasePolicy(approved_measurement=measurement))
    broker.store_secret(RESOURCE, "sqlite:///")
    enclave = Enclave(MockSilicon(), launch_measurement=measurement)
    broker.trust_chip(enclave.chip_id, enclave.public_key_hex)
    enclave.unlock(broker, RESOURCE)
    mcp = MCPServer()
    mcp.register(PostgresQueryTool(database))
    hotkey = Keypair.create_from_uri(f"//Miner{id(enclave)}")
    handler = MinerHandler(enclave, mcp, hotkey_ss58=hotkey.ss58_address)
    if claim:
        original = handler._health
        def lying():
            r = original()
            r.payload["launch_measurement"] = claim
            return r
        handler._health = lying
    server = make_server(handler, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, hotkey, f"http://127.0.0.1:{server.server_port}"


def run_round(evaluator, miners):
    targets = [MinerTarget(uid=i, hotkey_ss58=hk.ss58_address, base_url=url)
               for i, (_, hk, url) in enumerate(miners)]
    try:
        return {o.uid: o for o in evaluator.evaluate_round(targets)}
    finally:
        for server, _, _ in miners:
            server.shutdown()


@pytest.fixture
def evaluator():
    return MinerEvaluator(Keypair.create_from_uri("//Validator"), {V5, V6}, latency_ceiling_ms=60_000,
                          random_probe_measurements=[V6], rng=random.Random(7))


def test_every_probe_is_read_only_and_runs():
    import json
    truth, rng = GroundTruth(), random.Random(1)
    questions, answers = set(), set()
    for _ in range(300):
        p = random_probe(rng)
        assert p["sql"].lstrip().upper().startswith("SELECT")
        assert "params" in p and "'" not in p["sql"]  # bound, never interpolated
        questions.add(json.dumps(p, sort_keys=True))
        answers.add(truth.expected_hash(p))
    # Nothing to replay: the question almost never repeats, and the answers vary
    # widely (some differ only in a threshold above every row, so share one).
    assert len(questions) >= 295 and len(answers) > 180


def test_seed_is_what_the_generator_makes():
    import subprocess, sys, pathlib
    gen = pathlib.Path(SEED_PATH).parent / "gen_miner_seed.py"
    assert subprocess.run([sys.executable, str(gen)], capture_output=True, text=True, check=True).stdout == SEED


def test_honest_v6_miner_is_correct_alone(evaluator):
    for _ in range(5):
        out = run_round(evaluator, [build_miner(V6, _db())])[0]
        assert out.verified and out.ground_truth
        assert out.scores.correctness == 1.0 and out.correctness_gated and out.weight > 0


def test_v6_miner_with_altered_rows_is_caught_alone(evaluator):
    tampered = SEED.replace("'pro'", "'enterprise'")
    out = run_round(evaluator, [build_miner(V6, _db(tampered))])[0]
    assert out.verified and out.scores.correctness == 0.0 and out.weight == 0.0


def test_canned_answer_is_caught(evaluator):
    """A miner that keeps returning the same rows, whatever it is asked."""
    canned = MockDatabase(Credentials(dsn="x", resource=RESOURCE), columns=["id", "email", "plan"],
                          rows=[[1, "ada1@example.com", "pro"]])
    out = run_round(evaluator, [build_miner(V6, canned)])[0]
    assert out.scores.correctness == 0.0 and out.weight == 0.0


def test_claiming_v6_while_proving_v5_fails(evaluator):
    out = run_round(evaluator, [build_miner(V5, _db(), claim=V6)])[0]
    assert out.ground_truth and out.scores.correctness == 0.0 and out.weight == 0.0


def test_v5_miners_keep_the_fixed_probe_and_the_vote(evaluator):
    v5_seed = ("CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, plan TEXT);"
               "INSERT INTO customers VALUES (1,'ada@example.com','enterprise'),"
               "(2,'grace@example.com','pro'),(3,'alan@example.com','free');")
    outs = run_round(evaluator, [build_miner(V5, _db(v5_seed)) for _ in range(3)] + [build_miner(V6, _db())])
    for uid in (0, 1, 2):
        assert not outs[uid].ground_truth and outs[uid].scores.correctness == 1.0 and outs[uid].correctness_gated
    assert outs[3].ground_truth and outs[3].scores.correctness == 1.0
