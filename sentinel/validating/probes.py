"""
Random probes with a known answer, for miners that serve the v6 testnet dataset.

Until v6 every miner held three rows and every round asked the same question,
so the right answer never changed and could be remembered rather than computed.
Correctness was then decided by miners agreeing with each other, which needs
three verified miners before it means anything.

From v6 the dataset is 400 rows (scripts/miner-seed.sql) and the validator
draws a fresh query for every miner every round. Because the dataset is public
and identical everywhere, the validator runs the same query through the same
tool code the miner runs and knows the answer exactly. A miner is correct when
the response hash bound into its attestation equals that answer's hash. No
majority is needed, so it works with one miner as well as with a hundred.

Every query is read-only and uses bound parameters, never interpolation.
"""

from __future__ import annotations

import pathlib
import random
from typing import Any

from ..attestation import sha384
from ..database import Credentials, SqliteDatabase, canonical
from ..mcp import MCPServer
from ..mcp.tools.postgres import PostgresQueryTool

SEED_PATH = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "miner-seed.sql"
PROBE_TOOL = "postgres.query"

PLANS = ("free", "pro", "team", "enterprise")
REGIONS = ("us-east", "us-west", "eu-central", "eu-west", "ap-south", "ap-east")
ROWS = 400


def random_probe(rng: random.Random) -> dict[str, Any]:
    """One query, with its parameters drawn from `rng`."""
    kind = rng.randrange(5)
    if kind == 0:
        lo = rng.randint(1, ROWS - 40)
        return {"sql": "SELECT id, email, plan FROM customers WHERE id BETWEEN ? AND ? ORDER BY id",
                "params": [lo, lo + rng.randint(5, 40)]}
    if kind == 1:
        return {"sql": "SELECT plan, COUNT(*), SUM(seats) FROM customers WHERE region = ? AND seats >= ? "
                       "GROUP BY plan ORDER BY plan",
                "params": [rng.choice(REGIONS), rng.randint(1, 400)]}
    if kind == 2:
        return {"sql": "SELECT id, email, seats FROM customers WHERE plan = ? AND seats >= ? "
                       "ORDER BY seats DESC, id LIMIT ?",
                "params": [rng.choice(PLANS), rng.randint(1, 450), rng.randint(3, 25)]}
    if kind == 3:
        m = rng.randint(3, 17)
        return {"sql": "SELECT region, COUNT(*), MAX(seats) FROM customers WHERE id % ? = ? AND seats <= ? "
                       "GROUP BY region ORDER BY region",
                "params": [m, rng.randrange(m), rng.randint(50, 500)]}
    return {"sql": "SELECT COUNT(*), MIN(id), MAX(id), SUM(seats) FROM customers WHERE email LIKE ? AND id <= ?",
            "params": [f"%{rng.choice('abcdeghiklmnorst')}{rng.choice('aeinorst')}%", rng.randint(100, ROWS)]}


class GroundTruth:
    """Answers a probe the way an honest v6 miner does, from the same dataset and code."""

    def __init__(self, seed_path: pathlib.Path = SEED_PATH) -> None:
        self.mcp = MCPServer()
        db = SqliteDatabase(Credentials(dsn="sqlite:///", resource="customer-db"),
                            seed_sql=seed_path.read_text())
        self.mcp.register(PostgresQueryTool(db))

    def expected_hash(self, arguments: dict[str, Any]) -> str:
        """The response hash an honest miner binds into its attestation."""
        return sha384(canonical(self.mcp.call_tool(PROBE_TOOL, arguments)))
