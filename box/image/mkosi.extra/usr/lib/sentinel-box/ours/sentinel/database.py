"""
Database access for in-enclave tools.

The enclave never holds a connection string at rest, it receives one from the
Key Broker Service only after proving what code it is running (see `kbs.py`).
This module is what it does with that credential once released.

`Database` is the seam. `MockDatabase` backs tests, CI and the demo with a fixed
in-memory dataset; `PostgresDatabase` is the real client. Both satisfy the same
protocol, so the tool layer above them cannot tell the difference.

MOCK, NOT AN INTEGRATION TEST. `MockDatabase` proves the *flow*, credential
release, query execution, result binding, not that a real server returns the
right rows. Point `PostgresDatabase` at a live instance for that.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol, Sequence

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Credentials:
    """A released secret. Never logged, never persisted outside the enclave."""

    dsn: str
    resource: str

    def __repr__(self) -> str:  # keep secrets out of tracebacks and logs
        return f"Credentials(resource={self.resource!r}, dsn=<redacted>)"


@dataclass
class QueryResult:
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return len(self.rows)

    def to_dict(self) -> dict[str, Any]:
        return {"columns": self.columns, "rows": self.rows, "row_count": self.row_count}


def canonical(payload: Any) -> bytes:
    """Stable byte encoding, so the same result always hashes the same.

    Key order and separators are pinned: a hash bound into an attestation must
    not change because a dict happened to iterate differently.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


class QueryError(Exception):
    pass


class Database(Protocol):
    """The seam between the tool layer and whatever actually stores the data."""

    def query(self, sql: str, params: Sequence[Any] = ()) -> QueryResult: ...
    def close(self) -> None: ...


# --- Mock backend (tests / CI / demo) ----------------------------------------

class MockDatabase:
    """In-memory stand-in for a customer's Postgres.

    Holds one table's worth of canned rows and answers any SQL with them, which
    is enough to exercise credential release, execution and result binding
    end to end. It does not parse SQL and is not a substitute for integration
    testing against a real server.
    """

    def __init__(
        self,
        credentials: Credentials,
        columns: Sequence[str] | None = None,
        rows: Sequence[Sequence[Any]] | None = None,
    ) -> None:
        self.credentials = credentials
        self.closed = False
        self.queries: list[tuple[str, tuple[Any, ...]]] = []  # audit trail for tests
        self._columns = list(columns or ["id", "email", "plan"])
        self._rows = [list(r) for r in (rows or [
            [1, "ada@example.com", "enterprise"],
            [2, "grace@example.com", "pro"],
            [3, "alan@example.com", "free"],
        ])]

    def query(self, sql: str, params: Sequence[Any] = ()) -> QueryResult:
        if self.closed:
            raise QueryError("query on a closed database")
        if not sql or not sql.strip():
            raise QueryError("empty SQL")
        self.queries.append((sql, tuple(params)))
        return QueryResult(columns=list(self._columns), rows=[list(r) for r in self._rows])

    def close(self) -> None:
        self.closed = True


# --- SQLite backend (dev / CI with real SQL) ----------------------------------

def _read_only_authorizer(action: int, *_: Any) -> int:
    """Permit reads, refuse everything else, ATTACH and PRAGMA included.

    An allowlist rather than a denylist. Forgetting an entry costs a refused
    read that somebody reports; forgetting one in a denylist costs a silent
    write.
    """
    import sqlite3

    permitted = {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
        sqlite3.SQLITE_RECURSIVE,
    }
    return sqlite3.SQLITE_OK if action in permitted else sqlite3.SQLITE_DENY


class SqliteDatabase:
    """A real SQL engine with no server to run.

    Sits between `MockDatabase` and `PostgresDatabase`: unlike the mock it
    actually parses SQL, binds parameters and enforces types, so a malformed
    query fails here rather than surviving until production. Unlike Postgres it
    needs no service, so CI keeps running in milliseconds.

    Dialect differences remain: SQLite is not Postgres. Use
    `PostgresDatabase` (see `tests/test_postgres_integration.py`) for anything
    that depends on real dialect behaviour.
    """

    def __init__(
        self,
        credentials: Credentials,
        path: str = ":memory:",
        seed_sql: str | None = None,
        read_only: bool = True,
    ) -> None:
        import sqlite3
        import threading

        self.credentials = credentials
        self.closed = False
        try:
            # The miner serves on a threading HTTP server, so queries arrive on
            # whichever thread took the request, never the one that opened the
            # connection. SQLite's default refuses that outright, which makes
            # every challenge fail; the lock below is what makes lifting the
            # check safe rather than merely quiet.
            self._conn = sqlite3.connect(path, check_same_thread=False)
        except Exception as exc:
            raise QueryError(f"could not open {credentials.resource}: {exc}") from exc
        self._lock = threading.Lock()
        self._conn.row_factory = sqlite3.Row
        if seed_sql:
            try:
                self._conn.executescript(seed_sql)
            except Exception as exc:
                raise QueryError(f"seed failed: {exc}") from exc
        # After seeding, never before: the seed is the one legitimate write.
        #
        # Enforced by the engine rather than by inspecting SQL. Filtering the
        # first keyword is a denylist and denylists leak: REPLACE INTO,
        # EXPLAIN ANALYZE INSERT, WITH x AS (INSERT ...) SELECT and
        # SELECT ... INTO all begin with a word that is not on the list.
        #
        # Not `PRAGMA query_only`, which was tried and is not a boundary: the
        # caller can turn it off with `PRAGMA query_only = OFF`, and it does not
        # stop ATTACH creating a file. Both are in the tests. SQLite consults
        # the authorizer while compiling every statement, and no SQL disables it.
        if read_only:
            self._conn.set_authorizer(_read_only_authorizer)

    def query(self, sql: str, params: Sequence[Any] = ()) -> QueryResult:
        if self.closed:
            raise QueryError("query on a closed database")
        try:
            # Held across the fetch, not just the execute: the cursor draws from
            # the connection as it is read, so releasing early would let a
            # concurrent query interleave and scramble both result sets.
            with self._lock:
                cur = self._conn.execute(sql, tuple(params))
                if cur.description is None:  # non-SELECT
                    return QueryResult(columns=[], rows=[])
                columns = [d[0] for d in cur.description]
                rows = [list(r) for r in cur.fetchall()]
        except QueryError:
            raise
        except Exception as exc:
            raise QueryError(f"query failed: {exc}") from exc
        return QueryResult(columns=columns, rows=rows)

    def close(self) -> None:
        if not self.closed:
            with self._lock:
                self._conn.close()
            self.closed = True


# --- Real backend -------------------------------------------------------------

#: A connection can die without a word: the other side stops answering and no
#: reset ever comes. By default that is noticed after 15 minutes to 2 hours,
#: with every query waiting behind it; these notice it within about a minute.
#: A slow query is not affected, the server still answers at this level.
TCP_LIVENESS = {
    "keepalives_idle": 30,
    "keepalives_interval": 10,
    "keepalives_count": 3,
    "tcp_user_timeout": 30_000,  # milliseconds, Linux only
}

#: After a failed reconnect, queries are refused at once for this long, instead
#: of each one waiting its turn for a server that is down.
RECONNECT_PAUSE_SECONDS = 5.0


class PostgresDatabase:
    """Real Postgres client, constructed from KBS-released credentials.

    A lost connection is opened again by the next query. The credential stays in
    the enclave's memory, so this needs no restart and no new release. The same
    holds at startup: with the database down this still constructs, so whatever
    else the enclave serves is not held up by it.

    `psycopg` is imported lazily so that tests, CI and the demo never require a
    database driver to be installed.
    """

    def __init__(
        self,
        credentials: Credentials,
        connect_timeout: int = 10,
        read_only: bool = True,
    ) -> None:
        try:
            import psycopg  # noqa: F401
        except ModuleNotFoundError as exc:  # pragma: no cover - env dependent
            raise QueryError(
                "PostgresDatabase needs the 'psycopg' package "
                "(pip install 'psycopg[binary]')"
            ) from exc

        import threading

        self.credentials = credentials
        self.closed = False
        self._connect_timeout = connect_timeout
        self._read_only = read_only
        self._reconnect_after = 0.0
        # One connection, shared by the server's request threads. Each query
        # runs in its own transaction, ended before the lock is released, so
        # one caller's rollback never lands in another caller's transaction.
        self._lock = threading.Lock()
        self._conn = None
        try:
            self._reconnect()
        except QueryError:  # logged there; the next query tries again
            pass

    def _connect(self):
        """Open the connection. Also used to reopen it, so a reopened
        connection is never less restricted than the first one."""
        import psycopg

        try:
            conn = psycopg.connect(
                self.credentials.dsn, connect_timeout=self._connect_timeout, **TCP_LIVENESS
            )
        except Exception as exc:
            raise QueryError(f"could not connect to {self.credentials.resource}: {exc}") from exc
        # The engine refuses writes, not a keyword filter. See the note in
        # SqliteDatabase: filtering the first keyword is a denylist and leaks.
        #
        # Belt and braces, not a substitute for the credential itself being a
        # role with SELECT and nothing else. This stops the connection writing;
        # a restricted role stops it reaching tables it has no business in.
        # On the connection, not `SET SESSION CHARACTERISTICS`: that is a
        # session variable and the caller can set it back.
        #
        # Still not the whole answer for Postgres. The boundary that matters is
        # the credential being a role with SELECT on approved views and nothing
        # else, so data out of scope is unreachable rather than merely
        # unrequested. This stops the connection writing; the role stops it
        # reading what it should never see.
        if self._read_only:
            try:
                conn.read_only = True
            except Exception as exc:
                conn.close()
                raise QueryError(f"could not open a read-only session: {exc}") from exc
        return conn

    def _dead(self) -> bool:
        return self._conn is None or self._conn.closed

    def _reconnect(self) -> None:
        """Open a connection where there is none. Call with the lock held.

        The caller is told only that there is no connection. The driver's
        message names the database's host and user, which are not theirs to see.
        """
        resource = self.credentials.resource
        message = f"no connection to {resource} right now, try again in a few seconds"
        if time.monotonic() < self._reconnect_after:
            raise QueryError(message)
        first = self._conn is None
        try:
            self._conn = self._connect()
        except QueryError as exc:
            self._reconnect_after = time.monotonic() + RECONNECT_PAUSE_SECONDS
            logger.warning("no connection to %s: %s", resource, type(exc.__cause__).__name__)
            raise QueryError(message) from None
        logger.info("%s to %s", "connected" if first else "reconnected", resource)

    def query(self, sql: str, params: Sequence[Any] = ()) -> QueryResult:
        with self._lock:
            if self.closed:
                raise QueryError("query on a closed database")
            if self._dead():
                self._reconnect()
            try:
                return self._run(sql, params)
            except QueryError:
                # Ask once more if the connection died under the query: nobody
                # got an answer, and a read-only query changed nothing.
                if not (self._dead() and self._read_only):
                    raise
            self._reconnect()
            return self._run(sql, params)

    def _run(self, sql: str, params: Sequence[Any]) -> QueryResult:
        try:
            with self._conn.cursor() as cur:
                cur.execute(sql, tuple(params) or None)
                if cur.description is None:  # non-SELECT
                    return QueryResult(columns=[], rows=[])
                columns = [d[0] for d in cur.description]
                rows = [list(r) for r in cur.fetchall()]
                return QueryResult(columns=columns, rows=rows)
        except Exception as exc:
            raise QueryError(f"query failed: {exc}") from exc
        finally:
            # End the transaction every time. Left open, a failed query
            # aborts it and every later query is refused until restart,
            # and a successful one holds a snapshot on the customer's
            # database indefinitely. Nothing is ever written, so there is
            # nothing to commit. The session stays read-only: that is a
            # connection setting, applied again to each new transaction.
            try:
                self._conn.rollback()
            except Exception:  # noqa: BLE001 - a dead connection is reopened by the next query
                pass

    def close(self) -> None:
        with self._lock:
            if not self.closed:
                self.closed = True
                if self._conn is not None:
                    self._conn.close()
