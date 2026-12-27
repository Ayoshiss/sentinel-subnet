"""
A lost database connection is opened again by the next query, and a database
that is down does not stop the enclave from starting.

Found when a machine changed address: that cut its one connection, and every
query failed with "the connection is closed" until a restart.

A stand-in for psycopg, so this runs in CI without a database. The same drop
against a real server is in test_postgres_integration.py.
"""

import sys
import threading
import types

import pytest

from sentinel import database
from sentinel.database import Credentials, PostgresDatabase, QueryError

DSN = "postgresql://reader:hunter2@db.customer.example:5432/app"


class Server:
    """Hands out connections, like psycopg.connect. `up = False` refuses them."""

    def __init__(self):
        self.up = True
        self.attempts = 0
        self.connections = []

    def connect(self, dsn, **options):
        self.attempts += 1
        if not self.up:
            raise OSError('connection to "db.customer.example" failed for user "reader"')
        self.connections.append(Connection(options))
        return self.connections[-1]


class Connection:
    def __init__(self, options):
        self.options = options
        self.closed = False
        self.read_only = False
        self.dies_on_next_query = False
        self.ran = []

    def cursor(self):
        return Cursor(self)

    def rollback(self):
        if self.closed:
            raise OSError("the connection is closed")

    def close(self):
        self.closed = True


class Cursor:
    description = [("one",)]

    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if self.conn.closed:
            raise OSError("the connection is closed")
        self.conn.ran.append(sql)
        if self.conn.dies_on_next_query or sql == "kill me":
            self.conn.closed = True
            raise OSError("server closed the connection unexpectedly")
        if sql == "bad":
            raise ValueError("no such table")

    def fetchall(self):
        return [(1,)]


@pytest.fixture
def server(monkeypatch):
    server = Server()
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=server.connect))
    return server


@pytest.fixture
def db(server):
    return PostgresDatabase(Credentials(dsn=DSN, resource="demo"))


def test_a_connection_lost_between_queries_is_reopened(server, db):
    server.connections[0].closed = True
    assert db.query("SELECT 1").rows == [[1]]
    assert server.attempts == 2


def test_a_connection_lost_during_a_query_is_reopened_and_the_query_asked_again(server, db):
    server.connections[0].dies_on_next_query = True
    assert db.query("SELECT 1").rows == [[1]]
    assert [c.ran for c in server.connections] == [["SELECT 1"], ["SELECT 1"]]


def test_a_reopened_connection_is_as_restricted_as_the_first(server, db):
    server.connections[0].closed = True
    db.query("SELECT 1")
    first, second = server.connections
    assert first.read_only is second.read_only is True
    assert first.options == second.options
    assert second.options["tcp_user_timeout"] == 30_000


def test_an_ordinary_error_is_neither_retried_nor_a_reason_to_reconnect(server, db):
    with pytest.raises(QueryError, match="query failed: no such table"):
        db.query("bad")
    assert server.attempts == 1
    assert server.connections[0].ran == ["bad"]


def test_a_query_that_kills_every_connection_runs_twice_at_most(server, db):
    with pytest.raises(QueryError, match="closed the connection"):
        db.query("kill me")
    assert server.attempts == 2
    assert db.query("SELECT 1").rows == [[1]]  # and it does not take the tool down with it


def test_a_query_that_may_write_is_never_sent_twice(server):
    db = PostgresDatabase(Credentials(dsn=DSN, resource="demo"), read_only=False)
    server.connections[0].dies_on_next_query = True
    with pytest.raises(QueryError, match="closed the connection"):
        db.query("INSERT INTO t VALUES (1)")
    assert server.attempts == 1
    assert db.query("SELECT 1").rows == [[1]]


def test_a_server_that_is_down_is_not_asked_by_every_query(server, db, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(database.time, "monotonic", lambda: now[0])
    server.connections[0].closed = True
    server.up = False
    for _ in range(3):
        with pytest.raises(QueryError, match="no connection to demo right now"):
            db.query("SELECT 1")
    assert server.attempts == 2  # the first connection, then one try for all three

    server.up = True
    now[0] += database.RECONNECT_PAUSE_SECONDS
    assert db.query("SELECT 1").rows == [[1]]


def test_it_starts_while_the_database_is_down_and_connects_later(server, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(database.time, "monotonic", lambda: now[0])
    server.up = False
    db = PostgresDatabase(Credentials(dsn=DSN, resource="demo"))
    with pytest.raises(QueryError, match="no connection to demo right now"):
        db.query("SELECT 1")
    server.up = True
    now[0] += database.RECONNECT_PAUSE_SECONDS
    assert db.query("SELECT 1").rows == [[1]]
    assert server.connections[0].read_only is True


def test_a_database_that_never_came_up_can_still_be_closed(server):
    server.up = False
    db = PostgresDatabase(Credentials(dsn=DSN, resource="demo"))
    db.close()
    with pytest.raises(QueryError, match="closed database"):
        db.query("SELECT 1")


def test_a_connection_that_cannot_be_made_read_only_is_never_used(server, monkeypatch):
    def refuse(self, value):
        raise OSError("no")

    monkeypatch.setattr(Connection, "read_only", property(lambda self: False, refuse), raising=False)
    monkeypatch.setattr(Connection, "__init__", lambda self, options: self.__dict__.update(closed=False, ran=[]))
    db = PostgresDatabase(Credentials(dsn=DSN, resource="demo"))
    with pytest.raises(QueryError, match="no connection to demo"):
        db.query("SELECT 1")
    assert server.connections[0].closed and server.connections[0].ran == []


def test_the_caller_is_not_told_where_the_database_is(server, db, caplog):
    server.connections[0].closed = True
    server.up = False
    with pytest.raises(QueryError) as caught:
        db.query("SELECT 1")
    for text in (str(caught.value), caplog.text):
        for secret in ("db.customer.example", "reader", "hunter2"):
            assert secret not in text
    assert caught.value.__suppress_context__  # nor does a traceback say it


def test_a_closed_database_is_not_reopened(server, db):
    db.close()
    with pytest.raises(QueryError, match="closed database"):
        db.query("SELECT 1")
    assert server.attempts == 1


def test_many_callers_share_one_reopened_connection(server, db):
    server.connections[0].closed = True
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(db.query("SELECT 1").rows)) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert answers == [[[1]]] * 20
    assert server.attempts == 2
