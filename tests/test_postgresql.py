# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Tests for what the gateway does differently on PostgreSQL.

The ones that need a server run when MCP_GATEWAY_TEST_DATABASE_URL names one.
"""

import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from mcp_gateway import database
from mcp_gateway.audit import AuditLogger
from mcp_gateway.database import (
    Base,
    _postgresql_tls_args,
    create_database_engine,
    create_tables,
)
from mcp_gateway.models import AuditLog, OAuthToken, User

from .conftest import TEST_DATABASE_URL

needs_server = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="needs MCP_GATEWAY_TEST_DATABASE_URL"
)
# Not a character: half of one, as JSON can spell it ("\ud800").
LONE_SURROGATE = "\ud800"


@pytest.mark.parametrize("scheme", ["postgresql", "postgresql+pg8000"])
def test_a_postgresql_url_uses_the_bundled_driver(scheme):
    engine = create_database_engine(f"{scheme}://user:pw@host/db")

    assert engine.dialect.driver == "pg8000"
    assert engine.url.password == "pw"


@pytest.mark.parametrize("scheme", ["postgresql+psycopg2", "postgresql+asyncpg"])
def test_another_postgresql_driver_is_refused_by_name(scheme):
    with pytest.raises(ValueError, match="postgresql://") as error:
        create_database_engine(f"{scheme}://user:pw@host/db")

    assert "pw" not in str(error.value)


def test_another_database_is_refused_by_name():
    with pytest.raises(ValueError, match="not oracle"):
        create_database_engine("oracle://user:pw@host/db")


@pytest.mark.parametrize(
    "url, backend",
    [
        ("postgresql://user:pw@mysql.example.com/mysql", "postgresql"),
        ("mysql+pymysql://user:pw@host/sqlite", "mysql"),
        ("mariadb+pymysql://user:pw@host/db", "mariadb"),
    ],
)
def test_the_database_is_told_from_the_scheme_alone(url, backend):
    assert create_database_engine(url).dialect.name == backend


def test_tls_follows_the_mode():
    assert _postgresql_tls_args("DISABLED", None) == {"ssl_context": False}
    assert _postgresql_tls_args("PREFERRED", None) == {"ssl_context": None}
    checks = {
        mode: (context.verify_mode, context.check_hostname)
        for mode in ("REQUIRED", "VERIFY_CA", "VERIFY_IDENTITY")
        for context in _postgresql_tls_args(mode, None).values()
    }
    assert checks == {
        "REQUIRED": (ssl.CERT_NONE, False),
        "VERIFY_CA": (ssl.CERT_REQUIRED, False),
        "VERIFY_IDENTITY": (ssl.CERT_REQUIRED, True),
    }


@needs_server
@pytest.mark.parametrize("character", ["\0", LONE_SURROGATE])
async def test_a_call_with_text_postgresql_cannot_hold_is_still_audited(
    client, db_session, admin_user, as_user, character
):
    """A caller must not be able to keep a call out of the audit log, or break it."""
    await AuditLogger.log_tool_call(
        db_session,
        admin_user,
        "trino",
        f"query{character}",
        "tools/call",
        request_params={
            "sql": [{f"a{character}": f"select{character}"}, float("inf")],
            "café": "\N{BEER MUG}",
            "a\ufffd": 1,
            "a\ud800": 2,
        },
    )

    db_session.expire_all()
    row = db_session.query(AuditLog).one()
    assert row.tool_name == "query�"
    assert row.request_params["café"] == "\N{BEER MUG}"

    assert row.request_params["a\ufffd"] == 1
    assert row.request_params["a\ufffd (2)"] == 2

    as_user(admin_user)
    logs = client.get("/api/v1/audit/logs")
    detail = client.get(f"/api/v1/audit/logs/{row.id}")
    assert (logs.status_code, detail.status_code) == (200, 200)
    assert logs.json()["total"] == 1
    assert detail.json()["request_params"]["sql"][1] == "Infinity"


@needs_server
def test_a_statement_the_driver_fails_to_send_does_not_affect_the_next(db_engine):
    """pg8000 would otherwise give the next statements each other's replies."""
    engine = create_database_engine(TEST_DATABASE_URL)
    with patch.object(database, "_storable", lambda value: value):
        with pytest.raises(UnicodeEncodeError):
            with engine.connect() as connection:
                connection.execute(text("SELECT :a"), {"a": LONE_SURROGATE})

    for number in range(5):
        with engine.connect() as connection:
            answer = connection.execute(text("SELECT :a"), {"a": str(number)})
            assert answer.scalar() == str(number)
    engine.dispose()


@needs_server
def test_an_error_from_the_server_keeps_the_connection(db_engine):
    engine = create_database_engine(TEST_DATABASE_URL)
    with engine.connect() as connection:
        backend = connection.execute(text("SELECT pg_backend_pid()")).scalar()
        connection.rollback()
        with pytest.raises(DBAPIError):
            connection.execute(text("SELECT 1/0"))
    with engine.connect() as connection:
        assert connection.execute(text("SELECT pg_backend_pid()")).scalar() == backend
    engine.dispose()


@needs_server
@pytest.mark.parametrize(
    "row",
    [
        User(username="testuser", email="other@example.com"),
        User(username="nameless", email=None),
        OAuthToken(user_id=999, service="trino", access_token_encrypted="x"),
    ],
    ids=["duplicate", "missing", "no parent"],
)
def test_every_broken_constraint_is_an_integrity_error(db_session, regular_user, row):
    db_session.add(row)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    assert db_session.query(User).one().id == regular_user.id


@needs_server
def test_a_time_with_a_zone_is_compared_as_utc(client, db_session, admin_user, as_user):
    """Whatever time zone the PostgreSQL server is set to."""
    noon = datetime(2026, 1, 1, 12)
    db_session.add(
        AuditLog(
            user_id=admin_user.id,
            username=admin_user.username,
            service="trino",
            tool_name="query",
            method="tools/call",
            status="success",
            created_at=noon,
        )
    )
    db_session.commit()
    as_user(admin_user)
    minute = timedelta(minutes=1)
    tokyo = timezone(timedelta(hours=9))
    for zone in (timezone.utc, tokyo):
        at = noon.replace(tzinfo=timezone.utc).astimezone(zone)
        found = [
            client.get(
                "/api/v1/audit/logs", params={"start_date": start.isoformat()}
            ).json()["total"]
            for start in (at - minute, at + minute)
        ]
        assert found == [1, 0], zone


@needs_server
def test_replicas_that_start_together_all_start(db_engine):
    Base.metadata.drop_all(bind=db_engine)
    replicas = [create_database_engine(TEST_DATABASE_URL) for _ in range(6)]

    with ThreadPoolExecutor(len(replicas)) as pool:
        list(pool.map(create_tables, replicas))

    with db_engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM users")).scalar() == 0
    for replica in replicas:
        replica.dispose()


def _default_to_repeatable_read(dbapi_connection, _record):
    cursor = dbapi_connection.cursor()
    cursor.execute("SET default_transaction_isolation = 'repeatable read'")
    cursor.close()
    dbapi_connection.commit()


@needs_server
def test_a_replica_sees_the_tables_that_another_made_while_it_waited(db_engine):
    """Also in a database where a transaction keeps the view it starts with."""
    Base.metadata.drop_all(bind=db_engine)
    waiting = text("SELECT count(*) FROM pg_locks WHERE NOT granted")
    first, second = (create_database_engine(TEST_DATABASE_URL) for _ in range(2))
    # For this replica's connections only, so that the database keeps its setting.
    event.listen(second, "connect", _default_to_repeatable_read)
    try:
        with ThreadPoolExecutor(1) as pool, first.begin() as connection:
            connection.execute(
                text("SELECT pg_advisory_xact_lock(:lock)"),
                # pylint: disable-next=protected-access
                {"lock": database._CREATE_TABLES_LOCK},
            )
            replica = pool.submit(create_tables, second)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                with db_engine.connect() as observer:
                    if observer.execute(waiting).scalar():
                        break
            Base.metadata.create_all(bind=connection)
            connection.commit()
            replica.result(timeout=10)
    finally:
        first.dispose()
        second.dispose()


@needs_server
def test_a_long_statement_is_sent_without_delay(db_engine):
    """Nagle's algorithm would add 40 ms to each call with long arguments."""
    with db_engine.connect() as connection:
        # pylint: disable-next=protected-access
        sock = connection.connection.dbapi_connection._usock
        assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)


@needs_server
def test_a_connection_the_server_closed_is_replaced(db_engine):
    """As after the database restarts or fails over."""
    engine = create_database_engine(TEST_DATABASE_URL)
    with engine.connect() as connection:
        backend = connection.execute(text("SELECT pg_backend_pid()")).scalar()
    with db_engine.connect() as connection:
        connection.execute(text("SELECT pg_terminate_backend(:p)"), {"p": backend})

    with engine.connect() as connection:
        assert connection.execute(text("SELECT 1")).scalar() == 1
    engine.dispose()
