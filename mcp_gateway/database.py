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

"""
Database configuration and session management
"""

import json
import socket
import sqlite3
import ssl
import time
from typing import Any, Optional
from uuid import uuid4

from sqlalchemy import URL, Engine, create_engine, event, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import QueuePool

from .config import settings
from .json_safe import json_safe, text_safe

# As long as SQLite waits for the lock of a file by default.
_MEMORY_LOCK_TIMEOUT_SECONDS = 5


def _with_utf8mb4(url: str) -> str:
    """Append charset=utf8mb4 without breaking an existing query string."""
    charset_param = "charset=utf8mb4"
    if "?" not in url:
        return f"{url}?{charset_param}"
    return url if charset_param in url else f"{url}&{charset_param}"


def _tls_context(ssl_mode: str, ca_file: Optional[str]) -> ssl.SSLContext:
    """The TLS settings of REQUIRED, VERIFY_CA or VERIFY_IDENTITY."""
    context = ssl.create_default_context(cafile=ca_file)
    if ssl_mode == "REQUIRED":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif ssl_mode == "VERIFY_CA":
        context.check_hostname = False
    return context


def _mysql_tls_args(ssl_mode: str, ca_file: Optional[str]) -> dict:
    """PyMySQL connect arguments for a DATABASE_SSL_MODE."""
    if ssl_mode == "DISABLED":
        return {"ssl_disabled": True}
    if ssl_mode == "PREFERRED":
        return {}
    return {"ssl": _tls_context(ssl_mode, ca_file)}


def _postgresql_tls_args(ssl_mode: str, ca_file: Optional[str]) -> dict:
    """pg8000 connect arguments for a DATABASE_SSL_MODE."""
    if ssl_mode == "DISABLED":
        return {"ssl_context": False}
    if ssl_mode == "PREFERRED":
        # pg8000 then uses TLS if the server offers it, and plain text otherwise.
        return {"ssl_context": None}
    return {"ssl_context": _tls_context(ssl_mode, ca_file)}


def _postgresql_url(url: URL) -> URL:
    """``url`` with the gateway's PostgreSQL driver, pg8000.

    The better-known drivers, psycopg and psycopg2, are under the LGPL, which
    the ASF does not allow in a release.
    """
    if url.drivername == "postgresql":
        return url.set(drivername="postgresql+pg8000")
    if url.drivername != "postgresql+pg8000":
        raise ValueError(
            "DATABASE_URL must start with postgresql:// or postgresql+pg8000://, "
            f"not {url.drivername}://"
        )
    return url


def _storable(value: Any) -> Any:
    """``value`` without the characters that PostgreSQL text cannot hold.

    They are NUL and lone surrogates. Callers can send both, for example in a
    tool name; each becomes U+FFFD, the replacement character. ``value`` can be
    a statement's parameters, or the parameters of many.
    """
    if isinstance(value, (list, tuple)):
        return type(value)(map(_storable, value))
    if not isinstance(value, str):
        return value
    return text_safe(value.replace("\0", "\ufffd"))


def _to_json(value: Any) -> str:
    """The text of a JSON column, which the API must be able to send again."""
    return json.dumps(json_safe(value), allow_nan=False)


def _store_any_text(_conn, _cursor, statement, parameters, *_):
    """Make every text parameter one that PostgreSQL accepts."""
    return statement, _storable(parameters)


def _send_without_delay(dbapi_connection, _record) -> None:
    """Turn off Nagle's algorithm, which pg8000 leaves on.

    pg8000 sends a long statement in more than one piece, and the last piece
    would then wait about 40 ms for the server to acknowledge the others.
    """
    connection = dbapi_connection._usock  # pylint: disable=protected-access
    if connection.family in (socket.AF_INET, socket.AF_INET6):
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _handle_pg8000_error(context) -> Optional[Exception]:
    """Keep broken connections out of the pool, and name constraint errors.

    When pg8000 itself fails during a statement, it leaves the server's replies
    unread, and the connection's next statements would read them as their own.
    Only an error that the server reported leaves the connection usable.

    pg8000 raises IntegrityError for a duplicate only; the other constraints'
    errors become one here, as they are with MySQL.
    """
    error = context.original_exception
    details = error.args[0] if error.args else None
    sqlstate = details.get("C", "") if isinstance(details, dict) else ""
    if not sqlstate and not context.is_disconnect:
        context.is_disconnect = True
        context.invalidate_pool_on_disconnect = False
    if sqlstate.startswith("23") and not isinstance(
        context.sqlalchemy_exception, IntegrityError
    ):
        return IntegrityError(context.statement, context.parameters, error)
    return None


def _wait_for_locks(execute, statement, parameters) -> bool:
    """Execute a statement once the other sessions release their locks.

    With a shared cache, SQLite fails at once instead of waiting as it does for a file.
    """
    deadline = time.monotonic() + _MEMORY_LOCK_TIMEOUT_SECONDS
    while True:
        try:
            execute(statement, parameters)
            return True
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(0.01)


def _create_memory_engine(url: URL, options: dict[str, Any]) -> Engine:
    """An engine for a SQLite database in memory, which its connections share.

    An unnamed one belongs to a single connection, so that sessions in different
    threads would each have an empty database, or share one transaction.
    """
    # SQLite's "memdb" databases would make a new connection wait for a writer, even to
    # run the health check.
    url = url.set(database=f"file:/gateway-{uuid4().hex}").update_query_dict(
        {"mode": "memory", "cache": "shared", "uri": "true"}
    )
    database = create_engine(url, poolclass=QueuePool, **options)

    @event.listens_for(database, "do_execute")
    def _execute(cursor, statement, parameters, _context):
        return _wait_for_locks(cursor.execute, statement, parameters)

    @event.listens_for(database, "do_executemany")
    def _executemany(cursor, statement, parameters, _context):
        return _wait_for_locks(cursor.executemany, statement, parameters)

    # The database lasts until its last connection closes, and the pool may close its own.
    arguments, keywords = database.dialect.create_connect_args(database.url)
    keeper = sqlite3.connect(*arguments, **{**keywords, "check_same_thread": False})
    event.listen(database, "engine_disposed", lambda _engine: keeper.close())
    return database


def create_database_engine(database_url: str) -> Engine:
    """An engine for a DATABASE_URL, with the pool and TLS settings it needs."""
    url = make_url(database_url)
    backend = url.get_backend_name()
    # SQLAlchemy's query logging stays off.
    options = {"pool_pre_ping": True, "echo": False, "json_serializer": _to_json}
    if backend == "sqlite":
        options["connect_args"] = {"check_same_thread": False}
        if url.database in (None, "", ":memory:"):
            return _create_memory_engine(url, options)
        return create_engine(url, **options)

    options.update(
        {
            "pool_size": settings.DATABASE_POOL_SIZE,
            "max_overflow": settings.DATABASE_MAX_OVERFLOW,
            # MySQL closes idle connections after wait_timeout, 8 hours by default.
            "pool_recycle": 3600,
            "pool_timeout": 30,
        }
    )
    tls = (settings.DATABASE_SSL_MODE, settings.DATABASE_SSL_CA)
    if backend in ("mysql", "mariadb"):
        return create_engine(
            _with_utf8mb4(database_url),
            connect_args={"charset": "utf8mb4", **_mysql_tls_args(*tls)},
            **options,
        )
    if backend == "postgresql":
        postgresql = create_engine(
            _postgresql_url(url),
            connect_args=_postgresql_tls_args(*tls),
            **options,
        )
        event.listen(postgresql, "connect", _send_without_delay)
        event.listen(postgresql, "before_cursor_execute", _store_any_text, retval=True)
        event.listen(postgresql, "handle_error", _handle_pg8000_error, retval=True)
        return postgresql
    raise ValueError(
        f"DATABASE_URL must name a SQLite, MySQL or PostgreSQL database, not {backend}"
    )


engine = create_database_engine(settings.DATABASE_URL)

# Create session factory
# expire_on_commit=False keeps loaded attributes available after commit
# so fire-and-forget background tasks can safely read scalar values.
SessionLocal = sessionmaker(  # pylint: disable=invalid-name
    autocommit=False, autoflush=False, expire_on_commit=False, bind=engine
)

# MySQL and MariaDB tables hold any Unicode text. SQLAlchemy reads the mysql_
# options for a mysql:// URL and the mariadb_ options for a mariadb:// URL; other
# databases ignore both.
MYSQL_TABLE_OPTIONS = {
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_unicode_ci",
    "mariadb_charset": "utf8mb4",
    "mariadb_collate": "utf8mb4_unicode_ci",
}


class Base(DeclarativeBase):  # pylint: disable=too-few-public-methods
    """Base class of the gateway's models.

    A model with table arguments of its own ends them with MYSQL_TABLE_OPTIONS.
    """

    __table_args__ = MYSQL_TABLE_OPTIONS


def get_db():
    """Dependency to get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
