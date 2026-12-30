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

"""Manage the database schema without starting the gateway server."""

import logging
import re
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import JSON, Index, Table, Text, inspect, text
from sqlalchemy.dialects.mysql import LONGTEXT, MEDIUMTEXT
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.schema import Constraint, UniqueConstraint

from . import models
from .database import engine
from .migrations import VERSION_TABLE
from .migrations.versions import v010_baseline

logger = logging.getLogger(__name__)
_RUN_MIGRATIONS = "python -m mcp_gateway.migrate"
# The migration lock: a name in MySQL and MariaDB, a number in PostgreSQL. Any fixed
# number does.
_LOCK_NAME = "gravitino_mcp_gateway_schema"
_POSTGRESQL_LOCK = 4703913276504197
_LOCK_TIMEOUT_SECONDS = 120
_LOCK_POLL_SECONDS = 0.2
_MYSQL_DIALECTS = ("mysql", "mariadb")
_FIX_DIFFERENCES = (
    "Nothing was changed. Fix the differences listed here, or point DATABASE_URL at "
    "the right database, then run the migration again."
)
_PROCESS_LOCK = threading.Lock()
# What can hold the word CHECK in SQLite's DDL without being a constraint.
_SQLITE_QUOTED = re.compile(
    r"""'(?:[^']|'')*'|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\[[^]]*\]|--[^\n]*|/\*.*?\*/""",
    re.DOTALL,
)


class MigrationError(RuntimeError):
    """The gateway could not establish a usable schema revision."""


def alembic_config() -> Config:
    """Find the revisions in both an installed package and a source checkout."""
    return Config(str(Path(__file__).with_name("migrations") / "alembic.ini"))


def _value(value) -> str:
    """A column's type, nullability or default, as SQL has it."""
    if isinstance(value, bool):
        return "NULL" if value else "NOT NULL"
    return str(getattr(value, "arg", value))


def _describe(difference) -> str:
    """Name an Alembic autogenerate difference, such as "remove_column users x"."""
    if isinstance(difference, list):
        # A column's differences come as a list of tuples about that one column.
        return "; ".join(map(_describe, difference))
    kind, *args = difference
    if kind.startswith("modify_"):
        _schema, table, column, _existing, actual, expected = args
        return f"{kind} {table} {column} from {_value(actual)} to {_value(expected)}"
    names = []
    for arg in args:
        if isinstance(arg, (Constraint, Index)):
            # Many constraints have no name, so say what they cover.
            columns = ", ".join(column.name for column in arg.columns)
            names += [arg.table.name, arg.name, f"({columns})"]
        else:
            names.append(arg if isinstance(arg, str) else getattr(arg, "name", None))
    return " ".join([kind, *(n for n in names if isinstance(n, str))])


def _compare_type(_context, _column, _expected_column, actual, expected):
    """Accept a TEXT column that MySQL widened, and leave the rest to Alembic.

    CONVERT TO CHARACTER SET makes TEXT columns MEDIUMTEXT when the new character
    set needs more bytes. They hold everything that a TEXT column does.
    """
    if isinstance(expected, Text) and isinstance(actual, (MEDIUMTEXT, LONGTEXT)):
        return False
    return None


@contextmanager
def _without_autogenerate_logs() -> Iterator[None]:
    """Hide Alembic's "Detected removed index" for an index that is kept."""
    alembic_logger = logging.getLogger("alembic.autogenerate")
    level = alembic_logger.level
    alembic_logger.setLevel(logging.WARNING)
    try:
        yield
    finally:
        alembic_logger.setLevel(level)


def _is_extra_index(difference) -> bool:
    """Whether this is an index that an operator added, which changes no results."""
    return difference[0] == "remove_index" and not difference[1].unique


def _column_character_sets(
    connection: Connection, table: Table
) -> set[tuple[str, str]]:
    """The character sets and collations of a table's text columns in MySQL."""
    rows = connection.execute(
        text(
            "SELECT column_name, character_set_name, collation_name "
            "FROM information_schema.columns "
            "WHERE table_schema = DATABASE() AND table_name = :name "
            "AND character_set_name IS NOT NULL"
        ),
        {"name": table.name},
    )
    # MariaDB gives JSON columns a collation of its own.
    return {
        (charset, collation)
        for column, charset, collation in rows
        if not isinstance(table.columns[column].type, JSON)
    }


def _check_character_sets(connection: Connection) -> None:
    """Compare what Alembic does not: MySQL's character sets and collations."""
    dialect = connection.dialect.name
    if dialect not in _MYSQL_DIALECTS:
        return
    inspector = inspect(connection)
    fixes, defaults = [], []
    for name, table in v010_baseline.metadata.tables.items():
        options = inspector.get_table_options(name)
        actual = (
            options.get(f"{dialect}_default charset"),
            options.get(f"{dialect}_collate"),
        )
        charset = table.dialect_options[dialect]["charset"]
        collation = table.dialect_options[dialect]["collate"]
        expected = (charset, collation)
        # A column can have its own, which the table's do not show.
        columns = _column_character_sets(connection, table)
        if actual == expected and columns <= {expected}:
            continue
        # With a mariadb:// URL, 0.1.0 itself left them to the database's defaults.
        left_to_database = dialect == "mariadb" and columns <= {actual, expected}
        (defaults if left_to_database else fixes).append(
            f"ALTER TABLE {name} CONVERT TO CHARACTER SET {charset} COLLATE {collation}"
        )
    if fixes:
        raise MigrationError(
            "Unversioned gateway database differs from 0.1.0 in character sets or "
            f"collations. Changes that would match it: {'; '.join(fixes)}. "
            f"{_FIX_DIFFERENCES}"
        )
    if defaults:
        logger.warning(
            "Tables use the database's own character set or collation, and may not "
            "hold all Unicode text. To change them, stop the gateway and run: %s",
            "; ".join(defaults),
        )


def _sqlite_ddl_problems(connection: Connection, table: Table) -> list[str]:
    """Describe the constraints that only the text of SQLite's DDL shows reliably."""
    ddl = connection.execute(
        text("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = :name"),
        {"name": table.name},
    ).scalar_one()
    ddl = _SQLITE_QUOTED.sub(" ", ddl)
    problems = []
    if re.search(r"\bCHECK\s*\(", ddl, re.I):
        problems.append(f"{table.name} has a CHECK constraint")
    # REPLACE deletes the row that is there, and IGNORE drops the new one silently.
    policies = re.findall(r"\bON\s+CONFLICT\s+(?!ABORT\b)(\w+)", ddl, re.I)
    problems += [
        f"{table.name} has a constraint with ON CONFLICT {policy.upper()}"
        for policy in policies
    ]
    return problems


def _constraint_problems(connection: Connection, table: Table) -> list[str]:
    """Describe the CHECK constraints, and the JSON columns that hold any text.

    0.1.0 created no CHECK constraints, but MariaDB has no JSON type: it adds one to
    each JSON column by itself. Alembic takes LONGTEXT for JSON in both databases.
    """
    dialect = connection.dialect
    if dialect.name == "sqlite":
        return _sqlite_ddl_problems(connection, table)
    is_mariadb = dialect.name in _MYSQL_DIALECTS and dialect.is_mariadb
    inspector = inspect(connection)
    if is_mariadb:
        # SQLAlchemy leaves out those that belong to a column.
        checks = connection.execute(
            text(
                "SELECT check_clause FROM information_schema.check_constraints "
                "WHERE constraint_schema = DATABASE() AND table_name = :name"
            ),
            {"name": table.name},
        ).scalars()
        # Names have double quotes when the connection's sql_mode is ANSI_QUOTES.
        checks = {re.sub('[`"]', "", check).lower() for check in checks}
    else:
        checks = {
            check["sqltext"] for check in inspector.get_check_constraints(table.name)
        }
    json_columns = [c.name for c in table.columns if isinstance(c.type, JSON)]
    if is_mariadb:
        own = {f"json_valid({name})": name for name in json_columns}
        not_json = [name for check, name in own.items() if check not in checks]
        checks -= own.keys()
    else:
        types = {c["name"]: c["type"] for c in inspector.get_columns(table.name)}
        not_json = [n for n in json_columns if not isinstance(types[n], JSON)]
    problems = [f"{table.name} has a CHECK constraint"] if checks else []
    return problems + [
        f"{table.name}.{name} is not a JSON column, and may hold other text"
        for name in not_json
    ]


def _sqlite_index_problem(connection: Connection, index) -> str | None:
    """How a unique index of SQLite differs from one on plain columns."""
    if index.partial:
        return "covers only some rows"
    parts = connection.execute(
        text("SELECT cid, coll FROM pragma_index_xinfo(:name) WHERE key"),
        {"name": index.name},
    ).all()
    if any(part.cid == -2 for part in parts):
        return "is on an expression"
    for part in parts:
        if part.coll.upper() != "BINARY":
            return f"compares with the collation {part.coll}"
    return None


def _unique_index_problems(connection: Connection, table: Table) -> list[str]:
    """Describe the unique indexes that don't compare whole columns of every row.

    Alembic compares their names and columns only, and SQLAlchemy leaves out most of
    those on expressions.
    """
    dialect = connection.dialect.name
    problems = {}
    if dialect == "sqlite":
        for index in connection.exec_driver_sql(f"PRAGMA index_list({table.name})"):
            if index.unique:
                problems[index.name] = _sqlite_index_problem(connection, index)
    elif dialect in _MYSQL_DIALECTS:
        rows = connection.exec_driver_sql(f"SHOW INDEX FROM {table.name}").mappings()
        for row in rows:
            if int(row["Non_unique"]):
                continue
            if row["Column_name"] is None:
                problems[row["Key_name"]] = "is on an expression"
            elif row["Sub_part"] is not None:
                problems[row["Key_name"]] = (
                    f"covers only a prefix of {row['Column_name']}"
                )
    else:
        # A concurrent build that failed leaves an index that isn't valid.
        rows = connection.execute(
            text(
                "SELECT c.relname, i.indpred IS NOT NULL AS partial FROM pg_index i "
                "JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE i.indrelid = to_regclass(:name) AND i.indisunique "
                "AND (i.indpred IS NOT NULL OR NOT i.indisvalid)"
            ),
            {"name": table.name},
        )
        for name, partial in rows:
            problems[name] = "covers only some rows" if partial else "is not valid"
    return [
        f"the unique index {name} of {table.name} {problem}"
        for name, problem in problems.items()
        if problem
    ]


def _extra_unique_columns(connection: Connection, table: Table) -> list[str]:
    """The columns of SQLite's UNIQUE constraints that 0.1.0 did not create.

    Alembic skips those without a name. It does find the ones that are missing.
    """
    if connection.dialect.name != "sqlite":
        return []
    expected = {
        frozenset(constraint.columns.keys())
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    indexes = connection.exec_driver_sql(f"PRAGMA index_list({table.name})")
    names = [index.name for index in indexes if index.origin == "u"]
    parts = text("SELECT name FROM pragma_index_info(:name) ORDER BY seqno")
    actual = [connection.execute(parts, {"name": n}).scalars().all() for n in names]
    return [", ".join(c) for c in actual if frozenset(c) not in expected]


def _generates_ids(connection: Connection, table: Table) -> bool:
    """Whether the database numbers new rows, in a table where 0.1.0 relies on it."""
    column = table.autoincrement_column
    if column is None:
        return True
    if connection.dialect.name == "sqlite":
        # Only a primary key that is the rowid does, and it has no index of its own.
        indexes = connection.exec_driver_sql(f"PRAGMA index_list({table.name})")
        return all(index.origin != "pk" for index in indexes)
    actual = next(
        c
        for c in inspect(connection).get_columns(table.name)
        if c["name"] == column.name
    )
    return actual.get("autoincrement") is True or "identity" in actual


def _check_what_alembic_skips(connection: Connection) -> None:
    """Reject differences outside Alembic's comparison that would refuse new rows."""
    problems = []
    inspector = inspect(connection)
    for name, table in v010_baseline.metadata.tables.items():
        actual = inspector.get_pk_constraint(name)["constrained_columns"]
        expected = list(table.primary_key.columns.keys())
        if actual != expected:
            problems.append(
                f"the primary key of {name} is ({', '.join(actual)}), not "
                f"({', '.join(expected)})"
            )
        elif not _generates_ids(connection, table):
            problems.append(
                f"the primary key of {name} does not number new rows by itself"
            )
        problems += _constraint_problems(connection, table)
        problems += [
            f"{name} has a UNIQUE constraint on ({columns})"
            for columns in _extra_unique_columns(connection, table)
        ]
        problems += _unique_index_problems(connection, table)
    if problems:
        raise MigrationError(
            f"Unversioned gateway database differs from 0.1.0: {'; '.join(problems)}. "
            f"{_FIX_DIFFERENCES}"
        )


def _check_legacy_schema(connection: Connection) -> bool:
    """Return whether there is a complete, unversioned 0.1.0 gateway schema."""
    inspector = inspect(connection)
    existing = set(inspector.get_table_names())
    expected = set(v010_baseline.metadata.tables)
    unexpected = existing.intersection(models.Base.metadata.tables) - expected
    if not existing.intersection(expected) and not unexpected:
        return False

    missing = expected - existing
    if missing or unexpected:
        raise MigrationError(
            "Unversioned gateway database does not match 0.1.0. "
            f"Missing tables: {', '.join(sorted(missing)) or 'none'}. "
            f"Unexpected gateway tables: {', '.join(sorted(unexpected)) or 'none'}. "
            f"{_FIX_DIFFERENCES}"
        )

    context = MigrationContext.configure(
        connection,
        opts={
            "version_table": VERSION_TABLE,
            "compare_type": _compare_type,
            "compare_server_default": True,
            "include_name": lambda name, kind, _parents: (
                kind != "table" or name in expected
            ),
        },
    )
    with _without_autogenerate_logs():
        differences = compare_metadata(context, v010_baseline.metadata)
    extra_indexes = [d for d in differences if _is_extra_index(d)]
    if extra_indexes:
        logger.warning(
            "Keeping indexes that 0.1.0 did not create: %s",
            ", ".join(f"{d[1].name} on {d[1].table.name}" for d in extra_indexes),
        )
    differences = [d for d in differences if not _is_extra_index(d)]
    if differences:
        raise MigrationError(
            "Unversioned gateway database differs from 0.1.0. Changes that would "
            f"match it: {'; '.join(_describe(d) for d in differences)}. "
            f"{_FIX_DIFFERENCES}"
        )

    _check_what_alembic_skips(connection)
    _check_character_sets(connection)
    return True


def _current_revisions(connection: Connection) -> tuple[str, ...]:
    """Read the stored revisions."""
    try:
        return MigrationContext.configure(
            connection, opts={"version_table": VERSION_TABLE}
        ).get_current_heads()
    finally:
        _end_read(connection)


def _end_read(connection: Connection) -> None:
    """End the implicit transaction of a read, so that Alembic begins its own.

    Its snapshot would also hide what another replica migrated while this one
    waited for the lock. SQLite's only transaction is the whole migration's.
    """
    if connection.dialect.name != "sqlite":
        connection.rollback()


def _check_known(script: ScriptDirectory, current: tuple[str, ...], head: str) -> None:
    """Reject a database that a different release left at an unusable revision."""
    if len(current) > 1:
        raise MigrationError(
            f"Database has multiple revisions ({', '.join(current)}). "
            f"This gateway expects {head}. Check which release last migrated it."
        )
    if current:
        try:
            script.get_revision(current[0])
        except CommandError as exc:
            raise MigrationError(
                f"Database revision {current[0]} is unknown to this gateway "
                f"(expected {head}). Check which release last migrated it."
            ) from exc


def _lock_mysql(connection: Connection) -> bool:
    """Take the migration lock in MySQL or MariaDB, if it is free in time."""
    return (
        connection.execute(
            text("SELECT GET_LOCK(:name, :timeout)"),
            {"name": _LOCK_NAME, "timeout": _LOCK_TIMEOUT_SECONDS},
        ).scalar()
        == 1
    )


def _lock_postgresql(connection: Connection) -> bool:
    """Take the migration lock in PostgreSQL, if it is free in time.

    The session holds it, not the transaction, because a migration takes several.
    """
    deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
    while not connection.execute(
        text("SELECT pg_try_advisory_lock(:lock)"), {"lock": _POSTGRESQL_LOCK}
    ).scalar():
        connection.rollback()
        if time.monotonic() >= deadline:
            return False
        time.sleep(_LOCK_POLL_SECONDS)
    return True


def _unlock(connection: Connection) -> None:
    """Release the migration lock, which outlives the transaction that took it."""
    try:
        connection.rollback()
        if connection.dialect.name == "postgresql":
            connection.execute(
                text("SELECT pg_advisory_unlock(:lock)"), {"lock": _POSTGRESQL_LOCK}
            )
        else:
            connection.execute(text("SELECT RELEASE_LOCK(:name)"), {"name": _LOCK_NAME})
        connection.rollback()
    except SQLAlchemyError:
        # The pool would keep the connection open, and the lock with it.
        logger.warning("Could not release the schema migration lock")
        connection.invalidate()


@contextmanager
def _exclusive(connection: Connection) -> Iterator[None]:
    """Let one migrator at a time change the schema.

    The lock covers threads of this process, because Alembic's environment is
    process-global, and replicas sharing a MySQL, MariaDB or PostgreSQL database.
    In SQLite, one transaction holds the write lock from the check of the old
    schema to the last revision, so other processes wait or fail unchanged.
    """
    with _PROCESS_LOCK:
        if connection.dialect.name == "sqlite":
            connection.rollback()
            with connection.begin():
                connection.exec_driver_sql("BEGIN IMMEDIATE")
                yield
            return
        lock = (
            _lock_postgresql if connection.dialect.name == "postgresql" else _lock_mysql
        )
        acquired = lock(connection)
        connection.rollback()
        if not acquired:
            raise MigrationError(
                f"Another process held the schema migration lock for over "
                f"{_LOCK_TIMEOUT_SECONDS} seconds. Check for a stuck migration "
                "before retrying."
            )
        try:
            yield
        finally:
            _unlock(connection)


def ensure_schema(database: Engine, *, auto: bool) -> None:
    """Verify the database revision or advance it to the bundled head."""
    config = alembic_config()
    script = ScriptDirectory.from_config(config)
    head = script.get_current_head()
    if head is None:
        raise MigrationError("The gateway package has no database migrations.")

    with database.connect() as connection:
        current = _current_revisions(connection)
        if current == (head,):
            return
        _check_known(script, current, head)
        if not auto:
            revision = current[0] if current else "unversioned"
            raise MigrationError(
                f"Database revision is {revision}, expected {head}. "
                f"Run `{_RUN_MIGRATIONS}` from this release before starting the gateway."
            )

        with _exclusive(connection):
            # Another replica may have migrated while this one waited.
            current = _current_revisions(connection)
            if current == (head,):
                return
            _check_known(script, current, head)
            legacy = not current and _check_legacy_schema(connection)
            _end_read(connection)
            config.attributes["connection"] = connection
            if legacy:
                logger.info(
                    "Recording the existing 0.1.0 schema as %s", v010_baseline.revision
                )
                command.stamp(config, v010_baseline.revision)
            command.upgrade(config, head)
            if _current_revisions(connection) != (head,):
                raise MigrationError(
                    f"Migration did not reach the expected revision {head}."
                )
            logger.info("Gateway database is at revision %s", head)


def _reason(error: SQLAlchemyError) -> str:
    """What the database driver said, without the statement or its parameters."""
    cause = getattr(error, "orig", None)
    details = cause.args[0] if cause is not None and cause.args else None
    if isinstance(details, dict):
        # pg8000 gives all fields of PostgreSQL's reply; M is the message.
        cause = details.get("M", cause)
    return f"{type(error).__name__}: {cause}" if cause else type(error).__name__


def main() -> int:
    """Apply pending revisions as a one-off deployment step."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        ensure_schema(engine, auto=True)
    except (MigrationError, CommandError) as exc:
        print(f"Database migration failed: {exc}", file=sys.stderr)
        return 1
    except SQLAlchemyError as exc:
        print(
            f"Database migration failed. {_reason(exc)}\n"
            "Check the database connection, the migration user's permissions, and that "
            "no gateway process is using the database.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
