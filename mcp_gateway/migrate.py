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
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from . import models
from .database import engine
from .migrations.versions import v010_baseline

logger = logging.getLogger(__name__)
_RUN_MIGRATIONS = "python -m mcp_gateway.migrate"
_LOCK_NAME = "gravitino_mcp_gateway_schema"
_LOCK_TIMEOUT_SECONDS = 120
_PROCESS_LOCK = threading.Lock()


class MigrationError(RuntimeError):
    """The gateway could not establish a usable schema revision."""


def alembic_config() -> Config:
    """Find the revisions in both an installed package and a source checkout."""
    return Config(str(Path(__file__).with_name("migrations") / "alembic.ini"))


def _describe(difference) -> str:
    """Name an Alembic autogenerate difference, such as "remove_column users x"."""
    # A column's differences come as a list of tuples about that one column.
    kind, *args = difference[0] if isinstance(difference, list) else difference
    names = [a if isinstance(a, str) else getattr(a, "name", None) for a in args]
    return " ".join([kind, *(n for n in names if isinstance(n, str))])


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
            "Check the database and restore a verified backup if needed."
        )

    context = MigrationContext.configure(
        connection,
        opts={
            "compare_type": True,
            "compare_server_default": True,
            "include_name": lambda name, kind, _parents: (
                kind != "table" or name in expected
            ),
        },
    )
    differences = compare_metadata(context, v010_baseline.metadata)
    if differences:
        raise MigrationError(
            "Unversioned gateway database differs from 0.1.0. Changes that would "
            f"match it: {'; '.join(_describe(d) for d in differences)}. "
            "Check the database and restore a verified backup if needed."
        )

    # Alembic autogenerate does not compare primary keys or MySQL table options.
    for name, table in v010_baseline.metadata.tables.items():
        primary_key = inspector.get_pk_constraint(name)["constrained_columns"]
        if primary_key != list(table.primary_key.columns.keys()):
            raise MigrationError(f"Unexpected 0.1.0 primary key on table {name}.")
        if connection.dialect.name == "mysql":
            options = inspector.get_table_options(name)
            if (
                options.get("mysql_default charset")
                != table.dialect_options["mysql"]["charset"]
                or options.get("mysql_collate")
                != table.dialect_options["mysql"]["collate"]
            ):
                raise MigrationError(
                    f"Unexpected 0.1.0 charset or collation on table {name}."
                )
    return True


def _current_revisions(connection: Connection) -> tuple[str, ...]:
    """Read the stored revisions, ending the read's implicit transaction."""
    try:
        return MigrationContext.configure(connection).get_current_heads()
    finally:
        # A MySQL read snapshot would otherwise hide what another replica
        # migrated while this one waited for the lock.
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


@contextmanager
def _exclusive(connection: Connection) -> Iterator[None]:
    """Let one migrator at a time change the schema.

    The lock covers threads of this process, because Alembic's environment is
    process-global, and replicas sharing a MySQL database. SQLite serves one
    process; several need the separate migrate command.
    """
    with _PROCESS_LOCK:
        if connection.dialect.name != "mysql":
            yield
            return
        acquired = connection.execute(
            text("SELECT GET_LOCK(:name, :timeout)"),
            {"name": _LOCK_NAME, "timeout": _LOCK_TIMEOUT_SECONDS},
        ).scalar()
        connection.rollback()
        if acquired != 1:
            raise MigrationError(
                f"Another process held the schema migration lock for over "
                f"{_LOCK_TIMEOUT_SECONDS} seconds. Check for a stuck migration "
                "before retrying."
            )
        try:
            yield
        finally:
            try:
                connection.rollback()
                connection.execute(
                    text("SELECT RELEASE_LOCK(:name)"), {"name": _LOCK_NAME}
                )
            except SQLAlchemyError:
                # Closing the connection releases the lock as well.
                logger.warning("Could not release the schema migration lock")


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
            connection.rollback()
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
            f"Database migration failed ({type(exc).__name__}). "
            "Check the database connection, migration user's permissions, and server logs.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
