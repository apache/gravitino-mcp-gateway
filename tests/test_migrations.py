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

"""Test installed revisions and adoption of the released 0.1.0 SQL schema."""

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import isort
import pytest
from alembic import command
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import (
    Column,
    MetaData,
    String,
    create_engine,
    event,
    inspect,
    make_url,
    text,
)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from mcp_gateway import main, migrate, migrations
from mcp_gateway.config import settings
from mcp_gateway.database import create_database_engine
from mcp_gateway.migrations import VERSION_TABLE
from mcp_gateway.migrations.versions import v010_baseline
from mcp_gateway.models import AuditLog, Base

from .conftest import TEST_DATABASE_URL

# A mysql:// or a mariadb:// URL.
_MYSQL_URL = os.environ.get("MCP_GATEWAY_MIGRATION_MYSQL_URL")
_FIXTURES = Path(__file__).with_name("fixtures")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgresql",
            marks=pytest.mark.skipif(
                not TEST_DATABASE_URL, reason="needs MCP_GATEWAY_TEST_DATABASE_URL"
            ),
        ),
        pytest.param(
            "mysql",
            marks=[
                pytest.mark.integration,
                pytest.mark.skipif(
                    not _MYSQL_URL, reason="Set MCP_GATEWAY_MIGRATION_MYSQL_URL"
                ),
            ],
        ),
    ],
    name="database",
)
def fixture_database(request, tmp_path):
    if request.param == "sqlite":
        engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
        try:
            yield engine
        finally:
            engine.dispose()
        return

    url = make_url(TEST_DATABASE_URL if request.param == "postgresql" else _MYSQL_URL)
    name = f"gateway_migration_{uuid4().hex}"
    new_engine = (
        (lambda url: create_database_engine(url.render_as_string(hide_password=False)))
        if request.param == "postgresql"
        else create_engine
    )
    # PostgreSQL creates and drops databases outside transactions only.
    admin = new_engine(url).execution_options(isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as connection:
            connection.exec_driver_sql(f"CREATE DATABASE {name}")
        # A pooled connection's check would begin a transaction before the drop.
        admin.dispose()
        engine = new_engine(url.set(database=name))
        try:
            yield engine
        finally:
            engine.dispose()
            with admin.connect() as connection:
                connection.exec_driver_sql(f"DROP DATABASE {name}")
    finally:
        admin.dispose()


def _load_release(database):
    dialect = database.dialect.name
    fixture = _FIXTURES / f"schema-0.1.0-{dialect.replace('mariadb', 'mysql')}.sql"
    sql = fixture.read_text(encoding="utf-8").strip().rstrip(";")
    if dialect == "mariadb":
        # 0.1.0 set the character set with a mysql:// URL only.
        sql = re.sub(r"\)\s*CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci", ")", sql)
        assert "CHARSET" not in sql
    with database.begin() as connection:
        for statement in sql.split(";\n\n"):
            connection.exec_driver_sql(statement)


# Changing a column's type makes SQLite copy the table into a new one.
_ADD_AND_ALTER_COLUMNS = """
    with op.batch_alter_table('users') as batch:
        batch.add_column(sa.Column('test_label', sa.String(50)))
        batch.alter_column('team', type_=sa.String(200), existing_type=sa.String(100))
"""


def _copy_revisions(monkeypatch, tmp_path):
    """Migrate with a copy of the package's revisions, which a test can add to."""
    package = Path(migrations.__file__).parent
    scripts = shutil.copytree(package, tmp_path / "migrations")
    config = migrate.alembic_config()
    config.set_main_option("script_location", str(scripts))
    monkeypatch.setattr(migrate, "alembic_config", lambda: config)
    return config, scripts


def _add_test_revision(monkeypatch, tmp_path, upgrade=_ADD_AND_ALTER_COLUMNS):
    """Exercise a pending DDL revision without adding a real schema change."""
    config, scripts = _copy_revisions(monkeypatch, tmp_path)
    previous = ScriptDirectory.from_config(config).get_current_head()
    (scripts / "versions" / "test_followup.py").write_text(
        "from alembic import op\n"
        "import sqlalchemy as sa\n"
        "revision = 'test_followup'\n"
        f"down_revision = {previous!r}\n"
        f"def upgrade():{upgrade}",
        encoding="utf-8",
    )


def test_fresh_schema_matches_models_and_can_be_verified(database):
    with pytest.raises(migrate.MigrationError, match="unversioned.*migrate"):
        migrate.ensure_schema(database, auto=False)
    assert not inspect(database).get_table_names()

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)

    config = migrate.alembic_config()
    with database.connect() as connection:
        config.attributes["connection"] = connection
        command.check(config)
        inspector = inspect(connection)
        # Autogeneration ignores a table that a revision forgot to drop.
        assert set(inspector.get_table_names()) == {
            *Base.metadata.tables,
            VERSION_TABLE,
        }
        # Cover schema properties that Alembic's model check does not compare.
        for name, table in Base.metadata.tables.items():
            assert inspector.get_pk_constraint(name)["constrained_columns"] == list(
                table.primary_key.columns.keys()
            )
            dialect = database.dialect.name
            if dialect in ("mysql", "mariadb"):
                options = inspector.get_table_options(name)
                assert options[f"{dialect}_default charset"] == "utf8mb4"
                assert options[f"{dialect}_collate"] == "utf8mb4_unicode_ci"
                assert table.dialect_options[dialect]["charset"] == "utf8mb4"


def test_release_database_upgrades_through_pending_revision(
    database, monkeypatch, tmp_path
):
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, email, team) "
            "VALUES (12, 'alice', 'alice@example.com', 'data')"
        )
        connection.exec_driver_sql(
            "INSERT INTO oauth_tokens (id, user_id, service, access_token_encrypted) "
            "VALUES (23, 12, 'catalog', 'encrypted token')"
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_logs (id, user_id, username, service, tool_name, method, status) "
            "VALUES (34, 12, 'alice', 'catalog', 'list', 'tools/call', 'success')"
        )

    _add_test_revision(monkeypatch, tmp_path)
    with pytest.raises(migrate.MigrationError, match="unversioned.*migrate"):
        migrate.ensure_schema(database, auto=False)
    assert VERSION_TABLE not in inspect(database).get_table_names()

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)
    with database.connect() as connection:
        assert (
            connection.execute(
                text(f"SELECT version_num FROM {VERSION_TABLE}")
            ).scalar_one()
            == "test_followup"
        )
        assert connection.execute(
            text("SELECT id, email, team, test_label FROM users")
        ).one() == (12, "alice@example.com", "data", None)
        assert connection.execute(
            text("SELECT id, user_id, access_token_encrypted FROM oauth_tokens")
        ).one() == (23, 12, "encrypted token")
        assert connection.execute(
            text("SELECT id, user_id, status FROM audit_logs")
        ).one() == (34, 12, "success")


def test_release_database_upgrades_with_ansi_quotes(database, monkeypatch, tmp_path):
    """The database then quotes the names that it reports in another way."""
    if database.dialect.name not in ("mysql", "mariadb"):
        pytest.skip("needs MySQL or MariaDB")
    _load_release(database)
    _add_test_revision(monkeypatch, tmp_path)
    url = database.url.update_query_dict({"sql_mode": "ANSI_QUOTES"})
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            mode = connection.exec_driver_sql("SELECT @@sql_mode").scalar_one()
            assert mode == "ANSI_QUOTES"
        migrate.ensure_schema(engine, auto=True)
        migrate.ensure_schema(engine, auto=False)
    finally:
        engine.dispose()


def test_failed_sqlite_revision_leaves_no_partial_changes(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
    try:
        migrate.ensure_schema(engine, auto=True)
        tables = set(inspect(engine).get_table_names())
        recorded = text(f"SELECT version_num FROM {VERSION_TABLE}")
        with engine.connect() as connection:
            revision = connection.execute(recorded).scalar_one()
        # pysqlite would commit DDL that comes before any DML at once.
        _add_test_revision(
            monkeypatch,
            tmp_path,
            "\n    op.create_table('test_table', sa.Column('id', sa.Integer, primary_key=True))"
            + _ADD_AND_ALTER_COLUMNS
            + "    op.execute('SELECT * FROM missing_table')\n",
        )
        with pytest.raises(OperationalError, match="missing_table"):
            migrate.ensure_schema(engine, auto=True)

        inspector = inspect(engine)
        assert set(inspector.get_table_names()) == tables
        assert "test_label" not in {c["name"] for c in inspector.get_columns("users")}
        with engine.connect() as connection:
            assert connection.execute(recorded).scalar_one() == revision
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "legacy_schema, problem",
    [
        ("partial", "Missing tables: audit_logs"),
        ("changed", "remove_column users unexpected"),
    ],
)
def test_mismatched_unversioned_schema_is_not_stamped(database, legacy_schema, problem):
    if legacy_schema == "changed":
        _load_release(database)
        ddl = "ALTER TABLE users ADD COLUMN unexpected INTEGER"
    else:
        ddl = "CREATE TABLE users (id INTEGER PRIMARY KEY)"

    with database.begin() as connection:
        connection.exec_driver_sql(ddl)
    with pytest.raises(
        migrate.MigrationError, match="Unversioned gateway database"
    ) as e:
        migrate.ensure_schema(database, auto=True)
    assert problem in str(e.value)
    assert VERSION_TABLE not in inspect(database).get_table_names()


@pytest.mark.parametrize("auto", [False, True])
def test_unknown_revision_is_rejected(database, auto):
    migrate.ensure_schema(database, auto=True)
    with database.begin() as connection:
        connection.exec_driver_sql(
            f"UPDATE {VERSION_TABLE} SET version_num = 'unknown'"
        )
    with pytest.raises(migrate.MigrationError, match="revision unknown"):
        migrate.ensure_schema(database, auto=auto)


async def test_verify_mode_stops_startup_before_using_a_pending_database(
    tmp_path, monkeypatch
):
    engine = create_engine(f"sqlite:///{tmp_path / 'pending.db'}")
    migrate.ensure_schema(engine, auto=True)
    _add_test_revision(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(settings, "DATABASE_MIGRATION_MODE", "verify")
    register = Mock()
    monkeypatch.setattr(main, "register_gravitino_mcp", register)
    try:
        with pytest.raises(
            migrate.MigrationError, match="expected test_followup.*migrate"
        ):
            async with main.lifespan(main.app):
                pytest.fail("Startup completed with a pending migration")
    finally:
        engine.dispose()
    register.assert_not_called()


def _index_audit_logs(database, unique=""):
    with database.begin() as connection:
        connection.exec_driver_sql(
            f"CREATE {unique} INDEX my_audit_perf ON audit_logs (service, created_at)"
        )


def test_an_index_that_an_operator_added_is_kept(database, caplog):
    caplog.set_level("INFO")
    _load_release(database)
    _index_audit_logs(database)

    migrate.ensure_schema(database, auto=True)

    assert "my_audit_perf on audit_logs" in caplog.text
    assert "Detected removed index" not in caplog.text
    indexes = {i["name"] for i in inspect(database).get_indexes("audit_logs")}
    assert "my_audit_perf" in indexes


def test_an_extra_unique_index_is_a_difference_to_fix(database):
    """Unlike other indexes, it can refuse rows that the gateway writes."""
    _load_release(database)
    _index_audit_logs(database, "UNIQUE")

    with pytest.raises(migrate.MigrationError) as error:
        migrate.ensure_schema(database, auto=True)

    message = str(error.value)
    assert "audit_logs my_audit_perf (service, created_at)" in message
    assert "Fix the differences listed" in message
    assert VERSION_TABLE not in inspect(database).get_table_names()


def _recreate_audit_logs(database, old, new):
    """Change what SQLite can't alter, by creating the empty table again."""
    with database.begin() as connection:
        ddl = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE name = 'audit_logs'"
        ).scalar_one()
        indexes = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE tbl_name = 'audit_logs' "
            "AND type = 'index' AND sql IS NOT NULL"
        ).scalars()
        statements = ["DROP TABLE audit_logs", ddl.replace(old, new, 1), *indexes]
        assert old in ddl
        for statement in statements:
            connection.exec_driver_sql(statement)


def _refusal(database):
    with pytest.raises(migrate.MigrationError) as error:
        migrate.ensure_schema(database, auto=True)
    assert VERSION_TABLE not in inspect(database).get_table_names()
    return str(error.value)


def test_a_check_constraint_is_a_difference_to_fix(database):
    _load_release(database)
    if database.dialect.name == "sqlite":
        # On a line of its own, where SQLAlchemy doesn't see it.
        _recreate_audit_logs(
            database, "PRIMARY KEY (id)", "PRIMARY KEY (id), check\n(service <> '')"
        )
    else:
        with database.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE audit_logs ADD CONSTRAINT my_check CHECK (service <> '')"
            )
    assert "audit_logs has a CHECK constraint" in _refusal(database)


def test_a_check_constraint_of_a_column_is_a_difference_to_fix(database):
    """MariaDB lists it apart from the table's."""
    if database.dialect.name not in ("mysql", "mariadb"):
        pytest.skip("needs MySQL or MariaDB")
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "ALTER TABLE audit_logs MODIFY duration_ms INTEGER CHECK (duration_ms > 0)"
        )
    assert "audit_logs has a CHECK constraint" in _refusal(database)


def test_a_json_column_that_holds_any_text_is_a_difference_to_fix(database):
    """Reading a row whose text is not JSON would fail."""
    if database.dialect.name not in ("mysql", "mariadb"):
        pytest.skip("needs MySQL or MariaDB")
    _load_release(database)
    change = "ALTER TABLE audit_logs MODIFY request_params"
    with database.begin() as connection:
        connection.exec_driver_sql(f"{change} LONGTEXT")
    assert "audit_logs.request_params is not a JSON column" in _refusal(database)

    with database.begin() as connection:
        connection.exec_driver_sql(f"{change} JSON")
    migrate.ensure_schema(database, auto=True)


@pytest.mark.parametrize(
    "old, new, problem",
    [
        (
            "PRIMARY KEY (id)",
            "PRIMARY KEY (id), UNIQUE (service, status)",
            "audit_logs has a UNIQUE constraint on (service, status)",
        ),
        (
            "service VARCHAR(100)",
            "service VARCHAR(100) UNIQUE",
            "audit_logs has a UNIQUE constraint on (service)",
        ),
        (
            "PRIMARY KEY (id)",
            "PRIMARY KEY (id), CHECK/* it */(service <> '')",
            "audit_logs has a CHECK constraint",
        ),
        (
            "PRIMARY KEY (id)",
            "PRIMARY KEY (id) on conflict\nreplace",
            "audit_logs has a constraint with ON CONFLICT REPLACE",
        ),
        (
            "service VARCHAR(100) NOT NULL",
            "service VARCHAR(100) NOT NULL ON CONFLICT IGNORE",
            "audit_logs has a constraint with ON CONFLICT IGNORE",
        ),
    ],
)
def test_sqlite_constraints_in_the_ddl_are_differences_to_fix(
    tmp_path, old, new, problem
):
    engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
    try:
        _load_release(engine)
        _recreate_audit_logs(engine, old, new)
        assert problem in _refusal(engine)
    finally:
        engine.dispose()


def test_the_word_check_elsewhere_is_no_constraint(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
    try:
        _load_release(engine)
        _recreate_audit_logs(
            engine,
            "PRIMARY KEY (id)",
            "PRIMARY KEY (id) -- CHECK (it)\n/* CHECK (it) */",
        )
        migrate.ensure_schema(engine, auto=True)
    finally:
        engine.dispose()


def test_a_primary_key_that_does_not_number_rows_is_a_difference_to_fix(database):
    _load_release(database)
    if database.dialect.name == "sqlite":
        # Only the exact type INTEGER makes it the rowid.
        _recreate_audit_logs(database, "id INTEGER NOT NULL", "id INT NOT NULL")
    else:
        change = (
            "ALTER COLUMN id DROP DEFAULT"
            if database.dialect.name == "postgresql"
            else "MODIFY id INTEGER NOT NULL"
        )
        with database.begin() as connection:
            connection.exec_driver_sql(f"ALTER TABLE audit_logs {change}")
    message = _refusal(database)
    assert "the primary key of audit_logs does not number new rows" in message


def test_a_unique_index_on_an_expression_is_a_difference_to_fix(database):
    if database.dialect.name in ("mysql", "mariadb"):
        with database.connect() as connection:
            if connection.dialect.is_mariadb:
                pytest.skip("MariaDB has no indexes on expressions")
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX my_lower ON audit_logs ((lower(service)))"
        )
    assert "my_lower" in _refusal(database)


def _recreate_username_index(database, columns):
    with database.begin() as connection:
        on = " ON users" if database.dialect.name in ("mysql", "mariadb") else ""
        connection.exec_driver_sql(f"DROP INDEX ix_users_username{on}")
        connection.exec_driver_sql(
            f"CREATE UNIQUE INDEX ix_users_username ON users {columns}"
        )


def test_a_unique_index_that_compares_other_values_is_a_difference_to_fix(database):
    """It has the right name and column, but allows or refuses other rows."""
    columns, problem = {
        "sqlite": ("(username) WHERE is_active", "covers only some rows"),
        "postgresql": ("(username) WHERE is_active", "covers only some rows"),
    }.get(database.dialect.name, ("(username(4))", "covers only a prefix of username"))
    _load_release(database)
    _recreate_username_index(database, columns)
    assert f"ix_users_username of users {problem}" in _refusal(database)

    _recreate_username_index(database, "(username)")
    migrate.ensure_schema(database, auto=True)


def test_a_sqlite_unique_index_with_a_collation_is_a_difference_to_fix(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
    try:
        _load_release(engine)
        _recreate_username_index(engine, "(username COLLATE NOCASE)")
        problem = "ix_users_username of users compares with the collation NOCASE"
        assert problem in _refusal(engine)
    finally:
        engine.dispose()


def test_a_changed_column_is_described_with_both_values(database):
    if database.dialect.name == "sqlite":
        pytest.skip("SQLite can't change a column")
    _load_release(database)
    change = (
        "ALTER COLUMN team TYPE VARCHAR(40), ALTER COLUMN team SET NOT NULL"
        if database.dialect.name == "postgresql"
        else "MODIFY team VARCHAR(40) NOT NULL"
    )
    with database.begin() as connection:
        connection.exec_driver_sql(f"ALTER TABLE users {change}")

    with pytest.raises(migrate.MigrationError) as error:
        migrate.ensure_schema(database, auto=True)

    message = str(error.value)
    assert "modify_nullable users team from NOT NULL to NULL" in message
    assert re.search(
        r"modify_type users team from VARCHAR\(40\).* to VARCHAR\(100\)", message
    )


def test_the_command_says_why_the_database_refused(
    database, monkeypatch, tmp_path, capsys
):
    migrate.ensure_schema(database, auto=True)
    _add_test_revision(
        monkeypatch,
        tmp_path,
        "\n    op.execute(sa.text('SELECT * FROM missing_table WHERE :p = :p')"
        ".bindparams(p='a secret'))\n",
    )
    monkeypatch.setattr(migrate, "engine", database)

    assert migrate.main() == 1

    printed = capsys.readouterr().err
    assert "missing_table" in printed
    assert "a secret" not in printed


def test_another_applications_revision_is_not_the_gateways(database):
    """Applications that use Alembic too can share the gateway's database."""
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"
        )
        connection.exec_driver_sql("INSERT INTO alembic_version VALUES ('theirs')")

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)

    with database.connect() as connection:
        rows = connection.exec_driver_sql("SELECT version_num FROM alembic_version")
        assert rows.scalars().all() == ["theirs"]


def test_a_table_in_another_character_set(database, caplog):
    """An error where 0.1.0 set it, and a warning where it left it to the database."""
    dialect = database.dialect.name
    if dialect not in ("mysql", "mariadb"):
        pytest.skip("needs MySQL or MariaDB")
    _load_release(database)
    # This table has TEXT columns, which the fix makes MEDIUMTEXT.
    convert = "ALTER TABLE mcp_catalog CONVERT TO CHARACTER SET"
    with database.begin() as connection:
        connection.exec_driver_sql(f"{convert} latin1 COLLATE latin1_swedish_ci")
    fix = f"{convert} utf8mb4 COLLATE utf8mb4_unicode_ci"

    if dialect == "mysql":
        with pytest.raises(migrate.MigrationError, match=fix):
            migrate.ensure_schema(database, auto=True)
        with database.begin() as connection:
            connection.exec_driver_sql(fix)
    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)

    assert (fix in caplog.text) == (dialect == "mariadb")


@pytest.mark.parametrize(
    "override",
    ["CHARACTER SET utf8mb3", "CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"],
)
def test_a_column_in_another_character_set_is_a_difference_to_fix(database, override):
    """The table's own character set doesn't show it."""
    if database.dialect.name not in ("mysql", "mariadb"):
        pytest.skip("needs MySQL or MariaDB")
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            f"ALTER TABLE mcp_catalog MODIFY icon VARCHAR(50) {override}"
        )
    fix = (
        "ALTER TABLE mcp_catalog CONVERT TO CHARACTER SET utf8mb4 "
        "COLLATE utf8mb4_unicode_ci"
    )
    assert fix in _refusal(database)

    with database.begin() as connection:
        connection.exec_driver_sql(fix)
    migrate.ensure_schema(database, auto=True)


def test_a_generated_revision_applies_and_passes_lint(database, monkeypatch, tmp_path):
    config, scripts = _copy_revisions(monkeypatch, tmp_path)
    migrate.ensure_schema(database, auto=True)
    changed = MetaData()
    for table in Base.metadata.tables.values():
        table.to_metadata(changed)
    changed.tables["audit_logs"].append_column(Column("test_label", String(50)))
    monkeypatch.setattr(Base, "metadata", changed)

    with database.connect() as connection:
        config.attributes["connection"] = connection
        script = command.revision(config, message="Add a label", autogenerate=True)
    migrate.ensure_schema(database, auto=True)

    with database.connect() as connection:
        config.attributes["connection"] = connection
        command.check(config)
    columns = {c["name"]: c for c in inspect(database).get_columns("audit_logs")}
    assert columns["test_label"]["nullable"]

    generated = Path(script.path)
    assert generated.parent == scripts / "versions"
    assert re.fullmatch(r"v\d{8}_\d{4}_[0-9a-f]+_add_a_label", generated.stem)
    assert isort.check_code(generated.read_text(encoding="utf-8"), profile="black")
    root = Path(__file__).parents[1]
    lint = subprocess.run(
        [sys.executable, "-m", "pylint", f"--rcfile={root / 'pylintrc'}", generated],
        capture_output=True,
        text=True,
        check=False,
    )
    assert lint.returncode == 0, lint.stdout


def test_autogeneration_leaves_other_applications_tables(
    database, monkeypatch, tmp_path
):
    config, scripts = _copy_revisions(monkeypatch, tmp_path)
    migrate.ensure_schema(database, auto=True)
    with database.begin() as connection:
        for table in ("alembic_version", "their_table"):
            connection.exec_driver_sql(f"CREATE TABLE {table} (id INTEGER PRIMARY KEY)")
    before = set((scripts / "versions").glob("*.py"))

    with database.connect() as connection:
        config.attributes["connection"] = connection
        command.check(config)
        config.cmd_opts = SimpleNamespace(autogenerate=True, x=None)
        command.revision(config, message="Nothing", autogenerate=True)
        assert set((scripts / "versions").glob("*.py")) == before

        # A gateway table whose model was removed is dropped when it is named.
        config.cmd_opts = SimpleNamespace(
            autogenerate=True, x=["remove-table=their_table"]
        )
        script = command.revision(config, message="Drop it", autogenerate=True)
    generated = Path(script.path).read_text(encoding="utf-8")
    upgrade = generated.partition("def upgrade")[2].partition("def downgrade")[0]
    assert re.findall(r"drop_table\('(\w+)'\)", upgrade) == ["their_table"]


def test_sessions_in_memory_do_not_share_a_transaction():
    engine = create_database_engine("sqlite:///:memory:")
    other = create_database_engine("sqlite:///:memory:")
    insert = text("INSERT INTO users (username, email) VALUES ('a', 'a@example.com')")
    count = text("SELECT count(*) FROM users")

    def finish_another_session(action):
        with Session(engine) as session:
            session.execute(text("SELECT 1"))
            getattr(session, action)()

    try:
        with ThreadPoolExecutor(1) as pool:
            # The schema that one thread creates is there for the others.
            pool.submit(migrate.ensure_schema, engine, auto=True).result()
            with Session(engine) as owner:
                owner.execute(insert)
                # As the health check does, while a new connection opens for it.
                pool.submit(finish_another_session, "commit").result(timeout=2)
                owner.rollback()
                assert owner.execute(count).scalar_one() == 0
                owner.execute(insert)
                pool.submit(finish_another_session, "rollback").result(timeout=2)
                owner.commit()
            engine.pool.dispose()
            with Session(engine) as session:
                assert session.execute(count).scalar_one() == 1
        assert not inspect(other).get_table_names()
    finally:
        engine.dispose()
        other.dispose()


@pytest.mark.parametrize("names", [["b"], ["b", "c"]], ids=["one", "batch"])
def test_sessions_in_memory_wait_for_each_other(names):
    engine = create_database_engine("sqlite:///:memory:")
    insert = "INSERT INTO users (username, email) VALUES (:name, :name)"

    def add_in_another_session():
        with Session(engine) as session:
            session.execute(text(insert), [{"name": name} for name in names])
            session.commit()

    try:
        migrate.ensure_schema(engine, auto=True)
        with ThreadPoolExecutor(1) as pool, Session(engine) as owner:
            owner.execute(text(insert), {"name": "a"})
            waiting = pool.submit(add_in_another_session)
            time.sleep(0.3)
            assert not waiting.done()
            owner.commit()
            waiting.result(timeout=5)
            added = owner.execute(text("SELECT username FROM users ORDER BY id"))
            assert added.scalars().all() == ["a", *names]
    finally:
        engine.dispose()


def test_processes_that_migrate_together_all_succeed(database):
    """As replicas do that start in auto mode, each with a lock of its own."""
    _load_release(database)
    environment = {
        **os.environ,
        "DATABASE_URL": database.url.render_as_string(hide_password=False),
    }
    if database.dialect.name in ("mysql", "mariadb"):
        environment["DATABASE_SSL_MODE"] = "PREFERRED"
    processes = []
    try:
        for _ in range(4):
            processes.append(
                subprocess.Popen(  # pylint: disable=consider-using-with
                    [sys.executable, "-m", "mcp_gateway.migrate"],
                    env=environment,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
        errors = [process.communicate(timeout=60)[1] for process in processes]
    finally:
        # One that is stuck would keep the database from being dropped.
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate()

    assert [process.returncode for process in processes] == [0] * 4, errors
    assert sum("Recording the existing" in error for error in errors) == 1
    migrate.ensure_schema(database, auto=False)


def _default_to_repeatable_read(dbapi_connection, _record):
    cursor = dbapi_connection.cursor()
    cursor.execute("SET default_transaction_isolation = 'repeatable read'")
    cursor.close()
    dbapi_connection.commit()


def test_a_replica_that_waited_sees_what_another_migrated(database):
    """Also in a database where a transaction keeps the view it starts with."""
    if database.dialect.name == "sqlite":
        pytest.skip("SQLite has no migration lock")
    if database.dialect.name == "postgresql":
        event.listen(database, "connect", _default_to_repeatable_read)
    script = ScriptDirectory.from_config(migrate.alembic_config())
    lock = (
        migrate._lock_postgresql  # pylint: disable=protected-access
        if database.dialect.name == "postgresql"
        else migrate._lock_mysql  # pylint: disable=protected-access
    )
    with ThreadPoolExecutor(1) as pool, database.connect() as other:
        assert lock(other)
        other.commit()
        try:
            replica = pool.submit(migrate.ensure_schema, database, auto=True)
            time.sleep(1)
            assert not replica.done()
            assert not inspect(database).get_table_names()
            v010_baseline.metadata.create_all(other)
            MigrationContext.configure(
                other, opts={"version_table": VERSION_TABLE}
            ).stamp(script, script.get_current_head())
            other.commit()
        finally:
            migrate._unlock(other)  # pylint: disable=protected-access
        replica.result(timeout=10)
    migrate.ensure_schema(database, auto=False)


def test_concurrent_startups_migrate_once(tmp_path):
    url = f"sqlite:///{tmp_path / 'shared.db'}"
    engines = [create_engine(url) for _ in range(4)]
    errors = []

    def migrate_database(database):
        try:
            migrate.ensure_schema(database, auto=True)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            errors.append(exc)

    threads = [threading.Thread(target=migrate_database, args=(e,)) for e in engines]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors
        migrate.ensure_schema(engines[0], auto=False)
    finally:
        for database in engines:
            database.dispose()


@pytest.mark.parametrize(
    "dialect, answer", [("mysql", 0), ("mariadb", 0), ("postgresql", False)]
)
def test_a_lock_that_stays_taken_stops_the_migration(monkeypatch, dialect, answer):
    monkeypatch.setattr(migrate, "_LOCK_TIMEOUT_SECONDS", 0)
    connection = MagicMock()
    connection.dialect.name = dialect
    connection.execute.return_value.scalar.return_value = answer
    with pytest.raises(migrate.MigrationError, match="migration lock"):
        with migrate._exclusive(connection):  # pylint: disable=protected-access
            pytest.fail("The lock was not acquired")


@pytest.mark.parametrize("dialect", ["mysql", "mariadb", "postgresql"])
def test_a_lock_that_cannot_be_released_is_not_returned_to_the_pool(dialect):
    connection = MagicMock()
    connection.dialect.name = dialect
    connection.execute.return_value.scalar.return_value = 1
    with migrate._exclusive(connection):  # pylint: disable=protected-access
        connection.execute.side_effect = OperationalError("SELECT", {}, Exception())
    connection.invalidate.assert_called_once()


def test_0_1_0_audit_rows_keep_empty_client_id_after_upgrade(database):
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, email, team) "
            "VALUES (12, 'alice', 'alice@example.com', 'data')"
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_logs "
            "(id, user_id, username, service, tool_name, method, status) "
            "VALUES (34, 12, 'alice', 'catalog', 'list', 'tools/call', 'success')"
        )

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)

    with database.connect() as connection:
        rows = connection.exec_driver_sql(
            "SELECT id, username, service, tool_name, client_id FROM audit_logs"
        ).all()
        assert rows == [(34, "alice", "catalog", "list", None)]


def test_client_id_column_uses_binary_collation_on_mysql_and_mariadb():
    # pylint: disable=import-outside-toplevel
    from sqlalchemy.dialects.mysql.base import MySQLDialect
    from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect

    client_id_type = AuditLog.__table__.c.client_id.type
    for dialect in (MySQLDialect(), MariaDBDialect()):
        assert "COLLATE utf8mb4_bin" in client_id_type.compile(dialect=dialect)
