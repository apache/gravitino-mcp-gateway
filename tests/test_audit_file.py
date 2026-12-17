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

"""The audit log as files of JSON lines (mcp_gateway.audit_file)."""

import errno
import gzip
import json
import os
import shutil
import socket
import threading
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy.exc import OperationalError

from mcp_gateway import audit_file
from mcp_gateway.audit import AuditLogger, log_refusal, record_admin_change
from mcp_gateway.config import settings
from mcp_gateway.models import AuditLog
from tests.request_utils import make_starlette_request


@pytest.fixture(autouse=True, name="directory")
def fixture_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "AUDIT_LOG_DIR", str(tmp_path))
    return tmp_path


def _events(directory) -> list:
    """Every line in the directory's files, each of which must be standard JSON."""
    return [
        json.loads(line, parse_constant=pytest.fail)
        for path in sorted(directory.iterdir())
        for line in path.read_text(encoding="utf-8").split("\n")[:-1]
    ]


async def _call(db_session, user, **fields):
    async with AuditLogger.track_tool_call(
        db_session, user, "trino", "query", **fields
    ) as tracker:
        tracker.set_response({"result": "rows"})


def _admin_change(db_session, admin):
    record_admin_change(
        db_session,
        admin,
        make_starlette_request(),
        service="trino",
        action="update_server",
        changes={"name": "Trino", "basic_auth_password": "hunter2"},
    )


async def test_a_line_holds_what_the_row_does(db_session, regular_user, directory):
    await _call(db_session, regular_user, request_params={"sql": "select 1"})

    (event,) = _events(directory)
    row = db_session.query(AuditLog).one()
    assert event.pop("event") == "mcp_audit"
    assert len(event.pop("event_id")) == 36
    assert event.pop("created_at") == row.created_at.isoformat() + "Z"
    assert event == {name: getattr(row, name) for name in event}
    assert set(event) == set(AuditLog.__table__.c.keys()) - {"id", "created_at"}
    assert (event["username"], event["status"]) == (regular_user.username, "success")


async def test_nothing_is_written_by_default(
    db_session, regular_user, directory, monkeypatch
):
    monkeypatch.setattr(settings, "AUDIT_LOG_DIR", "")
    await _call(db_session, regular_user)

    assert _events(directory) == []


async def test_a_line_survives_a_database_that_cannot_take_the_row(
    db_session, regular_user, directory
):
    with patch.object(
        db_session, "commit", side_effect=OperationalError("", {}, Exception())
    ):
        await _call(db_session, regular_user)

    assert [e["tool_name"] for e in _events(directory)] == ["query"]
    assert db_session.query(AuditLog).count() == 0


async def test_a_call_succeeds_when_its_record_cannot_be_written(
    db_session, regular_user
):
    with patch("mcp_gateway.audit_file._line", side_effect=ValueError):
        await _call(db_session, regular_user)

    assert db_session.query(AuditLog).one().status == "success"


async def test_secrets_are_redacted_and_responses_left_out(
    db_session, regular_user, directory
):
    await _call(db_session, regular_user, request_params={"api_key": "s3cret"})

    (event,) = _events(directory)
    assert event["request_params"] == {"api_key": "[redacted]"}
    assert event["response_data"] is None


async def test_text_from_a_caller_stays_on_one_line_of_valid_json(
    db_session, regular_user, directory
):
    """A forged record, quotes and a character that UTF-8 can't hold."""
    text = 'x\n{"event": "mcp_audit"}\r\u2028 password=a\\"b \ud800'
    await _call(db_session, regular_user, request_params={"sql": text})

    (event,) = _events(directory)
    assert event["request_params"] == {"sql": text.replace("\ud800", "\ufffd")}


async def test_a_number_too_large_for_json_is_written_as_text(
    db_session, regular_user, directory
):
    await log_refusal(
        db_session,
        regular_user,
        "trino",
        "tools/call",
        json.loads('{"name": "query", "arguments": {"limit": [1e400]}}'),
        make_starlette_request(),
        "No access",
    )

    (event,) = _events(directory)
    assert '"limit": ["Infinity"]' in json.dumps(event["request_params"])


async def test_fields_whose_names_become_the_same_are_both_written(
    db_session, regular_user, directory
):
    params = {"label\ufffd": "one", "label\ud800": "two"}
    await _call(db_session, regular_user, request_params=params)

    (event,) = _events(directory)
    assert event["request_params"] == {"label\ufffd": "one", "label\ufffd (2)": "two"}


async def test_a_refused_call_is_written(db_session, regular_user, directory):
    await log_refusal(
        db_session,
        regular_user,
        "trino",
        "tools/call",
        {"name": "query"},
        make_starlette_request(),
        "No access",
    )

    (event,) = _events(directory)
    assert (event["status"], event["error_message"]) == ("unauthorized", "No access")


def test_an_admin_change_is_written_when_it_commits(db_session, admin_user, directory):
    _admin_change(db_session, admin_user)
    assert _events(directory) == []

    db_session.commit()
    db_session.commit()

    (event,) = _events(directory)
    assert (event["method"], event["tool_name"]) == ("admin", "update_server")
    assert event["request_params"]["basic_auth_password"] == "[redacted]"


def test_an_admin_change_that_rolls_back_is_not_written(
    db_session, admin_user, directory
):
    _admin_change(db_session, admin_user)
    db_session.rollback()
    db_session.commit()

    assert _events(directory) == []


async def test_every_event_has_its_own_id(db_session, regular_user, directory):
    for _ in range(3):
        await _call(db_session, regular_user)

    assert len({event["event_id"] for event in _events(directory)}) == 3


async def test_a_day_has_a_file_for_each_process(db_session, regular_user, directory):
    await _call(db_session, regular_user)
    await _call(db_session, regular_user)
    with patch.object(socket, "gethostname", return_value="other"):
        await _call(db_session, regular_user)
    with patch.object(os, "getpid", return_value=0):
        await _call(db_session, regular_user)

    with patch.object(audit_file, "_INSTANCE_ID", "replica"):
        await _call(db_session, regular_user)

    day = db_session.query(AuditLog).first().created_at.date()
    host, pid = socket.gethostname(), os.getpid()
    own = audit_file._INSTANCE_ID  # pylint: disable=protected-access
    assert {p.name: len(p.read_text().splitlines()) for p in directory.iterdir()} == {
        f"mcp_audit_{day}_{host}_{pid}_{own}.jsonl": 2,
        f"mcp_audit_{day}_other_{pid}_{own}.jsonl": 1,
        f"mcp_audit_{day}_{host}_0_{own}.jsonl": 1,
        f"mcp_audit_{day}_{host}_{pid}_replica.jsonl": 1,
    }


async def test_a_line_cut_short_by_a_full_disk_is_taken_back(
    db_session, regular_user, directory
):
    await _call(db_session, regular_user)
    write = os.write
    with patch.object(os, "write", side_effect=lambda fd, data: write(fd, data[:20])):
        await _call(db_session, regular_user)
    await _call(db_session, regular_user)

    assert len(_events(directory)) == 2
    assert db_session.query(AuditLog).count() == 3


def test_a_line_cut_short_does_not_take_another_thread_s_with_it(directory):
    """The second thread would write between the first one's size check and cut."""
    # pylint: disable=protected-access
    path = directory / "file"
    write = os.write
    second = threading.Thread(target=audit_file._append, args=(path, b"whole\n"))

    def cut_short(descriptor, data):
        if data == b"whole\n":
            return write(descriptor, data)
        second.start()
        second.join(0.2)
        return write(descriptor, data[:2])

    with patch.object(os, "write", side_effect=cut_short):
        with pytest.raises(OSError):
            audit_file._append(path, b"cut short\n")
        second.join()

    assert path.read_bytes() == b"whole\n"


def _day_file(directory, days_ago, suffix=""):
    day = datetime.utcnow().date() - timedelta(days=days_ago)
    path = directory / f"mcp_audit_{day}_gw.jsonl{suffix}"
    path.write_bytes(b"{}\n")
    return path


def test_past_days_are_compressed_and_old_ones_deleted(directory, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_FILE_DAYS", 30)
    today, yesterday, past, last, old = (
        _day_file(directory, days) for days in (0, 1, 2, 30, 31)
    )
    _day_file(directory, 31, ".gz")
    other = directory / "notes.txt"
    other.write_text("not ours")

    audit_file.tidy()
    audit_file.tidy()

    assert {path.name for path in directory.iterdir()} == {
        today.name,
        yesterday.name,
        past.name + ".gz",
        last.name + ".gz",
        other.name,
    }
    assert gzip.decompress((directory / (past.name + ".gz")).read_bytes()) == b"{}\n"
    assert not old.exists()


def test_0_days_keeps_files_for_ever(directory, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_FILE_DAYS", 0)
    old = _day_file(directory, 4000)

    audit_file.tidy()

    assert [path.name for path in directory.iterdir()] == [old.name + ".gz"]


def test_a_file_is_never_readable_by_more_users_while_compressed(directory):
    past = _day_file(directory, 5)
    past.chmod(0o600)
    modes = []
    copy = shutil.copyfileobj

    def look(source, target):
        modes.extend(path.stat().st_mode & 0o777 for path in directory.iterdir())
        copy(source, target)

    umask = os.umask(0o022)
    try:
        with patch("shutil.copyfileobj", side_effect=look):
            audit_file.tidy()
    finally:
        os.umask(umask)

    (compressed,) = directory.iterdir()
    assert modes == [0o600, 0o600]
    assert compressed.stat().st_mode & 0o777 == 0o600


def test_a_file_that_cannot_be_tidied_does_not_stop_the_others(directory, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_FILE_DAYS", 30)
    bad_date = directory / "mcp_audit_0000-00-00_gw.jsonl"
    bad_date.touch()
    expired, stuck, later = (_day_file(directory, days) for days in (31, 5, 4))
    copy = shutil.copyfileobj

    def fail_for_one(source, target):
        if source.name == str(stuck):
            raise OSError
        copy(source, target)

    with patch("shutil.copyfileobj", side_effect=fail_for_one):
        audit_file.tidy()

    # Files are tidied in this order, and each comes after one that failed.
    assert bad_date < expired < stuck < later
    assert set(directory.iterdir()) == {
        bad_date,
        stuck,
        later.with_name(later.name + ".gz"),
    }


def test_what_a_killed_gateway_left_behind_is_deleted_after_a_day(directory):
    old, new = directory / ".mcp_audit_old", directory / ".mcp_audit_new"
    old.touch()
    new.touch()
    two_days_ago = (datetime.now() - timedelta(days=2)).timestamp()
    os.utime(old, (two_days_ago, two_days_ago))

    audit_file.tidy()

    assert list(directory.iterdir()) == [new]


def test_the_directory_is_created_at_startup(directory, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_DIR", str(directory / "a" / "b"))

    audit_file.check_directory()

    assert (directory / "a" / "b").is_dir()
    assert not list((directory / "a" / "b").iterdir())


def test_startup_fails_when_the_directory_cannot_be_used(directory, monkeypatch):
    path = directory / "file"
    path.touch()
    monkeypatch.setattr(settings, "AUDIT_LOG_DIR", str(path))

    with pytest.raises(RuntimeError, match="AUDIT_LOG_DIR"):
        audit_file.check_directory()


@pytest.mark.parametrize("call", ["builtins.open", "os.fsync"])
def test_startup_fails_when_the_disk_is_full(directory, call):
    full = OSError(errno.ENOSPC, "No space left on device")
    with patch(call, side_effect=full):
        with pytest.raises(RuntimeError, match="No space left"):
            audit_file.check_directory()

    assert not list(directory.iterdir())


def test_nothing_is_checked_or_tidied_without_a_directory(monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_DIR", "")

    audit_file.check_directory()
    audit_file.tidy()
