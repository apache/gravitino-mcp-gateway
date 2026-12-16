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

"""Audit events on standard output (mcp_gateway.audit_events)."""

import json
from unittest.mock import patch

import pytest
from sqlalchemy.exc import OperationalError

from mcp_gateway.audit import AuditLogger, log_refusal, record_admin_change
from mcp_gateway.config import settings
from mcp_gateway.models import AuditLog
from tests.request_utils import make_starlette_request


@pytest.fixture(autouse=True, name="_stdout_on")
def fixture_stdout_on(monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_LOG_STDOUT", True)


def _events(capsys) -> list:
    """Every line on standard output, each of which must be JSON."""
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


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


async def test_an_event_holds_what_the_row_does(db_session, regular_user, capsys):
    await _call(db_session, regular_user, request_params={"sql": "select 1"})

    (event,) = _events(capsys)
    row = db_session.query(AuditLog).one()
    assert event.pop("event") == "mcp_audit"
    assert len(event.pop("event_id")) == 36
    assert event.pop("created_at") == row.created_at.isoformat() + "Z"
    assert event == {name: getattr(row, name) for name in event}
    assert set(event) == set(AuditLog.__table__.c.keys()) - {"id", "created_at"}
    assert (event["username"], event["status"]) == (regular_user.username, "success")


async def test_nothing_is_written_by_default(
    db_session, regular_user, capsys, monkeypatch
):
    monkeypatch.setattr(settings, "AUDIT_LOG_STDOUT", False)
    await _call(db_session, regular_user)

    assert _events(capsys) == []


async def test_an_event_survives_a_database_that_cannot_take_the_row(
    db_session, regular_user, capsys
):
    with patch.object(
        db_session, "commit", side_effect=OperationalError("", {}, Exception())
    ):
        await _call(db_session, regular_user)

    assert [e["tool_name"] for e in _events(capsys)] == ["query"]
    assert db_session.query(AuditLog).count() == 0


async def test_a_call_succeeds_when_its_event_cannot_be_written(
    db_session, regular_user
):
    with patch("mcp_gateway.audit_events._line", side_effect=ValueError):
        await _call(db_session, regular_user)

    assert db_session.query(AuditLog).one().status == "success"


async def test_secrets_are_redacted_and_responses_left_out(
    db_session, regular_user, capsys
):
    await _call(db_session, regular_user, request_params={"api_key": "s3cret"})

    (event,) = _events(capsys)
    assert event["request_params"] == {"api_key": "[redacted]"}
    assert event["response_data"] is None


async def test_text_from_a_caller_stays_on_one_line_of_valid_json(
    db_session, regular_user, capsys
):
    """A forged record, quotes and characters that UTF-8 can't hold."""
    text = 'x\n{"event": "mcp_audit"}\r\u2028 password=a\\"b \ud800'
    await _call(db_session, regular_user, request_params={"sql": text})

    (event,) = _events(capsys)
    assert event["request_params"] == {"sql": text}


async def test_a_refused_call_is_written(db_session, regular_user, capsys):
    await log_refusal(
        db_session,
        regular_user,
        "trino",
        "tools/call",
        {"name": "query"},
        make_starlette_request(),
        "No access",
    )

    (event,) = _events(capsys)
    assert (event["status"], event["error_message"]) == ("unauthorized", "No access")


def test_an_admin_change_is_written_when_it_commits(db_session, admin_user, capsys):
    _admin_change(db_session, admin_user)
    assert _events(capsys) == []

    db_session.commit()
    db_session.commit()

    (event,) = _events(capsys)
    assert (event["method"], event["tool_name"]) == ("admin", "update_server")
    assert event["request_params"]["basic_auth_password"] == "[redacted]"


def test_an_admin_change_that_rolls_back_is_not_written(db_session, admin_user, capsys):
    _admin_change(db_session, admin_user)
    db_session.rollback()
    db_session.commit()

    assert _events(capsys) == []


async def test_every_event_has_its_own_id(db_session, regular_user, capsys):
    for _ in range(3):
        await _call(db_session, regular_user)

    assert len({event["event_id"] for event in _events(capsys)}) == 3
