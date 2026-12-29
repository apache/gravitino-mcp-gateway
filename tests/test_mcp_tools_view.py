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

"""Reading a server's tools for a UI, GET /api/v1/catalog/mcps/{service}/tools
(mcp_gateway.routes.mcp_server.list_tools_for_viewing): the same access rules,
sign-in and tool filter as for an agent, but not a use of the server.
"""

import io
import json
import time
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import requests
from fastapi import Request

from mcp_gateway.config import settings
from mcp_gateway.main import app
from mcp_gateway.models import AuditLog, MCPUserPermission
from mcp_gateway.oauth.token_manager import TokenManager
from mcp_gateway.oauth_auth import get_user_from_bearer_token
from mcp_gateway.routes import mcp_server, mcp_upstream
from tests.mcp_utils import (
    INVALID,
    SSE,
    TIMED_OUT,
    UNREACHABLE,
    mcp_error,
    mcp_reply,
    mcp_result,
    register_service_account,
)

TOOLS_PATH = "/api/v1/catalog/mcps/trino/tools"


def test_reading_the_tools_for_a_ui_is_not_a_use_of_the_server(
    client, person, mcp_entry, db_session, upstream, list_tools_only, monkeypatch
):
    upstream(mcp_result({"tools": [{"name": "list_catalogs"}, {"name": "drop_table"}]}))
    counted = MagicMock()
    monkeypatch.setattr("mcp_gateway.audit.record_tool_call", counted)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 200
    # The server's tool filter applies, as for an agent.
    assert resp.json() == {"tools": [{"name": "list_catalogs"}]}
    # Nothing in the audit log, and looking at an open server grants nothing.
    assert db_session.query(AuditLog).count() == 0
    assert db_session.query(MCPUserPermission).count() == 0
    counted.assert_not_called()


def test_the_tools_for_a_ui_are_read_from_every_page(
    client, person, mcp_entry, upstream
):
    async def _pages(*_args, **kwargs):
        body = kwargs["json"]
        if body.get("method") != "tools/list":
            return mcp_result({})
        if body["params"].get("cursor"):
            return mcp_result({"tools": [{"name": "b"}]})
        return mcp_result({"tools": [{"name": "a"}], "nextCursor": "2"})

    upstream(_pages)

    resp = client.get(TOOLS_PATH)

    assert resp.json() == {"tools": [{"name": "a"}, {"name": "b"}]}


def test_a_person_without_access_cannot_read_the_tools_and_nothing_is_audited(
    client, person, mcp_entry, db_session, upstream
):
    mcp_entry.requires_approval = True
    db_session.commit()
    backend = upstream()

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 403
    assert "Access denied" in resp.json()["detail"]
    backend.post.assert_not_awaited()
    assert db_session.query(AuditLog).count() == 0


def test_the_tools_of_a_server_the_caller_may_not_see_are_not_found(
    client, person, mcp_entry, db_session, upstream
):
    mcp_entry.admin_only = True
    db_session.commit()
    backend = upstream()

    assert client.get(TOOLS_PATH).status_code == 404
    assert client.get("/api/v1/catalog/mcps/no-such-service/tools").status_code == 404
    backend.post.assert_not_awaited()


def test_reading_the_tools_says_when_the_person_must_connect_first(
    client, as_user, regular_user, mcp_entry, upstream
):
    backend = upstream()
    as_user(regular_user)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 409
    assert resp.json()["detail"].startswith("Not connected to trino")
    backend.post.assert_not_awaited()


@pytest.mark.parametrize(
    "reply, status, detail",
    [
        (mcp_error("server broke"), 502, "server broke"),
        (mcp_reply({}, status=503), 502, "Backend MCP error: 503"),
        (httpx.TimeoutException("slow"), 504, TIMED_OUT),
        (httpx.ConnectError("no route"), 502, UNREACHABLE),
    ],
    ids=["json-rpc error", "http error", "timeout", "unreachable"],
)
def test_a_failed_tools_read_says_why_and_is_not_audited(
    client, person, mcp_entry, db_session, upstream, reply, status, detail
):
    upstream(reply)

    resp = client.get(TOOLS_PATH)

    assert (resp.status_code, resp.json()["detail"]) == (status, detail)
    assert db_session.query(AuditLog).count() == 0


def test_an_admin_can_read_the_tools_of_an_admin_only_server(
    client, as_user, admin_user, _connected, mcp_entry, db_session, upstream
):
    mcp_entry.admin_only = True
    db_session.commit()
    upstream(mcp_result({"tools": [{"name": "a"}]}))
    as_user(admin_user)

    assert client.get(TOOLS_PATH).json() == {"tools": [{"name": "a"}]}


@pytest.mark.parametrize("allowed, status", [(["trino"], 200), (["other"], 403)])
def test_a_service_account_reads_the_tools_only_of_a_server_it_was_granted(
    client, as_user, service_account, mcp_entry, db_session, upstream, allowed, status
):
    register_service_account(db_session, service_account, allowed)
    upstream()
    as_user(service_account)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == status
    assert db_session.query(AuditLog).count() == 0


@pytest.mark.parametrize(
    "expires_in_days, status",
    [(1, 200), (-1, 403)],
    ids=["valid grant", "expired grant"],
)
def test_reading_the_tools_of_a_closed_server_needs_a_valid_grant(
    client, person, mcp_entry, db_session, upstream, expires_in_days, status
):
    mcp_entry.requires_approval = True
    db_session.add(
        MCPUserPermission(
            user_id=person.id,
            mcp_id=mcp_entry.id,
            expires_at=datetime.utcnow() + timedelta(days=expires_in_days),
        )
    )
    db_session.commit()
    upstream()

    assert client.get(TOOLS_PATH).status_code == status


def test_a_server_whose_basic_credentials_are_missing_answers_502(
    client, person, mcp_entry, db_session, upstream
):
    mcp_entry.auth_type = "basic"
    db_session.commit()
    backend = upstream()

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert "Basic auth credentials not configured" in resp.json()["detail"]
    backend.post.assert_not_awaited()


def test_an_invalid_reply_to_a_tools_read_answers_502(
    client, person, mcp_entry, upstream
):
    upstream(mcp_reply("data: still working\n\n", content_type=SSE))

    resp = client.get(TOOLS_PATH)

    assert (resp.status_code, resp.json()["detail"]) == (502, INVALID)


@pytest.mark.parametrize(
    "next_cursor, detail",
    [
        (lambda page: "same", "trino repeated a tools/list cursor"),
        (lambda page: f"page-{page}", "trino listed more than 50 pages of tools"),
    ],
    ids=["repeated cursor", "too many pages"],
)
def test_a_server_that_never_stops_paging_answers_502(
    client, person, mcp_entry, upstream, next_cursor, detail
):
    pages = iter(range(1000))

    async def _pages(*_args, **kwargs):
        if kwargs["json"].get("method") != "tools/list":
            return mcp_result({})
        return mcp_result(
            {"tools": [{"name": "a"}], "nextCursor": next_cursor(next(pages))}
        )

    upstream(_pages)

    resp = client.get(TOOLS_PATH)

    assert (resp.status_code, resp.json()["detail"]) == (502, detail)


def test_tools_on_a_later_page_are_read_when_the_filter_empties_the_first(
    client, person, mcp_entry, upstream, list_tools_only
):
    async def _pages(*_args, **kwargs):
        body = kwargs["json"]
        if body.get("method") != "tools/list":
            return mcp_result({})
        if body["params"].get("cursor"):
            return mcp_result({"tools": [{"name": "list_catalogs"}]})
        return mcp_result({"tools": [{"name": "drop_table"}], "nextCursor": "2"})

    upstream(_pages)

    assert client.get(TOOLS_PATH).json() == {"tools": [{"name": "list_catalogs"}]}


def test_a_service_account_without_downstream_credentials_reads_no_tools(
    client, as_user, service_account, mcp_entry, db_session, upstream, monkeypatch
):
    mcp_entry.service_auth_type = "credential_forward"
    register_service_account(db_session, service_account, ["trino"])
    monkeypatch.setattr(
        mcp_server, "build_credential_forward_headers", AsyncMock(return_value=None)
    )
    backend = upstream()
    as_user(service_account)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert "No downstream credentials" in resp.json()["detail"]
    backend.post.assert_not_awaited()


def test_a_failed_single_sign_on_is_not_a_missing_connection(
    client, as_user, regular_user, mcp_entry, db_session, upstream, monkeypatch
):
    """Connecting can't mend a refused token exchange, so the person isn't told to."""
    mcp_entry.auto_sso_enabled = True
    mcp_entry.audience = "trino-app"
    db_session.commit()
    exchange = AsyncMock(return_value={"success": False, "error": "refused"})
    monkeypatch.setattr(TokenManager, "connect_mcp_with_obo", exchange)
    monkeypatch.setattr(
        TokenManager,
        "get_token",
        lambda self, user_id, service, bearer_token=None: self.get_user_oauth_token(
            user_id, service, gateway_token="gateway-token"
        ),
    )
    backend = upstream()
    as_user(regular_user)

    resp = client.get(TOOLS_PATH)
    proxied = client.post(
        "/mcp/trino", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )

    assert exchange.await_count == 2
    assert resp.status_code == 502
    assert resp.json()["detail"] == (
        "The gateway could not sign in to trino with single sign-on. "
        "Contact your admin."
    )
    # An agent gets the answer it always got.
    assert proxied.status_code == 200
    assert proxied.json()["error"] == {
        "code": -32000,
        "message": "Not connected to trino. Please connect first using: "
        "gravitino-mcp connect trino",
    }
    backend.post.assert_not_awaited()


def test_a_service_account_is_not_told_to_connect(
    client, as_user, service_account, mcp_entry, db_session, upstream
):
    """Only people can connect to a server."""
    mcp_entry.auth_type = "oauth"
    mcp_entry.service_auth_type = None
    register_service_account(db_session, service_account, ["trino"])
    upstream()
    as_user(service_account)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert "no sign-in configured for service accounts" in resp.json()["detail"]


@pytest.mark.parametrize(
    "bad_page",
    [
        {},
        {"tools": None},
        {"tools": {"name": "b"}},
        {"tools": [], "nextCursor": 3},
        {"tools": [], "nextCursor": 0},
        {"tools": [], "nextCursor": ["3"]},
        [],
    ],
    ids=[
        "no tools",
        "null tools",
        "tools not a list",
        "number cursor",
        "zero cursor",
        "list cursor",
        "result not an object",
    ],
)
@pytest.mark.parametrize("bad_page_number", [1, 2])
def test_a_malformed_page_is_an_error_not_a_shorter_list(
    client, person, mcp_entry, upstream, bad_page, bad_page_number
):
    async def _pages(*_args, **kwargs):
        body = kwargs["json"]
        if body.get("method") != "tools/list":
            return mcp_result({})
        if bad_page_number == 1 or body["params"].get("cursor"):
            return mcp_result(bad_page)
        return mcp_result({"tools": [{"name": "a"}], "nextCursor": "2"})

    upstream(_pages)

    resp = client.get(TOOLS_PATH)

    assert (resp.status_code, resp.json()) == (502, {"detail": INVALID})


def test_a_tools_reply_over_the_size_limit_answers_502_and_is_counted(
    client, person, mcp_entry, upstream, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", 2000)
    upstream(mcp_result({"tools": [{"name": "a", "description": "x" * 2000}]}))

    with patch.object(mcp_server, "record_response_refused") as refused:
        resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert "larger than the limit of 2000 bytes" in resp.json()["detail"]
    refused.assert_called_once_with("trino")


@pytest.mark.parametrize("new_session", ["new", None], ids=["session", "no session"])
def test_later_pages_are_read_in_the_session_that_returned_the_first(
    client, person, mcp_entry, monkeypatch, new_session
):
    """A server that forgot the session is initialized once, not for every page."""
    sessions = {(person.id, "trino"): ("old", time.time() + 60)}
    monkeypatch.setattr(mcp_upstream, "_upstream_sessions", sessions)
    calls = []

    def _server(request):
        body = json.loads(request.content)
        session = request.headers.get("mcp-session-id")
        cursor = body.get("params", {}).get("cursor")
        calls.append((body["method"], session, cursor))
        if body["method"] == "initialize":
            headers = {"Mcp-Session-Id": new_session} if new_session else {}
            return httpx.Response(200, headers=headers, json={})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        if session != new_session:
            return httpx.Response(404)
        if cursor:
            return mcp_result({"tools": [{"name": "b"}]})
        # Another request of the same person starts yet another session.
        sessions[(person.id, "trino")] = ("newer", time.time() + 60)
        return mcp_result({"tools": [{"name": "a"}], "nextCursor": "2"})

    backend = httpx.AsyncClient(transport=httpx.MockTransport(_server))
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: backend)

    resp = client.get(TOOLS_PATH)

    assert resp.json() == {"tools": [{"name": "a"}, {"name": "b"}]}
    assert [call for call in calls if call[0] != "notifications/initialized"] == [
        ("tools/list", "old", None),
        ("initialize", None, None),
        ("tools/list", new_session, None),
        ("tools/list", new_session, "2"),
    ]


@pytest.mark.parametrize(
    "reply",
    [
        '{"result": {"tools": [{"name": "a", "inputSchema": {"maximum": NaN}}]}}',
        '{"result": {"tools": [{"name": "a", "description": "\\ud83d"}]}}',
    ],
    ids=["NaN", "lone surrogate"],
)
def test_tools_that_are_not_valid_json_text_answer_502(
    client, person, mcp_entry, upstream, reply
):
    upstream(mcp_reply(reply))

    resp = client.get(TOOLS_PATH)

    assert (resp.status_code, resp.json()) == (502, {"detail": INVALID})


def test_a_servers_error_that_is_not_valid_text_still_answers_502(
    client, person, mcp_entry, upstream
):
    upstream(mcp_error("server broke \ud83d"))

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert resp.json()["detail"].startswith("server broke")


def test_the_size_limit_holds_for_all_pages_together(
    client, person, mcp_entry, upstream, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", 2000)
    pages = iter(range(1000))

    async def _pages(*_args, **kwargs):
        if kwargs["json"].get("method") != "tools/list":
            return mcp_result({})
        tool = {"name": "a", "description": "x" * 700}
        return mcp_result({"tools": [tool], "nextCursor": f"page-{next(pages)}"})

    upstream(_pages)

    resp = client.get(TOOLS_PATH)

    assert resp.status_code == 502
    assert "larger than the limit of 2000 bytes" in resp.json()["detail"]
    assert next(pages) == 3


def _token_reply(content, headers=None):
    """An identity provider's 200 reply to a token exchange."""
    reply = requests.Response()
    reply.status_code = 200
    reply.headers.update(headers or {})
    reply.raw = io.BytesIO(content)
    return reply


@pytest.mark.parametrize(
    "answer",
    [
        _token_reply(b"{}"),
        _token_reply(b"[]"),
        _token_reply(b"<html>Sign in</html>"),
        _token_reply(b'{"access_token": "t", "expires_in": 1000000000000}'),
        requests.exceptions.ChunkedEncodingError("cut short"),
        requests.ConnectionError("no route"),
    ],
    ids=["no token", "list", "HTML", "expires_in too large", "cut short", "no route"],
)
def test_a_token_exchange_that_gives_no_usable_token_answers_502(
    client, regular_user, mcp_entry, db_session, upstream, monkeypatch, answer
):
    mcp_entry.auth_type = "oauth"
    mcp_entry.auto_sso_enabled = True
    mcp_entry.audience = "trino-app"
    db_session.commit()

    def _signed_in(request: Request):
        request.state.bearer_token = "gateway-token"
        return regular_user

    monkeypatch.setitem(
        app.dependency_overrides, get_user_from_bearer_token, _signed_in
    )
    encryption = MagicMock(encrypt=lambda token: token)
    monkeypatch.setattr(
        "mcp_gateway.oauth.token_manager.get_token_encryption",
        AsyncMock(return_value=encryption),
    )
    exchange = MagicMock(side_effect=[answer])
    monkeypatch.setattr("mcp_gateway.oauth.oidc_client.requests.post", exchange)
    backend = upstream()

    resp = client.get(TOOLS_PATH)

    exchange.assert_called_once()
    assert resp.status_code == 502
    assert "with single sign-on" in resp.json()["detail"]
    backend.post.assert_not_awaited()


def test_a_fault_outside_single_sign_on_is_not_blamed_on_it(
    client, person, mcp_entry, db_session, upstream, monkeypatch
):
    """The admin API lets a basic auth server keep the single sign-on flag."""
    mcp_entry.auth_type = "basic"
    mcp_entry.auto_sso_enabled = True
    mcp_entry.basic_auth_username = "gateway"
    mcp_entry.basic_auth_password_encrypted = "encrypted"
    db_session.commit()
    monkeypatch.setattr(
        mcp_server, "get_token_encryption", AsyncMock(side_effect=ValueError("key"))
    )
    upstream()

    with pytest.raises(ValueError, match="key"):
        client.get(TOOLS_PATH)


def test_a_null_error_beside_the_tools_is_not_an_error(
    client, person, mcp_entry, upstream
):
    upstream(mcp_reply({"error": None, "result": {"tools": [{"name": "a"}]}}))

    assert client.get(TOOLS_PATH).json() == {"tools": [{"name": "a"}]}


def test_a_compact_reply_of_exactly_the_limit_is_read(
    client, person, mcp_entry, upstream, monkeypatch
):
    tools = [{"name": f"t{n}", "description": "x"} for n in range(50)]
    reply = json.dumps({"result": {"tools": tools}}, separators=(",", ":"))
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", len(reply))
    upstream(mcp_reply(reply))

    assert client.get(TOOLS_PATH).json() == {"tools": tools}


def test_tools_the_filter_removes_count_toward_the_size_limit(
    client, person, mcp_entry, upstream, list_tools_only, monkeypatch
):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", 2000)
    pages = iter(range(1000))

    async def _pages(*_args, **kwargs):
        if kwargs["json"].get("method") != "tools/list":
            return mcp_result({})
        tool = {"name": "drop_table", "description": "x" * 1200}
        return mcp_result({"tools": [tool], "nextCursor": f"page-{next(pages)}"})

    upstream(_pages)

    assert client.get(TOOLS_PATH).status_code == 502
    assert next(pages) == 2


def test_the_database_connection_is_released_while_the_tools_are_read(
    client, person, mcp_entry, db_session, upstream
):
    in_transaction = []

    async def _tools(*_args, **_kwargs):
        in_transaction.append(db_session.in_transaction())
        return mcp_result({"tools": []})

    upstream(_tools)

    assert client.get(TOOLS_PATH).status_code == 200
    assert in_transaction and not any(in_transaction)
