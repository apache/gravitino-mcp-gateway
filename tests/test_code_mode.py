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

"""Tests for Code mode (mcp_gateway.code_mode and /mcp/{service} integration)."""

import asyncio
import json
from unittest.mock import AsyncMock

import httpx
import pytest

from mcp_gateway.code_mode import (
    CodeModeLimitError,
    build_run_code_tool,
    generate_js_interface,
    run_sandboxed_code,
)
from mcp_gateway.config import settings
from mcp_gateway.models import AuditLog, MCPCatalog, MCPUserPermission
from mcp_gateway.routes import mcp_code_mode, mcp_server
from tests.mcp_utils import mcp_result
from tests.request_utils import make_starlette_request


def _mock_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture(name="code_mode_mcp")
def fixture_code_mode_mcp(db_session, regular_user, monkeypatch):
    monkeypatch.setattr(settings, "CODE_MODE_ENABLED", True)
    monkeypatch.setattr(
        settings,
        "MCP_TOOL_FILTERS",
        {"trino": ["list_", "get_"]},
    )
    monkeypatch.setattr(mcp_server, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(mcp_code_mode, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )
    monkeypatch.setattr(db_session, "close", lambda: None)

    mcp = MCPCatalog(
        service_id="trino",
        name="Trino",
        mcp_url="https://upstream.example.com/mcp",
        is_active=True,
    )
    db_session.add(mcp)
    db_session.commit()
    db_session.add(MCPUserPermission(user_id=regular_user.id, mcp_id=mcp.id))
    db_session.commit()
    return mcp


def test_generate_js_interface_and_run_code_tool():
    tools = [
        {
            "name": "list_databases",
            "description": "List databases",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "catalog": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["catalog"],
            },
        }
    ]
    ts = generate_js_interface(tools)
    assert "interface McpTools" in ts
    assert "list_databases(args?: {" in ts
    assert "catalog: string;" in ts
    assert "limit?: number;" in ts

    tool = build_run_code_tool(tools)
    assert tool["name"] == "run_code"
    assert "list_databases" in tool["description"]
    assert tool["inputSchema"]["required"] == ["code"]


def test_default_mode_keeps_normal_tool_listing(
    client, db_session, regular_user, as_user, monkeypatch
):
    monkeypatch.setattr(settings, "CODE_MODE_ENABLED", False)
    mcp = MCPCatalog(
        service_id="trino",
        name="Trino",
        mcp_url="https://upstream.example.com/mcp",
        is_active=True,
    )
    db_session.add(mcp)
    db_session.commit()
    db_session.add(MCPUserPermission(user_id=regular_user.id, mcp_id=mcp.id))
    db_session.commit()
    as_user(regular_user)

    http_client = _mock_client(
        lambda request: mcp_result(
            {"tools": [{"name": "list_databases", "inputSchema": {"type": "object"}}]}
        )
    )
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: http_client)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )

    resp = client.post(
        "/mcp/trino", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert resp.status_code == 200
    assert [t["name"] for t in resp.json()["result"]["tools"]] == ["list_databases"]


def test_code_mode_tools_list_exposes_only_authorized_tools(
    client, code_mode_mcp, regular_user, as_user, monkeypatch
):
    as_user(regular_user)
    http_client = _mock_client(
        lambda request: mcp_result(
            {
                "tools": [
                    {"name": "list_databases", "inputSchema": {"type": "object"}},
                    {"name": "drop_table", "inputSchema": {"type": "object"}},
                ]
            }
        )
    )
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: http_client)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )

    resp = client.post(
        "/mcp/trino", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert resp.status_code == 200
    tools = resp.json()["result"]["tools"]
    assert [t["name"] for t in tools] == ["run_code"]
    assert "list_databases" in tools[0]["description"]
    assert "drop_table" not in tools[0]["description"]


def test_code_mode_multi_tool_workflow_and_audit(
    client, code_mode_mcp, db_session, regular_user, as_user, monkeypatch
):
    as_user(regular_user)
    tools_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "tools": [
                {"name": "list_databases", "inputSchema": {"type": "object"}},
                {
                    "name": "get_tables",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"db": {"type": "string"}},
                        "required": ["db"],
                    },
                },
            ]
        },
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        method = payload["method"]
        if method == "tools/list":
            return mcp_result(tools_payload["result"])
        if method == "tools/call":
            name = payload["params"]["name"]
            if name == "list_databases":
                return mcp_result({"dbs": ["sales", "tmp"]})
            if name == "get_tables":
                db = payload["params"]["arguments"]["db"]
                return mcp_result({"tables": [f"{db}.orders"]})
        raise AssertionError(f"Unexpected call: {payload}")

    http_client = _mock_client(_handler)
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: http_client)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )

    script = """
    const { dbs } = await mcp.list_databases({});
    const nonTmp = dbs.filter((d) => d !== "tmp");
    const tables = await mcp.get_tables({ db: nonTmp[0] });
    return { db: nonTmp[0], tables: tables.tables };
    """
    resp = client.post(
        "/mcp/trino",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "run_code", "arguments": {"code": script}},
        },
    )
    assert resp.status_code == 200
    body = resp.json()["result"]
    assert body["isError"] is False
    assert json.loads(body["content"][0]["text"]) == {
        "db": "sales",
        "tables": ["sales.orders"],
    }

    rows = db_session.query(AuditLog).order_by(AuditLog.id).all()
    assert [(r.tool_name, r.status) for r in rows] == [
        ("list_databases", "success"),
        ("get_tables", "success"),
        ("run_code", "success"),
    ]


def test_code_mode_denies_unauthorized_tool_and_audits_refusal(
    client, code_mode_mcp, db_session, regular_user, as_user, monkeypatch
):
    as_user(regular_user)
    http_client = _mock_client(
        lambda request: mcp_result(
            {"tools": [{"name": "list_databases", "inputSchema": {"type": "object"}}]}
        )
    )
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: http_client)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )

    resp = client.post(
        "/mcp/trino",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "run_code",
                "arguments": {"code": "return await mcp.drop_table({});"},
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()["result"]
    assert body["isError"] is True
    assert "not available on trino" in body["content"][0]["text"]

    rows = db_session.query(AuditLog).order_by(AuditLog.id).all()
    assert [(r.tool_name, r.status) for r in rows] == [
        ("drop_table", "unauthorized"),
        ("run_code", "error"),
    ]


async def test_sandbox_isolates_host_apis():
    async def _noop(_name, _args):
        return {}

    result = await run_sandboxed_code(
        """
        return {
            hasProcess: typeof process !== "undefined",
            hasRequire: typeof require !== "undefined",
            hasFetch: typeof fetch !== "undefined",
            hasGlobal: typeof global !== "undefined",
        };
        """,
        [],
        _noop,
    )
    assert result == {
        "hasProcess": False,
        "hasRequire": False,
        "hasFetch": False,
        "hasGlobal": False,
    }


async def test_sandbox_enforces_tool_call_output_and_timeout_limits():
    async def _echo(_name, args):
        return {"ok": True, "args": args}

    with pytest.raises(CodeModeLimitError, match="Tool call limit exceeded"):
        await run_sandboxed_code(
            "await mcp.a(); await mcp.a(); await mcp.a(); return 1;",
            ["a"],
            _echo,
            max_tool_calls=2,
        )

    with pytest.raises(CodeModeLimitError, match="Output size limit exceeded"):
        await run_sandboxed_code(
            "return 'x'.repeat(2048);",
            [],
            _echo,
            max_output_bytes=1024,
        )

    with pytest.raises(CodeModeLimitError, match="timed out"):
        await run_sandboxed_code(
            "while (true) {}",
            [],
            _echo,
            timeout_seconds=0.3,
            cpu_seconds=5,
        )


async def test_code_mode_cancellation_audits_cancelled(
    code_mode_mcp, db_session, regular_user, monkeypatch
):
    async def _handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload["method"] == "tools/list":
            return mcp_result(
                {
                    "tools": [
                        {"name": "list_databases", "inputSchema": {"type": "object"}}
                    ]
                }
            )
        await asyncio.sleep(10)
        return mcp_result({})

    http_client = _mock_client(_handler)
    monkeypatch.setattr(mcp_server, "_get_mcp_http_client", lambda: http_client)
    monkeypatch.setattr(
        mcp_server, "ensure_upstream_session", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        mcp_server, "_upstream_auth_headers", AsyncMock(return_value={})
    )

    task = asyncio.create_task(
        mcp_code_mode.execute_run_code(
            make_starlette_request(method="POST", path="/mcp/trino"),
            regular_user,
            code_mode_mcp,
            {},
            1,
            {
                "name": "run_code",
                "arguments": {"code": "return await mcp.list_databases({});"},
            },
            read_all_tools_fn=mcp_server._read_all_tools,  # pylint: disable=protected-access
            http_client_fn=lambda: http_client,
        )
    )
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    rows = db_session.query(AuditLog).order_by(AuditLog.id).all()
    assert any(r.tool_name == "run_code" and r.status == "cancelled" for r in rows)
