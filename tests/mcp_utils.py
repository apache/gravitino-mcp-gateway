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

"""What the tests of calls to MCP servers share: the servers' replies, the gateway's
errors for replies it can't use, and registering a service account."""

import json

import httpx

from mcp_gateway.config import settings
from mcp_gateway.models import ServiceAccountCredentials

SSE = "text/event-stream"
TIMED_OUT = f"Backend MCP timeout after {settings.MCP_TOOL_CALL_TIMEOUT}s"
UNREACHABLE = "Backend MCP connection error: the server could not be reached"
INVALID = "Backend MCP returned an invalid response"


def mcp_reply(payload, *, content_type="application/json", status=200):
    """An MCP server's reply; a string payload is sent as it is."""
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return httpx.Response(
        status,
        headers={"Content-Type": content_type},
        content=text.encode(),
        request=httpx.Request("POST", "http://trino-mcp:8080/mcp"),
    )


def mcp_result(result):
    return mcp_reply({"jsonrpc": "2.0", "id": 1, "result": result})


def mcp_error(message):
    return mcp_reply(
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}
    )


def register_service_account(db, service_account, allowed):
    db.add(
        ServiceAccountCredentials(
            service_account_id=service_account.id,
            provider="google",
            service_account_name="svc-test@example.iam.gserviceaccount.com",
            allowed_services=allowed,
            created_by=service_account.id,
        )
    )
    db.commit()
