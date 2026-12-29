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

"""How much of an MCP server's reply the gateway reads (mcp_upstream._post)."""

import gzip
import json
import time

import httpx
import pytest

from mcp_gateway.config import settings
from mcp_gateway.routes import mcp_upstream
from mcp_gateway.routes.mcp_upstream import ResponseTooLargeError, post_to_upstream

URL = "http://trino-mcp:8080/mcp"
LIMIT = 2000


@pytest.fixture(autouse=True)
def fixture_limit(monkeypatch):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", LIMIT)


@pytest.fixture(name="sessions", autouse=True)
def fixture_sessions(monkeypatch):
    """The cache of sessions with MCP servers, empty at first."""
    sessions = {}
    monkeypatch.setattr(mcp_upstream, "_upstream_sessions", sessions)
    return sessions


async def _call(answer, headers=None):
    """What post_to_upstream makes of the ``answer`` of an MCP server."""
    transport = httpx.MockTransport(answer)
    async with httpx.AsyncClient(transport=transport) as client:
        return await post_to_upstream(client, URL, {"id": 1}, headers or {}, 7, "trino")


@pytest.mark.asyncio
async def test_a_reply_of_exactly_the_limit_is_passed_on():
    resp = await _call(lambda _: httpx.Response(200, content=b"x" * LIMIT))

    assert resp.content == b"x" * LIMIT


@pytest.mark.asyncio
async def test_a_reply_one_byte_over_the_limit_is_refused():
    with pytest.raises(ResponseTooLargeError, match=f"limit of {LIMIT} bytes"):
        await _call(lambda _: httpx.Response(200, content=b"x" * (LIMIT + 1)))


@pytest.mark.asyncio
async def test_reading_stops_at_the_limit():
    """A server that never stops sending can't fill the gateway's memory."""
    sent = []

    async def endless():
        while True:
            sent.append(500)
            yield b"x" * 500

    with pytest.raises(ResponseTooLargeError):
        await _call(lambda _: httpx.Response(200, content=endless()))

    assert sum(sent) == LIMIT + 500


@pytest.mark.asyncio
async def test_a_compressed_reply_is_measured_uncompressed():
    small = gzip.compress(b"x" * (LIMIT * 10))
    assert len(small) < LIMIT

    with pytest.raises(ResponseTooLargeError):
        await _call(
            lambda _: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, content=small
            )
        )


@pytest.mark.asyncio
async def test_a_compressed_reply_within_the_limit_can_be_read():
    message = {"jsonrpc": "2.0", "id": 1, "result": {}}
    headers = {"Content-Encoding": "gzip", "Mcp-Session-Id": "s1"}

    resp = await _call(
        lambda _: httpx.Response(
            200, headers=headers, content=gzip.compress(json.dumps(message).encode())
        )
    )

    assert mcp_upstream.read_jsonrpc_message(resp) == message
    assert resp.headers["mcp-session-id"] == "s1"


@pytest.mark.asyncio
async def test_a_header_that_is_not_ascii_is_kept():
    name = "café".encode()

    resp = await _call(
        lambda _: httpx.Response(200, headers=[(b"X-Name", name)], json={"id": 1})
    )

    assert (b"X-Name", name) in resp.headers.raw
    assert resp.json() == {"id": 1}


def _restarted_server(not_found, answer):
    """A server that forgot the session "old": how it answers, and the calls it got.

    It replies ``not_found`` to a call in that session and ``answer`` to others.
    """
    calls = []

    def reply(request):
        method = json.loads(request.content).get("method")
        if method == "initialize":
            return httpx.Response(200, headers={"Mcp-Session-Id": "new"}, json={})
        if method == "notifications/initialized":
            return httpx.Response(202)
        calls.append(request.headers.get("mcp-session-id"))
        return not_found if calls[-1] == "old" else answer

    return reply, calls


@pytest.mark.asyncio
async def test_the_limit_holds_for_the_call_repeated_with_a_new_session():
    reply, calls = _restarted_server(
        httpx.Response(404), httpx.Response(200, content=b"x" * (LIMIT + 1))
    )

    with pytest.raises(ResponseTooLargeError):
        await _call(reply, {"Mcp-Session-Id": "old"})

    assert calls == ["old", "new"]


@pytest.mark.asyncio
async def test_a_404_over_the_limit_still_starts_a_new_session(sessions):
    """Or every call would fail until the forgotten session leaves the cache."""
    sessions[(7, "trino")] = ("old", time.time() + 60)
    reply, calls = _restarted_server(
        httpx.Response(404, content=b"x" * (LIMIT + 1)),
        httpx.Response(200, json={"id": 1}),
    )

    resp = await _call(reply, {"Mcp-Session-Id": "old"})

    assert resp.json() == {"id": 1}
    assert calls == ["old", "new"]
    assert sessions[(7, "trino")][0] == "new"


@pytest.mark.asyncio
async def test_an_initialize_reply_over_the_limit_counts_as_failed():
    message = {"jsonrpc": "2.0", "id": 0, "result": {"instructions": "x" * LIMIT}}
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, headers={"Mcp-Session-Id": "s1"}, json=message)
    )
    async with httpx.AsyncClient(transport=transport) as client:
        session = await mcp_upstream.ensure_upstream_session(
            client, URL, {}, {}, 7, "trino"
        )

    assert session is None
