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

"""MCP proxy handlers for Code mode (``tools/list`` and ``run_code``)."""

import asyncio
import json
import logging
import time
from typing import Awaitable, Callable, Optional

from fastapi import Request
from fastapi.responses import JSONResponse

from ..audit import CANCELLED, AuditLogger, log_refusal, tool_call_failure
from ..code_mode import (
    RUN_CODE_TOOL_NAME,
    CodeModeError,
    build_run_code_tool,
    run_sandboxed_code,
)
from ..config import settings
from ..database import SessionLocal
from ..metrics import metric_method, record_response_refused
from ..models import MCPCatalog, User
from ..oauth_auth import get_passthrough_forward_headers, get_workload_forward_headers
from .mcp_upstream import (
    ResponseTooLargeError,
    post_to_upstream,
    read_jsonrpc_message,
    tool_allowed,
)

logger = logging.getLogger(__name__)


def _rpc_error(request_id, code: int, message: str, status_code: int) -> JSONResponse:
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        },
        status_code=status_code,
    )


async def list_code_mode_tools(  # pylint: disable=too-many-arguments
    request: Request,
    current_user: User,
    mcp: MCPCatalog,
    auth_headers: dict,
    request_id,
    params: dict,
    read_all_tools_fn: Callable[..., Awaitable[list]],
) -> JSONResponse:
    """Return the single ``run_code`` tool typed from the caller's authorized tools."""
    service = mcp.service_id
    audit_db = SessionLocal()
    try:
        async with AuditLogger.track_tool_call(
            audit_db,
            current_user,
            service,
            "tools/list",
            method="tools/list",
            request_params=params,
            request=request,
            metric_name="tools/list",
        ) as tracker:
            tools = await read_all_tools_fn(request, current_user, mcp, auth_headers)
            result = {"tools": [build_run_code_tool(tools)]}
            tracker.set_response(result)
            return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": result})
    except ResponseTooLargeError:
        record_response_refused(service)
        return _rpc_error(request_id, -32603, "Upstream response too large", 502)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning("Code mode tools/list failed for %s: %s", service, exc)
        return _rpc_error(
            request_id, -32603, f"Upstream error: {type(exc).__name__}", 502
        )
    finally:
        audit_db.close()


async def _record_audit(  # pylint: disable=too-many-arguments
    user: User,
    service: str,
    tool_name: str,
    request_params: dict,
    request: Request,
    *,
    response_data: Optional[dict] = None,
    status: str = "success",
    error_message: Optional[str] = None,
    duration_ms: int = 0,
) -> None:
    """Write one Code mode audit row on a short-lived DB session."""
    audit_db = SessionLocal()
    try:
        await AuditLogger.log_tool_call(
            db=audit_db,
            user=user,
            service=service,
            tool_name=tool_name,
            method="tools/call",
            metric_name=metric_method("tools/call"),
            request_params=request_params,
            request_headers=get_workload_forward_headers(request) or None,
            response_data=response_data,
            status=status,
            error_message=error_message,
            duration_ms=duration_ms,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            client_id=getattr(request.state, "client_id", None),
        )
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Failed to write Code mode audit log")
    finally:
        audit_db.close()


async def _call_one_upstream_tool(  # pylint: disable=too-many-arguments,too-many-locals
    http_client,
    request: Request,
    current_user: User,
    mcp: MCPCatalog,
    auth_headers: dict,
    call_id: str,
    tool_name: str,
    args: dict,
):
    """Authorize, invoke, and audit one upstream tool call from ``run_code``."""
    service = mcp.service_id
    call_params = {"name": tool_name, "arguments": args}
    if not tool_allowed(service, tool_name):
        reason = f"Tool '{tool_name}' is not available on {service}."
        refusal_db = SessionLocal()
        try:
            await log_refusal(
                refusal_db,
                current_user,
                service,
                "tools/call",
                call_params,
                request,
                reason,
            )
        finally:
            refusal_db.close()
        raise PermissionError(reason)

    call_start = time.time()
    body = {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": call_params,
    }
    headers = {
        **get_workload_forward_headers(request),
        **get_passthrough_forward_headers(request),
        **auth_headers,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    try:
        response = await post_to_upstream(
            http_client, mcp.mcp_url, body, headers, current_user.id, service
        )
        response.raise_for_status()
        if len(response.content) > settings.MAX_RESPONSE_BYTES:
            record_response_refused(service)
            raise ResponseTooLargeError()
        reply = {"jsonrpc": "2.0", "id": call_id, **read_jsonrpc_message(response)}
    except Exception as exc:
        await _record_audit(
            current_user,
            service,
            tool_name,
            call_params,
            request,
            status="error",
            error_message=type(exc).__name__,
            duration_ms=int((time.time() - call_start) * 1000),
        )
        raise

    failure = tool_call_failure(reply)
    await _record_audit(
        current_user,
        service,
        tool_name,
        call_params,
        request,
        response_data=None if failure else reply,
        status="error" if failure else "success",
        error_message=failure,
        duration_ms=int((time.time() - call_start) * 1000),
    )
    if failure:
        raise RuntimeError(failure)
    return reply.get("result")


async def execute_run_code(  # pylint: disable=too-many-arguments,too-many-locals
    request: Request,
    current_user: User,
    mcp: MCPCatalog,
    auth_headers: dict,
    request_id,
    params: dict,
    *,
    read_all_tools_fn: Callable[..., Awaitable[list]],
    http_client_fn: Callable,
) -> JSONResponse:
    """Execute ``run_code`` in the sandbox, routing upstream calls through auth and audit."""
    service = mcp.service_id
    start_time = time.time()
    arguments = params.get("arguments")
    code = arguments.get("code") if isinstance(arguments, dict) else None
    call_seq = 0

    try:
        tools = await read_all_tools_fn(request, current_user, mcp, auth_headers)
    except ResponseTooLargeError:
        record_response_refused(service)
        return _rpc_error(request_id, -32603, "Upstream response too large", 502)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return _rpc_error(
            request_id, -32603, f"Upstream error: {type(exc).__name__}", 502
        )

    tool_names = [t["name"] for t in tools if isinstance(t.get("name"), str)]

    async def _call_upstream_tool(tool_name: str, args: dict):
        nonlocal call_seq
        call_seq += 1
        return await _call_one_upstream_tool(
            http_client_fn(),
            request,
            current_user,
            mcp,
            auth_headers,
            f"code-{request_id}-{call_seq}",
            tool_name,
            args,
        )

    try:
        output = await run_sandboxed_code(code, tool_names, _call_upstream_tool)
        result = {
            "content": [
                {"type": "text", "text": json.dumps(output, ensure_ascii=False)}
            ],
            "isError": False,
        }
        await _record_audit(
            current_user,
            service,
            RUN_CODE_TOOL_NAME,
            params,
            request,
            response_data=result,
            status="success",
            duration_ms=int((time.time() - start_time) * 1000),
        )
        return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": result})
    except asyncio.CancelledError:
        await asyncio.shield(
            _record_audit(
                current_user,
                service,
                RUN_CODE_TOOL_NAME,
                params,
                request,
                status="cancelled",
                error_message=CANCELLED,
                duration_ms=int((time.time() - start_time) * 1000),
            )
        )
        raise
    except CodeModeError as exc:
        result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        await _record_audit(
            current_user,
            service,
            RUN_CODE_TOOL_NAME,
            params,
            request,
            response_data=result,
            status="error",
            error_message=str(exc),
            duration_ms=int((time.time() - start_time) * 1000),
        )
        return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": result})


async def handle_code_mode(  # pylint: disable=too-many-arguments
    request: Request,
    current_user: User,
    mcp: MCPCatalog,
    auth_headers: dict,
    request_id,
    method: str,
    params: dict,
    *,
    read_all_tools_fn: Callable[..., Awaitable[list]],
    http_client_fn: Callable,
) -> Optional[JSONResponse]:
    """Handle ``tools/list`` or ``run_code`` when Code mode is enabled."""
    if not settings.CODE_MODE_ENABLED:
        return None
    if method == "tools/list":
        return await list_code_mode_tools(
            request,
            current_user,
            mcp,
            auth_headers,
            request_id,
            params,
            read_all_tools_fn,
        )
    if method == "tools/call" and params.get("name") == RUN_CODE_TOOL_NAME:
        return await execute_run_code(
            request,
            current_user,
            mcp,
            auth_headers,
            request_id,
            params,
            read_all_tools_fn=read_all_tools_fn,
            http_client_fn=http_client_fn,
        )
    return None
