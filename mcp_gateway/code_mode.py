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

"""Code mode: typed JS interface generation and isolated sandbox execution."""

import asyncio
import json
import os
import re
import shutil
import signal
import tempfile
from typing import Any, Awaitable, Callable, Optional

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX
    resource = None  # type: ignore[assignment]

from .config import settings

RUN_CODE_TOOL_NAME = "run_code"
_VALID_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

# Runs inside `node --permission --max-old-space-size=<MB>` with an empty env.
# User code executes inside `vm.createContext` with `codeGeneration` disabled
# and only `mcp` exposed (no `process`, `require`, `fetch`, `fs`, or globals).
_RUNNER_JS = r"""
const readline = require("readline");
const vm = require("vm");

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const lineQueue = [];
const waiters = [];

rl.on("line", (line) => {
  if (waiters.length > 0) {
    waiters.shift()(line);
  } else {
    lineQueue.push(line);
  }
});

rl.on("close", () => {
  while (waiters.length > 0) {
    waiters.shift()(null);
  }
});

function nextLine() {
  if (lineQueue.length > 0) {
    return Promise.resolve(lineQueue.shift());
  }
  return new Promise((resolve) => waiters.push(resolve));
}

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

(async () => {
  const initRaw = await nextLine();
  if (!initRaw) {
    send({ type: "done", ok: false, error: "Missing initialization payload" });
    return;
  }
  const init = JSON.parse(initRaw);
  let nextId = 1;
  const pending = new Map();

  async function callTool(name, args) {
    const id = nextId++;
    const p = new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
    send({ type: "call", id, tool: name, args: args === undefined ? {} : args });
    return p;
  }

  const mcpBase = Object.create(null);
  for (const name of init.tools || []) {
    mcpBase[name] = (args) => callTool(name, args);
  }
  const mcp = new Proxy(mcpBase, {
    get(target, prop) {
      if (typeof prop === "string" && !(prop in target)) {
        return (args) => callTool(prop, args);
      }
      return target[prop];
    },
  });

  const sandbox = Object.create(null);
  sandbox.mcp = mcp;
  sandbox.console = Object.freeze({
    log: () => {},
    warn: () => {},
    error: () => {},
  });

  const context = vm.createContext(sandbox, {
    codeGeneration: { strings: false, wasm: false },
  });

  const wrapped = `(async () => {\n${init.code}\n})()`;
  const runPromise = vm.runInContext(wrapped, context);

  const pump = (async () => {
    while (true) {
      const raw = await nextLine();
      if (raw === null) break;
      const msg = JSON.parse(raw);
      if (msg.type === "result" && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.ok) {
          resolve(msg.value);
        } else {
          reject(new Error(msg.error || "Tool call failed"));
        }
      }
    }
  })();

  try {
    const value = await runPromise;
    send({ type: "done", ok: true, value: value === undefined ? null : value });
  } catch (err) {
    const message = err && err.message ? String(err.message) : String(err);
    send({ type: "done", ok: false, error: message });
  } finally {
    rl.close();
    await pump.catch(() => {});
  }
})();
"""


class CodeModeError(Exception):
    """Raised when sandboxed code execution fails."""


class CodeModeLimitError(CodeModeError):
    """Raised when a per-run resource or output limit is exceeded."""


_PRIMITIVE_TS = {
    "string": "string",
    "number": "number",
    "integer": "number",
    "boolean": "boolean",
    "null": "null",
}


def _schema_to_ts(schema: Any, indent: int = 0) -> str:
    """Convert a JSON Schema node into a concise TypeScript type string."""
    if not isinstance(schema, dict):
        return "unknown"
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return " | ".join(json.dumps(v) for v in schema["enum"])
    for key in ("anyOf", "oneOf"):
        if isinstance(schema.get(key), list) and schema[key]:
            return " | ".join(_schema_to_ts(s, indent) for s in schema[key])

    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        return " | ".join(
            _schema_to_ts({**schema, "type": t}, indent) for t in schema_type
        )
    ts_type = _PRIMITIVE_TS.get(schema_type)
    if ts_type is None and schema_type == "array":
        ts_type = f"Array<{_schema_to_ts(schema.get('items'), indent)}>"
    elif ts_type is None and (schema_type == "object" or "properties" in schema):
        ts_type = _object_to_ts(schema, indent)
    return ts_type or "unknown"


def _object_to_ts(schema: dict, indent: int) -> str:
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return "Record<string, unknown>"
    required = set(schema.get("required") or [])
    pad = "  " * (indent + 1)
    close_pad = "  " * indent
    lines = ["{"]
    for prop_name, prop_schema in props.items():
        opt = "" if prop_name in required else "?"
        key_str = prop_name if _VALID_IDENT.match(prop_name) else json.dumps(prop_name)
        prop_type = _schema_to_ts(prop_schema, indent + 1)
        lines.append(f"{pad}{key_str}{opt}: {prop_type};")
    lines.append(f"{close_pad}}}")
    return "\n".join(lines)


def _format_tool_member(tool: dict) -> str:
    """Format one MCP tool as a typed TypeScript method signature."""
    name = tool.get("name", "")
    description = (tool.get("description") or "").strip().replace("*/", "* /")
    schema = tool.get("inputSchema") or {"type": "object"}
    ts_args = _schema_to_ts(schema, indent=1)
    method_name = name if _VALID_IDENT.match(name) else json.dumps(name)
    doc = f"  /** {description} */\n" if description else ""
    return f"{doc}  {method_name}(args?: {ts_args}): Promise<unknown>;"


def generate_js_interface(tools: list[dict]) -> str:
    """Generate a typed TypeScript/JavaScript interface from authorized MCP tools."""
    members = "\n".join(_format_tool_member(tool) for tool in tools)
    body = f"\n{members}\n" if members else ""
    return f"interface McpTools {{{body}}}\ndeclare const mcp: McpTools;"


def build_run_code_tool(tools: list[dict]) -> dict:
    """Build the single ``run_code`` MCP tool definition for Code mode."""
    interface = generate_js_interface(tools)
    description = (
        "Execute a JavaScript snippet in an isolated sandbox to compose one or more "
        "authorized MCP tool calls (`await mcp.<toolName>(args)`) and `return` the "
        "final JSON-serializable result.\n\n"
        "```ts\n"
        f"{interface}\n"
        "```"
    )
    return {
        "name": RUN_CODE_TOOL_NAME,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": (
                        "Async JavaScript function body using `mcp` tool methods "
                        "and returning the final result."
                    ),
                }
            },
            "required": ["code"],
        },
    }


def _find_node_bin(node_bin: Optional[str] = None) -> str:
    resolved = node_bin or settings.CODE_MODE_NODE_BIN or shutil.which("node")
    if not resolved or not os.path.exists(resolved):
        raise CodeModeError(
            "Code mode requires Node.js (`node`) on PATH or CODE_MODE_NODE_BIN."
        )
    return resolved


def _cpu_limit_preexec(cpu_seconds: int) -> Optional[Callable[[], None]]:
    if resource is None:  # pragma: no cover
        return None

    def _set_limits() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))

    return _set_limits


async def _terminate(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()


async def _handle_call_message(
    proc: asyncio.subprocess.Process,
    msg: dict,
    call_tool_fn: Callable[[str, dict], Awaitable[Any]],
) -> None:
    assert proc.stdin is not None
    req_id = msg.get("id")
    tool_name = msg.get("tool")
    args = msg.get("args") if isinstance(msg.get("args"), dict) else {}
    try:
        result = await call_tool_fn(tool_name, args)
        reply = {"type": "result", "id": req_id, "ok": True, "value": result}
    except Exception as exc:  # pylint: disable=broad-exception-caught
        reply = {"type": "result", "id": req_id, "ok": False, "error": str(exc)}
    proc.stdin.write((json.dumps(reply) + "\n").encode("utf-8"))
    await proc.stdin.drain()


async def _drive_sandbox(
    proc: asyncio.subprocess.Process,
    code: str,
    tool_names: list[str],
    call_tool_fn: Callable[[str, dict], Awaitable[Any]],
    *,
    max_tool_calls: int,
    max_output_bytes: int,
) -> Any:
    assert proc.stdin is not None and proc.stdout is not None
    payload = json.dumps({"code": code, "tools": tool_names}) + "\n"
    proc.stdin.write(payload.encode("utf-8"))
    await proc.stdin.drain()

    tool_calls = 0
    while True:
        raw_line = await proc.stdout.readline()
        if not raw_line:
            return None
        msg = json.loads(raw_line.decode("utf-8"))
        if msg.get("type") == "call":
            tool_calls += 1
            if tool_calls > max_tool_calls:
                raise CodeModeLimitError(
                    f"Tool call limit exceeded (max {max_tool_calls} calls per run)"
                )
            await _handle_call_message(proc, msg, call_tool_fn)
        elif msg.get("type") == "done":
            if not msg.get("ok"):
                raise CodeModeError(msg.get("error") or "Code execution failed")
            value = msg.get("value")
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode(
                "utf-8"
            )
            if len(encoded) > max_output_bytes:
                raise CodeModeLimitError(
                    f"Output size limit exceeded ({len(encoded)} bytes > max {max_output_bytes} bytes)"
                )
            return value


async def run_sandboxed_code(  # pylint: disable=too-many-arguments,too-many-locals
    code: str,
    tool_names: list[str],
    call_tool_fn: Callable[[str, dict], Awaitable[Any]],
    *,
    timeout_seconds: Optional[float] = None,
    cpu_seconds: Optional[int] = None,
    memory_mb: Optional[int] = None,
    max_tool_calls: Optional[int] = None,
    max_output_bytes: Optional[int] = None,
    node_bin: Optional[str] = None,
) -> Any:
    """Execute ``code`` in an isolated Node.js ``--permission`` + ``vm`` sandbox."""
    if not isinstance(code, str) or not code.strip():
        raise CodeModeError("run_code requires a non-empty 'code' string")

    timeout = (
        timeout_seconds
        if timeout_seconds is not None
        else settings.CODE_MODE_TIMEOUT_SECONDS
    )
    cpu = cpu_seconds if cpu_seconds is not None else settings.CODE_MODE_CPU_SECONDS
    mem = memory_mb if memory_mb is not None else settings.CODE_MODE_MEMORY_MB
    calls_limit = (
        max_tool_calls
        if max_tool_calls is not None
        else settings.CODE_MODE_MAX_TOOL_CALLS
    )
    output_limit = (
        max_output_bytes
        if max_output_bytes is not None
        else settings.CODE_MODE_MAX_OUTPUT_BYTES
    )
    binary = _find_node_bin(node_bin)

    proc = await asyncio.create_subprocess_exec(
        binary,
        "--permission",
        f"--max-old-space-size={mem}",
        "-e",
        _RUNNER_JS,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=tempfile.gettempdir(),
        env={},
        preexec_fn=_cpu_limit_preexec(cpu),
    )

    try:
        result = await asyncio.wait_for(
            _drive_sandbox(
                proc,
                code,
                tool_names,
                call_tool_fn,
                max_tool_calls=calls_limit,
                max_output_bytes=output_limit,
            ),
            timeout=timeout,
        )
        await proc.wait()
        if proc.returncode == 0:
            return result
    except asyncio.TimeoutError as exc:
        await _terminate(proc)
        raise CodeModeLimitError(f"Code execution timed out after {timeout}s") from exc
    except asyncio.CancelledError:
        await _terminate(proc)
        raise
    except CodeModeError:
        await _terminate(proc)
        raise

    stderr_text = ""
    if proc.stderr is not None:
        stderr_bytes = await proc.stderr.read()
        stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()

    if proc.returncode == -signal.SIGXCPU:
        raise CodeModeLimitError(f"Code execution exceeded CPU limit ({cpu}s)")
    if "out of memory" in stderr_text.lower() or "heap" in stderr_text.lower():
        raise CodeModeLimitError(f"Code execution exceeded memory limit ({mem} MB)")
    raise CodeModeError(
        stderr_text or f"Sandbox exited unexpectedly with code {proc.returncode}"
    )
