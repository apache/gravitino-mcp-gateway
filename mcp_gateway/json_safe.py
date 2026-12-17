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

"""Values from callers and MCP servers as JSON that any parser accepts."""

import math
from collections import Counter
from typing import Any


def text_safe(value: str) -> str:
    """``value`` with U+FFFD in place of lone surrogates, which UTF-8 can't hold."""
    return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _safe_dict(value: dict) -> dict:
    """``value`` with safe keys and values, and as many of them as before.

    Different keys can become the same one, such as "a\\ud800" and "a\\ud801". A
    changed key that is already taken gets a number: "a\ufffd (2)".
    """
    safe = {}
    taken = set(value)
    repeats = Counter()
    for key, item in value.items():
        name = changed = json_safe(key)
        if changed != key:
            while name in taken:
                repeats[changed] += 1
                name = f"{changed} ({repeats[changed] + 1})"
            taken.add(name)
        safe[name] = json_safe(item)
    return safe


def json_safe(value: Any) -> Any:
    """``value`` without what Python's JSON allows and the standard doesn't.

    A caller can send both: "\\ud800" is half a character, and 1e400 is read as
    infinity. A number that isn't finite becomes the string "Infinity",
    "-Infinity" or "NaN".
    """
    if isinstance(value, dict):
        return _safe_dict(value)
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, str):
        return text_safe(value)
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else "Infinity" if value > 0 else "-Infinity"
    return value
