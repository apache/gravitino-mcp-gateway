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

"""What callers send, as JSON that any parser accepts (mcp_gateway.json_safe)."""

import json

from mcp_gateway.json_safe import json_safe


def test_what_standard_json_cannot_hold_is_replaced_at_any_depth():
    sent = json.loads(
        '{"a\\ud800": ["\\udc00b", {"c": [1e400, -1e400, NaN]}], "d": "\\ud83c\\udf7a"}'
    )

    safe = json_safe(sent)

    assert safe == {
        "a\ufffd": ["\ufffdb", {"c": ["Infinity", "-Infinity", "NaN"]}],
        "d": "\N{BEER MUG}",
    }
    json.dumps(safe, allow_nan=False, ensure_ascii=False).encode()


def test_keys_that_become_the_same_one_keep_their_values():
    sent = {"a\ud800": 1, "a\ufffd": 2, "a\ud801": 3, "a\ufffd (2)": 4}

    assert json_safe(sent) == {
        "a\ufffd (3)": 1,
        "a\ufffd": 2,
        "a\ufffd (4)": 3,
        "a\ufffd (2)": 4,
    }


def test_everything_else_stays_as_it_is():
    value = {"a": [1, 2.5, True, None, "x\n\0"], "b": {}}

    assert json_safe(value) == value
