# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
import sys
import types
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
phantom_package = types.ModuleType("phantom")
phantom_app = types.ModuleType("phantom.app")
APP_SUCCESS = 0
APP_ERROR = 1
setattr(phantom_app, "APP_SUCCESS", APP_SUCCESS)
setattr(phantom_app, "APP_ERROR", APP_ERROR)
setattr(phantom_app, "is_fail", lambda status: status != APP_SUCCESS)
phantom_package.app = phantom_app
sys.modules.setdefault("phantom", phantom_package)
sys.modules.setdefault("phantom.app", phantom_app)

import censys_rest
from censys_search import CensysSearch


class FakeActionResult:
    def __init__(self):
        self.status = APP_SUCCESS
        self.message = ""
        self.data = []

    def set_status(self, status, message=""):
        self.status = status
        self.message = message
        return status

    def get_status(self):
        return self.status

    def add_data(self, item):
        self.data.append(item)


class FakeResponse:
    def __init__(self, status_code, body, headers=None):
        self.status_code = status_code
        self.body = body
        self.headers = {"Content-Type": "application/json", **(headers or {})}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def iter_content(self, chunk_size):
        for offset in range(0, len(self.body), chunk_size):
            yield self.body[offset : offset + chunk_size]


def _call(monkeypatch, status_code, body, **kwargs):
    response = FakeResponse(status_code, json.dumps(body).encode())
    monkeypatch.setattr(censys_rest.requests, "get", lambda *_args, **_kwargs: response)
    result = FakeActionResult()
    status, parsed = censys_rest.make_rest_call(
        "/api/v2/hosts/example",
        result,
        {"api_id": "id", "secret": "secret"},
        method="get",
        **kwargs,
    )
    return result, status, parsed


def test_textual_rate_limit_code_fails_closed(monkeypatch):
    result, status, parsed = _call(monkeypatch, 200, {"code": "429", "status": "Too Many Requests"})

    assert status == APP_ERROR
    assert parsed == {}
    assert "429" in result.message


def test_malformed_status_fails_closed(monkeypatch):
    result, status, parsed = _call(
        monkeypatch, 200, {"code": "200", "status": {"unexpected": True}}
    )

    assert status == APP_ERROR
    assert parsed == {}
    assert result.message


def test_certificate_not_found_requires_explicit_http_status(monkeypatch):
    result, status, parsed = _call(
        monkeypatch,
        404,
        {"message": "We do not know anything about this certificate"},
        not_found_statuses=(404,),
    )

    assert status == APP_SUCCESS
    assert parsed == {}
    assert result.message == ""


def test_error_text_does_not_convert_non_not_found_status_to_success(monkeypatch):
    result, status, parsed = _call(
        monkeypatch,
        429,
        {"message": "We do not know anything about this certificate"},
        not_found_statuses=(404,),
    )

    assert status == APP_ERROR
    assert parsed == {}
    assert result.message


def test_response_is_rejected_before_exceeding_byte_budget(monkeypatch):
    response = FakeResponse(200, b"{}", {"Content-Length": "1024"})
    monkeypatch.setattr(censys_rest.requests, "get", lambda *_args, **_kwargs: response)
    result = FakeActionResult()

    status, parsed = censys_rest.make_rest_call(
        "/api/v2/hosts/example",
        result,
        {"api_id": "id", "secret": "secret"},
        method="get",
        max_response_bytes=32,
    )

    assert status == APP_ERROR
    assert parsed == {}
    assert "exceeded" in result.message


def test_streaming_response_honors_action_deadline(monkeypatch):
    response = FakeResponse(200, b"{}")
    monkeypatch.setattr(censys_rest.time, "monotonic", lambda: 2)

    try:
        censys_rest._read_bounded_response(response, 32, deadline=1)
    except TimeoutError as e:
        assert "time limit" in str(e)
    else:
        raise AssertionError("expected the response deadline to fail closed")


def test_request_deadline_fails_closed_outside_main_thread(monkeypatch):
    monkeypatch.setattr(censys_rest.threading, "current_thread", lambda: object())
    monkeypatch.setattr(censys_rest.threading, "main_thread", lambda: object())

    try:
        with censys_rest._wallclock_deadline(10):
            raise AssertionError("deadline guard should not run")
    except censys_rest.CensysDeadlineError as e:
        assert "cannot be enforced" in str(e)


def test_search_rejects_more_rows_than_requested(monkeypatch):
    search = CensysSearch({})
    monkeypatch.setattr(
        search,
        "_search_call",
        lambda *_args, **_kwargs: (
            APP_SUCCESS,
            {"result": {"hits": [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}], "links": {"next": ""}}},
        ),
    )
    result = FakeActionResult()

    status, response = search.query_dataset(result, {}, "hosts", {"query": "test", "limit": 1}, 100)

    assert status == APP_ERROR
    assert response is None
    assert "page size" in result.message


def test_search_stops_on_empty_cursor_page(monkeypatch):
    search = CensysSearch({})
    responses = iter(
        [
            {"result": {"hits": [{"ip": "1.1.1.1"}], "links": {"next": "cursor"}, "total": 3}},
            {"result": {"hits": [], "links": {"next": "cursor"}, "total": 3}},
        ]
    )
    monkeypatch.setattr(
        search, "_search_call", lambda *_args, **_kwargs: (APP_SUCCESS, next(responses))
    )
    result = FakeActionResult()
    result.data = []

    status, _response = search.query_dataset(result, {}, "hosts", {"query": "test", "limit": 3}, 2)

    assert status == APP_SUCCESS
    assert result.data == [{"ip": "1.1.1.1"}]
