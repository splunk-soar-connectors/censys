# This source file is censys_rest.py.
#
# Copyright (c) 2016-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
import contextlib
import json
import signal
import threading
import time

import phantom.app as phantom
import requests

from censys_consts import (
    CENSYS_API_URL,
    CENSYS_CONNECT_TIMEOUT,
    CENSYS_DEFAULT_TIMEOUT,
    CENSYS_ERR_JSON_DECODE,
    CENSYS_JSON_API_ID,
    CENSYS_JSON_SECRET,
    CENSYS_MAX_RESPONSE_BYTES,
    CENSYS_READ_TIMEOUT,
)
from censys_validation import get_error_message_from_exception

SENSITIVE_HTTP_HEADERS = {
    "authorization",
    "cookie",
    "proxy_authorization",
    "set_cookie",
    "www_authenticate",
}


class CensysDeadlineError(Exception):
    pass


@contextlib.contextmanager
def _wallclock_deadline(deadline):
    if deadline is None:
        yield
        return

    if (
        not hasattr(signal, "setitimer")
        or threading.current_thread() is not threading.main_thread()
    ):
        raise CensysDeadlineError("A wall-clock request deadline cannot be enforced in this worker")

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CensysDeadlineError("Censys request exceeded the action-level time limit")

    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    started_at = time.monotonic()

    def _raise_timeout(_signum, _frame):
        raise CensysDeadlineError("Censys request exceeded the action-level time limit")

    signal.signal(signal.SIGALRM, _raise_timeout)
    signal.setitimer(signal.ITIMER_REAL, remaining)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        if previous_timer[0] > 0:
            elapsed = time.monotonic() - started_at
            signal.setitimer(
                signal.ITIMER_REAL, max(previous_timer[0] - elapsed, 1e-6), previous_timer[1]
            )


def redact_sensitive_headers(value, inside_headers=False):
    if isinstance(value, dict):
        cleaned = {}
        for key, child in value.items():
            normalized_key = str(key).casefold().replace("-", "_")
            if inside_headers and normalized_key in SENSITIVE_HTTP_HEADERS:
                continue
            cleaned[key] = redact_sensitive_headers(
                child, inside_headers or normalized_key == "headers"
            )
        return cleaned
    if isinstance(value, list):
        return [redact_sensitive_headers(item, inside_headers) for item in value]
    return value


def _read_bounded_response(response, max_response_bytes, deadline=None):
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Censys response exceeded the action-level time limit")

    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            if int(content_length) > max_response_bytes:
                raise ValueError(f"Censys response exceeded the {max_response_bytes}-byte limit")
        except ValueError as e:
            if "exceeded" in str(e):
                raise

    body = bytearray()
    for chunk in response.iter_content(chunk_size=64 * 1024):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Censys response exceeded the action-level time limit")
        if not chunk:
            continue
        if len(body) + len(chunk) > max_response_bytes:
            raise ValueError(f"Censys response exceeded the {max_response_bytes}-byte limit")
        body.extend(chunk)
    return bytes(body)


def _parse_json_body(action_result, body):
    try:
        parsed = json.loads(body)
    except Exception as e:
        return action_result.set_status(phantom.APP_ERROR, CENSYS_ERR_JSON_DECODE.format(e)), None
    if not isinstance(parsed, dict):
        return action_result.set_status(
            phantom.APP_ERROR, "Censys returned a non-object JSON response"
        ), None
    return phantom.APP_SUCCESS, parsed


def _has_api_error(resp_json):
    if "error" in resp_json:
        return True

    api_code = resp_json.get("code")
    if api_code is not None:
        if isinstance(api_code, bool):
            return True
        if isinstance(api_code, str):
            if not api_code.isascii() or not api_code.isdecimal():
                return True
            api_code = int(api_code)
        if not isinstance(api_code, int) or not 200 <= api_code < 300:
            return True

    api_status = resp_json.get("status")
    if api_status is not None:
        if not isinstance(api_status, str):
            return True
        normalized_status = api_status.strip().casefold()
        if normalized_status.isascii() and normalized_status.isdecimal():
            return not 200 <= int(normalized_status) < 300
        if normalized_status not in {"ok", "success"}:
            return True

    return False


def make_rest_call(
    endpoint,
    action_result,
    config,
    data=None,
    method="post",
    timeout=CENSYS_DEFAULT_TIMEOUT,
    max_response_bytes=CENSYS_MAX_RESPONSE_BYTES,
    not_found_statuses=(),
    deadline=None,
):
    request_func = getattr(requests, method)
    headers = {"Content-type": "application/json", "Accept": "text/plain"}

    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return action_result.set_status(
                phantom.APP_ERROR, "Censys request exceeded the action-level time limit"
            ), {}
        timeout = (min(CENSYS_CONNECT_TIMEOUT, remaining), min(CENSYS_READ_TIMEOUT, remaining))

    try:
        with _wallclock_deadline(deadline):
            response = request_func(
                f"{CENSYS_API_URL}{endpoint}",
                json=data,
                auth=(config[CENSYS_JSON_API_ID], config[CENSYS_JSON_SECRET]),
                headers=headers,
                timeout=timeout,
                stream=True,
            )
            with response:
                body = _read_bounded_response(response, max_response_bytes, deadline)
    except CensysDeadlineError as e:
        return action_result.set_status(phantom.APP_ERROR, str(e)), {}
    except Exception as e:
        return (
            action_result.set_status(
                phantom.APP_ERROR,
                f"Unable to connect to the server. {get_error_message_from_exception(e)}",
            ),
            {},
        )

    if response.status_code in not_found_statuses:
        return phantom.APP_SUCCESS, {}

    if response.status_code != 200:
        return parse_http_error(action_result, response, body), {}

    ret_val, resp_json = _parse_json_body(action_result, body)
    if phantom.is_fail(ret_val):
        return ret_val, {}

    if _has_api_error(resp_json):
        return parse_http_error(action_result, response, body), {}

    return phantom.APP_SUCCESS, redact_sensitive_headers(resp_json)


def parse_http_error(action_result, r, body):
    if "json" not in r.headers.get("Content-Type", ""):
        return action_result.set_status(
            phantom.APP_ERROR, f"Censys returned HTTP status {r.status_code}"
        )

    ret_val, resp_json = _parse_json_body(action_result, body)
    if phantom.is_fail(ret_val):
        return ret_val

    message = "Server returned error with status: {}, Type: {}, Detail: {}".format(
        resp_json.get("code", resp_json.get("status", r.status_code)),
        resp_json.get("error_type", "NA"),
        resp_json.get("error", resp_json.get("detail", resp_json.get("message", "NA"))),
    )

    return action_result.set_status(phantom.APP_ERROR, message)
