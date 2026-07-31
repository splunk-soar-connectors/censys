# File: censys_rest.py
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
import json

import phantom.app as phantom
import requests

from censys_consts import (
    CENSYS_API_URL,
    CENSYS_DEFAULT_TIMEOUT,
    CENSYS_ERR_JSON_DECODE,
    CENSYS_JSON_API_ID,
    CENSYS_JSON_SECRET,
    CENSYS_MAX_RESPONSE_BYTES,
)
from censys_validation import get_error_message_from_exception


SENSITIVE_HTTP_HEADERS = {
    "authorization",
    "cookie",
    "proxy_authorization",
    "set_cookie",
    "www_authenticate",
}


def redact_sensitive_headers(value, inside_headers=False):
    if isinstance(value, dict):
        cleaned = {}
        for key, child in value.items():
            normalized_key = str(key).casefold().replace("-", "_")
            if inside_headers and normalized_key in SENSITIVE_HTTP_HEADERS:
                continue
            cleaned[key] = redact_sensitive_headers(child, inside_headers or normalized_key == "headers")
        return cleaned
    if isinstance(value, list):
        return [redact_sensitive_headers(item, inside_headers) for item in value]
    return value


def _read_bounded_response(response, max_response_bytes):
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
        return action_result.set_status(phantom.APP_ERROR, "Censys returned a non-object JSON response"), None
    return phantom.APP_SUCCESS, parsed


def make_rest_call(
    endpoint,
    action_result,
    config,
    data=None,
    method="post",
    timeout=CENSYS_DEFAULT_TIMEOUT,
    max_response_bytes=CENSYS_MAX_RESPONSE_BYTES,
):
    request_func = getattr(requests, method)
    headers = {"Content-type": "application/json", "Accept": "text/plain"}

    try:
        response = request_func(
            f"{CENSYS_API_URL}{endpoint}",
            json=data,
            auth=(config[CENSYS_JSON_API_ID], config[CENSYS_JSON_SECRET]),
            headers=headers,
            timeout=timeout,
            stream=True,
        )
    except Exception as e:
        return (
            action_result.set_status(
                phantom.APP_ERROR,
                f"Unable to connect to the server. {get_error_message_from_exception(e)}",
            ),
            {},
        )

    try:
        with response:
            body = _read_bounded_response(response, max_response_bytes)
    except Exception as e:
        return action_result.set_status(phantom.APP_ERROR, get_error_message_from_exception(e)), {}

    if response.status_code != 200:
        return parse_http_error(action_result, response, body), {}

    ret_val, resp_json = _parse_json_body(action_result, body)
    if phantom.is_fail(ret_val):
        return ret_val, {}

    api_code = resp_json.get("code")
    if resp_json.get("status") == "error" or resp_json.get("error") or (isinstance(api_code, int) and not 200 <= api_code < 300):
        return parse_http_error(action_result, response, body), {}

    return phantom.APP_SUCCESS, redact_sensitive_headers(resp_json)


def parse_http_error(action_result, r, body):
    if "json" not in r.headers.get("Content-Type", ""):
        return action_result.set_status(phantom.APP_ERROR, f"Censys returned HTTP status {r.status_code}")

    ret_val, resp_json = _parse_json_body(action_result, body)
    if phantom.is_fail(ret_val):
        return ret_val

    message = "Server returned error with status: {}, Type: {}, Detail: {}".format(
        resp_json.get("code", resp_json.get("status", r.status_code)),
        resp_json.get("error_type", "NA"),
        resp_json.get("error", resp_json.get("detail", resp_json.get("message", "NA"))),
    )

    return action_result.set_status(phantom.APP_ERROR, message)
