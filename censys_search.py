# This source file is censys_search.py.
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
import time

import phantom.app as phantom

from censys_consts import (
    CENSYS_ACTION_TIMEOUT,
    CENSYS_API_METHOD_MAP,
    CENSYS_DEFAULT_TIMEOUT,
    CENSYS_JSON_QUERY,
    CENSYS_LIMIT_KEY,
)
from censys_rest import make_rest_call
from censys_validation import validate_integer, validate_is_positive


class CensysSearch:
    def __init__(self, app_config) -> None:
        self.app_config = app_config
        self._req_method, self._endpoint = CENSYS_API_METHOD_MAP["search"]

    def query_dataset(self, action_result, summary_data, dataset, param, per_page):
        """Search Censys using the given query string in the Censys search language. censys_io_dataset specifies
        which type of data you are searching. At the time of writing there are 3 datasets: certificates,
        hosts, and websites (domains).
        """
        query = param[CENSYS_JSON_QUERY]
        limit = param.get("limit", 200)
        ret_val, limit = validate_integer(action_result, limit, CENSYS_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status(), None
        ret_val, limit = validate_is_positive(action_result, limit, CENSYS_LIMIT_KEY)
        if phantom.is_fail(ret_val):
            return action_result.get_status(), None

        deadline = time.monotonic() + CENSYS_ACTION_TIMEOUT
        initial_page_size = min(per_page, limit)
        timeout = self._remaining_timeout(action_result, deadline)
        if timeout is None:
            return action_result.get_status(), None
        ret_val, response = self._search_call(
            action_result,
            dataset,
            query,
            initial_page_size,
            limit,
            timeout=timeout,
            deadline=deadline,
        )
        if phantom.is_fail(ret_val):
            return action_result.get_status(), None

        ret_val, hits = self._validated_hits(action_result, response, initial_page_size)
        if phantom.is_fail(ret_val):
            return action_result.get_status(), None
        response.get("result", {})["hits"] = hits
        next_cursor = self._get_next(response) or ""
        total = self._get_total(response)

        page_count = 1
        max_pages = max(1, (limit + per_page - 1) // per_page)
        while next_cursor and len(hits) < limit and page_count < max_pages:
            requested_cursor = next_cursor
            requested_page_size = min(per_page, limit - len(hits))
            timeout = self._remaining_timeout(action_result, deadline)
            if timeout is None:
                return action_result.get_status(), None
            ret_val, next_response = self._search_call(
                action_result,
                dataset,
                query,
                requested_page_size,
                limit,
                requested_cursor,
                timeout=timeout,
                deadline=deadline,
            )
            if phantom.is_fail(ret_val):
                return action_result.get_status(), next_response
            ret_val, next_hits = self._validated_hits(
                action_result, next_response, requested_page_size
            )
            if phantom.is_fail(ret_val):
                return action_result.get_status(), None
            if not next_hits:
                break
            hits.extend(next_hits[: limit - len(hits)])
            page_count += 1
            next_cursor = self._get_next(next_response) or ""
            if next_cursor == requested_cursor:
                break

        hits = hits[:limit]

        for hit in hits:
            action_result.add_data(hit)

        summary_data["total_records_fetched"] = len(hits)
        summary_data["total_available_records"] = total
        return action_result.set_status(phantom.APP_SUCCESS), response

    @staticmethod
    def _remaining_timeout(action_result, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            action_result.set_status(
                phantom.APP_ERROR, "Censys search exceeded the action-level time limit"
            )
            return None
        return min(CENSYS_DEFAULT_TIMEOUT, remaining)

    @classmethod
    def _validated_hits(cls, action_result, response, requested_page_size):
        hits = cls._get_hits(response)
        if not isinstance(hits, list):
            return action_result.set_status(
                phantom.APP_ERROR, "Censys search response did not contain a valid hits list"
            ), None
        if len(hits) > requested_page_size:
            return action_result.set_status(
                phantom.APP_ERROR, "Censys search response exceeded the requested page size"
            ), None
        return phantom.APP_SUCCESS, hits

    def _search_call(
        self,
        action_result,
        dataset,
        q,
        per_page,
        limit,
        cursor="",
        timeout=CENSYS_DEFAULT_TIMEOUT,
        deadline=None,
    ):
        cursor_q = "" if cursor == "" else f"&cursor={cursor}"
        endpoint_url = self._endpoint.format(dataset=dataset, q=q, per_page=min(limit, per_page))
        return make_rest_call(
            f"{endpoint_url}{cursor_q}",
            action_result,
            self.app_config,
            method=self._req_method,
            timeout=timeout,
            deadline=deadline,
        )

    def _check_datapath(self, datadict):
        for i in datadict:
            if "." in i:
                datadict[i.replace(".", "_")] = datadict[i]
                del datadict[i]
        return datadict

    @staticmethod
    def _get_hits(response):
        return response.get("result", {}).get("hits")

    @staticmethod
    def _get_next(response):
        return response.get("result", {}).get("links", {}).get("next")

    @staticmethod
    def _get_total(response):
        return response.get("result", {}).get("total")
