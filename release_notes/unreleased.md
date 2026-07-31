**Unreleased**

* Bound Censys response bodies before JSON decoding and reject oversized search pages.
* Apply a cumulative deadline with bounded connect and read timeouts across all pages in a Censys search action.
* Enforce the same wall-clock deadline while Censys response status and headers are received.
* Validate Censys body status fields fail closed and recognize certificate misses only from HTTP 404.
