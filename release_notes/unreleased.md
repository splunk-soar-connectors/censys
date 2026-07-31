**Unreleased**

* Bound Censys response bodies before JSON decoding and reject oversized search pages.
* Apply a cumulative deadline with bounded connect and read timeouts across all pages in a Censys search action.
* Validate Censys body status fields fail closed and recognize certificate misses only from HTTP 404.
