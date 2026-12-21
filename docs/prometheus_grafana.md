# Integration in Grafana

## Prometheus

### Prometheus export

Blocky can optionally export metrics for [Prometheus](https://prometheus.io/).

Following metrics will be exported:

| name                                             |   Description                                            |
| ------------------------------------------------ | -------------------------------------------------------- |
| blocky_build_info                                | Version number and build info                            |
| blocky_denylist_cache_entries                    | Gauge of entries in the denylist cache, partitioned by group |
| blocky_allowlist_cache_entries                   | Gauge of entries in the allowlist cache, partitioned by group |
| blocky_error_total                               | Counter of total queries that ended in an error, without a response. A reply with which an upstream reports a failure, such as SERVFAIL or REFUSED, is a response, counted by `blocky_response_total` |
| blocky_query_total                               | Counter of total queries, partitioned by client and DNS request type (A, AAAA, PTR, etc) |
| blocky_request_duration_seconds                  | Histogram of request duration, partitioned by response type (Blocked, cached, etc)  |
| blocky_response_total                            | Counter of responses, partitioned by response type (Blocked, cached, etc), DNS response code, and reason |
| blocky_client_response_total                     | Counter of query outcomes, partitioned by client and response type (Blocked, cached, etc); failed requests are counted as `response_type="err"` |
| blocky_blocking_enabled                          | Boolean 1 if blocking is enabled, 0 otherwise |
| blocky_cache_entries                             | Gauge of entries in cache |
| blocky_cache_hits_total                          | Counter of the number of cache hits |
| blocky_cache_misses_total                        | Counter of the number of Cache misses |
| blocky_last_list_group_refresh_timestamp_seconds | Timestamp of last list refresh |
| blocky_prefetches_total                          | Counter of prefetched DNS responses |
| blocky_prefetch_hits_total                       | Counter of requests that hit the prefetch cache |
| blocky_prefetch_domain_name_cache_entries        | Gauge of domain names being prefetched |
| blocky_failed_downloads_total                    | Counter of failed list downloads |
| blocky_dnssec_validation_total                   | Counter of DNSSEC validations, partitioned by result (secure, insecure, bogus, indeterminate) |
| blocky_dnssec_cache_hits_total                   | Counter of DNSSEC validation cache hits |
| blocky_dnssec_validation_duration_seconds        | Histogram of DNSSEC validation duration, partitioned by result |
| blocky_redis_cache_buffer_drops_total            | Counter of cache writes dropped because the Redis write-through buffer is full — non-zero values indicate Redis cannot keep up with cache writes |
| blocky_rate_limit_drops_total                    | Counter of queries dropped by the rate limiter, partitioned by protocol |
| blocky_rate_limit_cap_exhausted_total            | Counter of queries dropped because the rate limiter bucket store was full |
| blocky_rate_limit_active_buckets                 | Gauge of token buckets (≈ distinct clients) currently tracked by the rate limiter |
| blocky_dnstap_frames_dropped_total               | Counter of dnstap frames dropped because the internal buffer is full - non-zero values indicate the collector is slow or unreachable |
| blocky_query_log_entries_dropped_total           | Counter of query log entries dropped instead of written, partitioned by reason: `queue_full` (the writer fell behind), `buffer_full` (the database was slow or unreachable for too long), `rejected` (the database refused the row), `shutdown` (not written before blocky stopped; logged too, since nothing scrapes it by then) |

!!! note "`reason` label for blocked responses"

    To keep the `reason` label of `blocky_response_total` bounded, blocked responses use the matched
    group names only (e.g. `BLOCKED (ads)`), **not** the matched rule. The full reason including the
    matched rule (e.g. `BLOCKED (ads: *.docler.com)`) is still available in the [query log](configuration.md#query-logging).
    This avoids unbounded metric cardinality when large deny lists are used.

!!! note "`reason` label for DNSSEC validation failures"

    Responses that fail DNSSEC validation (`response_type="BOGUS"`) have the kind of failure as the `reason`
    label of `blocky_response_total`: `DNSSEC validation failed: ` followed by the name of the Extended DNS
    Error of the response, e.g. `DNSSEC validation failed: No Reachable Authority` or
    `DNSSEC validation failed: DNSSEC Bogus` (see [Validation Results](configuration.md#validation-results)).
    The one value that the label had before, `DNSSEC validation failed: bogus signatures`, is no longer used.
    The full reason, such as the lookup that failed, is in the [query log](configuration.md#query-logging).

!!! note "`client` label cardinality"

    The `client` label (used by `blocky_query_total` and `blocky_client_response_total`) is derived
    from a reverse DNS lookup and is **not** bounded by configuration — it grows with the number of
    distinct devices Blocky has seen. On networks with a stable, limited set of devices (a typical
    home LAN) this stays small, but on networks with high device turnover (e.g. public or guest Wi-Fi)
    the set of `client` label values can grow effectively unbounded over time. Consider this before
    scraping/retaining these metrics on such networks.

    When DoH is enabled, the client name is also taken directly from the request URL (the path
    segment in `/dns-query/<clientID>` or the `id-` host prefix) and is therefore client-controlled:
    any client that can reach the DoH endpoint can mint arbitrary `client` label values. Set
    `prometheus.enableClientLabel: false` (see [Prometheus](configuration.md#prometheus)) to collapse
    the label to a single `unknown` value, keeping the metric names and label keys intact while
    bounding cardinality. This is recommended when blocky is reachable from untrusted networks or
    serves an unbounded set of clients.

    Alternatively, the mitigation is on the Prometheus side: drop the affected metrics at scrape time
    when you do not need the per-client breakdown.

    ```yaml
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: "blocky_(query|client_response)_total"
        action: drop
    ```

    Dropping only the `client` label (`labeldrop`) does **not** work: the remaining series of the
    different clients collapse into one, and Prometheus rejects the scrape with a duplicate-sample
    error.

!!! note "`response_type` values of `blocky_client_response_total`"

    The counter is incremented once per query that reaches the metrics resolver, so it sums to
    `blocky_query_total` rather than to `blocky_response_total` — the latter counts only successful
    responses. Requests that produced no response at all are recorded as `response_type="err"`, which
    is not one of the regular response types.

    `FILTERED`, `NOTFQDN`, `REJECTED` and `ECSREFUSED` never appear: the `filtering` and `fqdnOnly`
    resolvers, and the ones that refuse a query that Blocky does not serve, answer those
    queries above the metrics resolver in the chain, so they are missing from `blocky_query_total`,
    `blocky_response_total` and `blocky_request_duration_seconds` as well. The query log sits below
    them in the chain too, so those queries are only visible in the [statistics](configuration.md#statistics).

    Example — per-client rate of queries that were actually resolved rather than blocked:

    ```promql
    sum by (client) (rate(blocky_client_response_total{response_type!~"BLOCKED|REBIND|err"}[5m]))
    ```

### Grafana dashboard

Example [Grafana](https://grafana.com/) dashboard
definition [as JSON](blocky-grafana.json)
or [at grafana.com](https://grafana.com/grafana/dashboards/13768)
![grafana-dashboard](grafana-dashboard.png).

The dashboard is organized in sections (overview, traffic, latency, blocking & lists, cache & prefetching, DNSSEC,
rate limiting, Go runtime) and uses only Grafana core panels, so no additional plugins are needed. The "Blocking
control" buttons in the overview section enable or temporarily disable blocking via the blocky API.

Client filtering is available in the **Traffic** section using the new `blocky_client_response_total` metric.
The dashboard has been converted to Grafana's v2 format to support the section-level client selector.

When importing the dashboard, set the "blocky API URL" input to the address under which your browser can reach the
blocky HTTP API (e.g. `https://blocky.example.com` or `http://192.168.1.2:4000`) — it is used by the blocking
control buttons.

### Requirements

- Grafana 13 or higher for the v2 dashboard and client filtering in the Traffic section.
- blocky newer than v0.31 if Grafana is served from a different origin than the blocky API: older blocky versions
  reject the CORS preflight which Grafana sends for the blocking control buttons. Alternatively, expose the blocky
  API on the same origin as Grafana through your reverse proxy.

### Grafana and Prometheus example project

This [repo](https://github.com/0xERR0R/blocky-grafana-prometheus-example) contains example docker-compose.yml with
blocky, prometheus (with configured scraper for blocky) and grafana with prometheus datasource.

## MySQL / MariaDB

If database query logging is activated (see [Query logging](configuration.md#query-logging)), you can use following
Grafana Dashboard [as JSON](blocky-query-grafana.json)
or [at grafana.com](https://grafana.com/grafana/dashboards/14980)

![grafana-dashboard](grafana-query-dashboard.png).

Please define the MySQL source in Grafana, which points to the database with blocky's log entries.

## Postgres

The JSON for a Grafana dashboard equivalent to the MySQL/MariaDB version is located [here](blocky-query-grafana-postgres.json)
