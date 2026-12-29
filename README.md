# Network latency drilldown

Run the CLI and enter a URL when prompted:

```console
python network_latency_drilldown.py
```

Or pass a URL directly:

```console
python network_latency_drilldown.py https://example.com
python network_latency_drilldown.py https://example.com --runs 10
```

By default, the CLI runs five requests and prints min, average, median, max,
and standard deviation for each phase, plus ASCII charts for median phase
latency and total latency per run. Use `--runs` to change the sample count.

The phases are DNS lookup, TCP connection, TLS handshake (HTTPS only), time
from sending the request until response headers arrive, and response-body
read time. The request-to-headers measurement includes both network round-trip
and server processing, so it cannot identify server processing time by itself.
Body reading is capped at 1,000,000 bytes per request by default; use
`--max-bytes` to change that limit and `--timeout` to change the socket timeout.