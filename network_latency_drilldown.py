"""Measure the main network stages involved in fetching a URL."""

from __future__ import annotations

import argparse
import http.client
import math
import socket
import ssl
import statistics
import sys
import time
from dataclasses import dataclass
from urllib.parse import SplitResult, quote, urlsplit


DEFAULT_TIMEOUT = 10.0
DEFAULT_RUNS = 5
DEFAULT_MAX_BYTES = 1_000_000
READ_CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class LatencyReport:
    url: str
    dns_seconds: float
    tcp_seconds: float
    tls_seconds: float | None
    response_seconds: float
    transfer_seconds: float
    bytes_read: int
    status: int
    total_seconds: float
    transfer_capped: bool


def parse_url(value: str) -> SplitResult:
    """Parse a URL, defaulting to HTTPS when the scheme is omitted."""
    value = value.strip()
    if not value:
        raise ValueError("A URL is required.")
    if "://" not in value:
        value = "https://" + value

    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ValueError("The URL must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing username or password are not supported.")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("The URL contains an invalid port.") from exc
    return parsed


def _host_header(hostname: str, port: int, scheme: str) -> str:
    if ":" in hostname:
        hostname = "[" + hostname + "]"
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        return "{}:{}".format(hostname, port)
    return hostname


def measure_url(url: str, timeout: float, max_bytes: int) -> LatencyReport:
    parsed = parse_url(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname.encode("idna").decode("ascii")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="/?%:@!$&'()*+,;=-._~")
    request_url = "{}://{}{}".format(scheme, parsed.netloc, path)
    total_started = time.perf_counter()

    dns_started = time.perf_counter()
    addresses = socket.getaddrinfo(
        hostname, port, type=socket.SOCK_STREAM
    )
    dns_seconds = time.perf_counter() - dns_started

    sock = None
    tcp_started = time.perf_counter()
    connection_errors = []
    seen_addresses = set()
    for family, socktype, proto, _, sockaddr in addresses:
        address_key = (family, sockaddr)
        if address_key in seen_addresses:
            continue
        seen_addresses.add(address_key)
        candidate = socket.socket(family, socktype, proto)
        candidate.settimeout(timeout)
        try:
            candidate.connect(sockaddr)
            sock = candidate
            break
        except OSError as exc:
            connection_errors.append(exc)
            candidate.close()
    tcp_seconds = time.perf_counter() - tcp_started
    if sock is None:
        if connection_errors:
            raise connection_errors[-1]
        raise OSError("DNS returned no usable network addresses.")

    tls_seconds = None
    try:
        if scheme == "https":
            tls_started = time.perf_counter()
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=hostname)
            tls_seconds = time.perf_counter() - tls_started

        request = (
            "GET {} HTTP/1.1\r\n"
            "Host: {}\r\n"
            "User-Agent: network-latency-drilldown/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).format(path, _host_header(hostname, port, scheme))

        response_started = time.perf_counter()
        sock.sendall(request.encode("ascii"))
        response = http.client.HTTPResponse(sock)
        response.begin()
        response_seconds = time.perf_counter() - response_started

        transfer_started = time.perf_counter()
        bytes_read = 0
        while bytes_read < max_bytes:
            chunk = response.read(min(READ_CHUNK_SIZE, max_bytes - bytes_read))
            if not chunk:
                break
            bytes_read += len(chunk)
        transfer_seconds = time.perf_counter() - transfer_started
        transfer_capped = bytes_read >= max_bytes and not response.isclosed()
        status = response.status
        response.close()
    finally:
        sock.close()

    return LatencyReport(
        url=request_url,
        dns_seconds=dns_seconds,
        tcp_seconds=tcp_seconds,
        tls_seconds=tls_seconds,
        response_seconds=response_seconds,
        transfer_seconds=transfer_seconds,
        bytes_read=bytes_read,
        status=status,
        total_seconds=time.perf_counter() - total_started,
        transfer_capped=transfer_capped,
    )


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "{:.2f} ms".format(seconds * 1000)
    return "{:.3f} s".format(seconds)


def _stage_series(reports: list[LatencyReport]) -> list[tuple[str, list[float]]]:
    stages = [
        ("DNS lookup", [report.dns_seconds for report in reports]),
        ("TCP connect", [report.tcp_seconds for report in reports]),
    ]
    if reports[0].tls_seconds is not None:
        stages.append(
            ("TLS handshake", [report.tls_seconds or 0.0 for report in reports])
        )
    stages.extend(
        [
            ("Request to response headers", [r.response_seconds for r in reports]),
            ("Data transfer (body read)", [r.transfer_seconds for r in reports]),
            ("Total", [r.total_seconds for r in reports]),
        ]
    )
    return stages


def _print_median_chart(stages: list[tuple[str, list[float]]]) -> None:
    chart_stages = [(name, statistics.median(values)) for name, values in stages[:-1]]
    longest_name = max(len(name) for name, _ in chart_stages)
    scale = max((seconds for _, seconds in chart_stages), default=0.0)
    print("\nMedian latency by phase")
    for name, seconds in chart_stages:
        bar_length = round(32 * seconds / scale) if scale > 0 else 0
        bar = "#" * max(1, bar_length) if seconds > 0 else ""
        print(
            "{:<{width}} | {:<32} {}".format(
                name,
                bar,
                _format_duration(seconds),
                width=longest_name,
            )
        )


def _print_run_chart(reports: list[LatencyReport]) -> None:
    scale = max((report.total_seconds for report in reports), default=0.0)
    print("\nTotal latency by run")
    for index, report in enumerate(reports, start=1):
        bar_length = round(32 * report.total_seconds / scale) if scale > 0 else 0
        bar = "#" * max(1, bar_length) if report.total_seconds > 0 else ""
        print(
            "Run {:>2} | {:<32} {}".format(
                index, bar, _format_duration(report.total_seconds)
            )
        )


def print_report(reports: list[LatencyReport]) -> None:
    if not reports:
        raise ValueError("At least one latency report is required.")

    stages = _stage_series(reports)
    print("\nLatency statistics for {}".format(reports[0].url))
    print("{} run{}".format(len(reports), "" if len(reports) == 1 else "s"))
    print(
        "{:<31} {:>11} {:>11} {:>11} {:>11} {:>11}".format(
            "Phase", "Min", "Average", "Median", "Max", "Std dev"
        )
    )
    print("-" * 92)
    for name, values in stages:
        deviation = (
            _format_duration(statistics.stdev(values))
            if len(values) > 1
            else "n/a"
        )
        print(
            "{:<31} {:>11} {:>11} {:>11} {:>11} {:>11}".format(
                name,
                _format_duration(min(values)),
                _format_duration(statistics.mean(values)),
                _format_duration(statistics.median(values)),
                _format_duration(max(values)),
                deviation,
            )
        )

    stage_medians = [
        (name, statistics.median(values))
        for name, values in stages[:-1]
    ]
    largest_label, largest_seconds = max(stage_medians, key=lambda item: item[1])
    print(
        "\nLargest median phase: {} ({})".format(
            largest_label, _format_duration(largest_seconds)
        )
    )
    _print_median_chart(stages)
    _print_run_chart(reports)

    statuses = sorted({report.status for report in reports})
    status_text = ", ".join(str(status) for status in statuses)
    average_bytes = statistics.mean(report.bytes_read for report in reports)
    print("\nHTTP status: {}".format(status_text))
    print("Average body read: {:,.0f} bytes".format(average_bytes))
    if any(report.transfer_capped for report in reports):
        print("Body reading reached the configured byte limit in at least one run.")
    print(
        "\nNote: request-to-headers includes network round-trip and server "
        "processing; this measurement cannot separate those two. Body-read "
        "timing starts after response headers are parsed."
    )


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure and summarize the network latency of an HTTP(S) URL."
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="URL to measure (if omitted, you will be prompted)",
    )
    parser.add_argument(
        "--runs",
        type=_positive_int,
        default=DEFAULT_RUNS,
        help="number of requests to measure (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_TIMEOUT,
        help="connection/read timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--max-bytes",
        type=_positive_int,
        default=DEFAULT_MAX_BYTES,
        help="maximum response body bytes to read (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    try:
        url = args.url or input("Enter a URL to check: ")
        reports = []
        for run_number in range(1, args.runs + 1):
            print("Run {}/{}...".format(run_number, args.runs), flush=True)
            reports.append(measure_url(url, args.timeout, args.max_bytes))
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        return 1
    except (ValueError, OSError, ssl.SSLError, http.client.HTTPException) as exc:
        print("Error during run {}: {}".format(run_number, exc), file=sys.stderr)
        return 1

    print_report(reports)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())