"""Measure DNS message sizes on an authoritative loopback test server."""
import argparse
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, UDPServer
from threading import Thread

import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset

from analysis.decode_dns_response import parse_response

LOOPBACK = "127.0.0.1"
TYPES = ("A", "AAAA", "NS", "MX", "TXT")
ZONE = "contoh.test."
FIELDS = ("dataset", "timestamp_utc", "domain", "status", "endpoint_label",
          "measurement_group", "query_type", "do", "transport_protocol",
          "query_bytes", "response_bytes", "included_in_analysis", "response_complete",
          "tc", "response_type", "amplification_factor", "error")


class ExampleAuthority(BaseRequestHandler):
    """Serve fixed, unsigned example records on an ephemeral loopback port."""
    records = dict(A="192.0.2.1", AAAA="2001:db8::1", NS="ns.contoh.test.",
                   MX="10 mx.contoh.test.", TXT='"contoh"')

    def handle(self):
        wire, sock = self.request
        query = dns.message.from_wire(wire)
        if len(query.question) != 1:
            return
        question = query.question[0]
        kind = dns.rdatatype.to_text(question.rdtype)
        if question.name != dns.name.from_text(ZONE) or kind not in self.records:
            return
        reply = dns.message.make_response(query)
        reply.flags |= dns.flags.AA
        reply.answer.append(dns.rrset.from_text(ZONE, 60, "IN", kind, self.records[kind]))
        sock.sendto(reply.to_wire(), self.client_address)


@contextmanager
def server_port(port):
    if port is not None:
        yield port
        return
    with UDPServer((LOOPBACK, 0), ExampleAuthority) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def observe(port, zone, status, kind, do):
    query = dns.message.make_query(zone, kind, flags=0, use_edns=0, payload=1232,
                                   want_dnssec=bool(do))
    wire = query.to_wire()
    row = dict(dataset="local", timestamp_utc=datetime.now(timezone.utc).isoformat(),
               domain=zone, status=status, endpoint_label="loopback", measurement_group="main",
               query_type=kind, do=do, transport_protocol="UDP", query_bytes=len(wire),
               included_in_analysis=False)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2.0)
        client.connect((LOOPBACK, port))
        try:
            client.send(wire)
            raw = client.recv(65535)
        except OSError as error:
            row["error"] = type(error).__name__
            return row
    return parse_response(row, query, wire, raw, row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, help="Port of your authoritative server on 127.0.0.1")
    parser.add_argument("--zone", help="Local .test zone (requires --port)")
    parser.add_argument("--status", choices=["unsigned", "island-signed", "delegated-signed"],
                        help="DNSSEC classification established for this test zone")
    parser.add_argument("--out", required=True, type=Path, help="New observation CSV")
    args = parser.parse_args()
    if args.port is None and (args.zone or args.status):
        parser.error("--zone and --status require --port")
    if args.port is not None and (not 1 <= args.port <= 65535 or not args.zone or not args.status):
        parser.error("Use --port 1..65535 with --zone and --status")
    zone = dns.name.from_text(args.zone or ZONE)
    if zone == dns.name.from_text("test.") or not zone.is_subdomain(dns.name.from_text("test.")):
        parser.error("Choose a local zone below .test")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", newline="", encoding="utf-8") as output, server_port(args.port) as port:
        writer = csv.DictWriter(output, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        included = 0
        for kind in TYPES:
            for do in (0, 1):
                row = observe(port, zone.to_text(), args.status or "unsigned", kind, do)
                writer.writerow(row)
                included += bool(row["included_in_analysis"])
    print(f"{included}/10 eligible observations. CSV: {args.out}")
    if not included:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
