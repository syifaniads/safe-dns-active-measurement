"""Repeat the deterministic selection using stored SOA preflight verdicts."""
import argparse
import csv
import hashlib
from collections import defaultdict
from ipaddress import ip_address
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('summary', type=Path, help='Archived endpoint_summary.csv')
    parser.add_argument('--out', type=Path, default=Path('output/dataset_SOA_endpoints.csv'), help='New local CSV (default: output/dataset_SOA_endpoints.csv)')
    args = parser.parse_args()
    candidates = defaultdict(list)
    with args.summary.open(encoding='utf-8-sig', newline='') as src:
        for row in csv.DictReader(src):
            if row['Final_Status'] == 'PREFLIGHT_VALID':
                ip = ip_address(row['IP'])
                domain = row['Domain'].strip().lower().rstrip('.')
                candidates[domain].append((ip.version, row['Nameserver'].lower().rstrip('.'), ip))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with args.out.open('x', newline='', encoding='utf-8') as dest:
        writer = csv.writer(dest)
        writer.writerow(['Domain', 'Nameserver', 'IP'])
        for domain, options in sorted(candidates.items()):
            seen = set()
            for _, ns, ip in sorted(options):
                if ip in seen:
                    continue
                writer.writerow([domain, ns, str(ip)])
                count += 1
                seen.add(ip)
                if len(seen) == 2:
                    break
    print(json.dumps({'domains': len(candidates), 'endpoints': count,
                      'sha256': hashlib.sha256(args.out.read_bytes()).hexdigest()}))


if __name__ == '__main__':
    main()
