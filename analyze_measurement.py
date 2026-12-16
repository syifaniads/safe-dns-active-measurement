"""Validate archived observation keys and sizes, then write RM2 and paired DO data."""
import argparse
import csv
from collections import defaultdict
from fractions import Fraction
from statistics import median
from pathlib import Path

from analysis.aggregate_observations import (
    RM2_FIXTURE, read_observations, summarize_rm3, write_rm2_report,
)


def dnskey_summary(observations, keys):
    families = defaultdict(set)
    with keys.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream):
            if row['in_sample'].lower() == 'true':
                group = {'13': 'ECDSA P-256', '7': 'RSA', '8': 'RSA', '10': 'RSA'}.get(row['Algorithm'], 'other')
                families[row['Domain'].lower().rstrip('.')].add(group)
    maxima = {}
    with observations.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream):
            if (row['measurement_group'], row['query_type'], row['do']) != ('main', 'DNSKEY', '1'):
                continue
            if (row['included_in_analysis'].lower(), row['tc'].lower(),
                    row['response_complete'].lower(), row['transport_protocol'].upper()) != ('true', 'false', 'true', 'UDP'):
                continue
            domain = row['domain'].lower().rstrip('.')
            af = Fraction(int(row['response_bytes']), int(row['query_bytes']))
            maxima[domain] = max(maxima.get(domain, af), af)
    result = []
    for family in ['RSA', 'ECDSA P-256']:
        domains = [name for name, groups in families.items() if groups == {family}]
        values = [maxima[name] for name in domains if name in maxima]
        result.append([family, len(domains), len(values), float(median(values)) if values else None])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', nargs='?', type=Path, help='Consolidated observation CSV')
    parser.add_argument('--dataset', choices=['synthetic', 'local', 'historical'], default='synthetic')
    parser.add_argument('--out', required=True, type=Path, help='New results directory')
    parser.add_argument('--keys', type=Path, help='Historical DNSKEY family CSV for Table 6.3')
    args = parser.parse_args()
    if args.dataset != 'synthetic' and args.csv is None:
        parser.error('This dataset requires an explicit observation CSV.')
    source = args.csv or RM2_FIXTURE
    _, observations = read_observations(source)
    pairs = summarize_rm3(observations)
    families = dnskey_summary(source, args.keys) if args.keys else []
    args.out.mkdir(parents=True, exist_ok=False)
    write_rm2_report(source, args.out, args.dataset, chart=False)
    if families:
        with (args.out / 'dnskey_families.csv').open('w', encoding='utf-8', newline='') as dest:
            writer = csv.writer(dest)
            writer.writerow(['family', 'historical_domains', 'complete_domains', 'median_af'])
            writer.writerows(families)
    with (args.out / 'paired_do.csv').open('w', encoding='utf-8', newline='') as dest:
        writer = csv.DictWriter(dest, fieldnames=['dataset', *pairs[0]])
        writer.writeheader()
        writer.writerows(dict(dataset=args.dataset, **row) for row in pairs)


if __name__ == '__main__':
    main()
