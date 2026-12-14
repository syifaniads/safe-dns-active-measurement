"""Summarize local DNS observations by status, maximum AF and paired differences."""

import argparse
from collections import Counter, defaultdict
import csv
from fractions import Fraction
import json
from pathlib import Path
from statistics import mean, median


FIXTURE = Path(__file__).resolve().parent / 'data' / 'synthetic_observations.csv'
STATUS = ('delegated-signed', 'island-signed', 'unsigned')
OPERATIONAL_QUERY_TYPES = ('A', 'AAAA', 'NS', 'MX', 'TXT')
REQUIRED_COLUMNS = {
    'domain', 'status', 'measurement_group', 'query_type', 'endpoint_label',
    'do', 'included_in_analysis', 'query_bytes', 'response_bytes',
}


def query_group(scenario, query_type):
    if scenario in ('diagnostic_negative', 'negative_response') and query_type == 'A':
        return 'negative_response'
    if scenario in ('diagnostic_any', 'any_check') and query_type == 'ANY':
        return 'any_check'
    if scenario in ('main', 'cryptographic_support') and query_type == 'DNSKEY':
        return 'cryptographic_support'
    if scenario in ('main', 'operational') and query_type in OPERATIONAL_QUERY_TYPES:
        return 'operational'
    raise ValueError('The measurement group does not match the query type.')


def read_observations(path):
    domain_status = {}
    observations = {}
    with path.open(encoding='utf-8-sig', newline='') as file:
        reader = csv.DictReader(file)
        if not REQUIRED_COLUMNS.issubset(reader.fieldnames or ()):
            raise ValueError('The observation CSV is missing required columns.')
        for row in reader:
            domain = row['domain'].strip().rstrip('.').lower()
            status = row['status'].strip().lower()
            endpoint = row['endpoint_label'].strip()
            query_type = row['query_type'].strip().upper()
            do_value = row['do'].strip()
            included = row['included_in_analysis'].strip().lower()
            group = query_group(row['measurement_group'].strip(), query_type)
            key = (domain, status, group, query_type, endpoint, do_value)
            if (not domain or not endpoint or status not in STATUS or do_value not in ('0', '1')
                    or included not in ('true', 'false', '0', '1') or key in observations
                    or domain_status.get(domain, status) != status):
                raise ValueError(f'Invalid observation key or status on line {reader.line_num}.')
            domain_status[domain] = status
            if included in ('false', '0'):
                observations[key] = None
                continue
            query_bytes = int(row['query_bytes'])
            response_bytes = int(row['response_bytes'])
            if query_bytes <= 0 or response_bytes <= 0:
                raise ValueError(f'Message sizes must be positive on line {reader.line_num}.')
            observations[key] = (Fraction(response_bytes, query_bytes), response_bytes)
    return domain_status, observations


def summarize_rm2(observations):
    values = defaultdict(list)
    planned = defaultdict(set)
    for (domain, status, group, query_type, _, do_value), observation in observations.items():
        cell = (status, group, query_type, do_value)
        planned[cell].add(domain)
        if observation is not None:
            values[domain, *cell].append(observation)
    maxima = defaultdict(list)
    for (_, *cell), observation in values.items():
        maxima[tuple(cell)].append((max(v[0] for v in observation), max(v[1] for v in observation)))
    summary = []
    for cell, domain in sorted(planned.items()):
        status, group, query_type, do_value = cell
        af = maxima[cell]
        summary.append(dict(
            status=status, query_group=group, query_type=query_type, do=int(do_value),
            recorded_domains=len(domain), valid_domains=len(af),
            median_maximum_af=float(median(v[0] for v in af)) if af else None,
            median_response_bytes=float(median(v[1] for v in af)) if af else None,
        ))
    return summary


def summarize_rm3(observations):
    endpoint = defaultdict(dict)
    planned = defaultdict(set)
    for (domain, status, group, query_type, label, do_value), observation in observations.items():
        planned[status, group, query_type].add(domain)
        if observation is not None:
            endpoint[domain, status, group, query_type, label][do_value] = observation
    differences = defaultdict(list)
    for key, conditions in endpoint.items():
        if conditions.keys() == {'0', '1'}:
            af0, b0 = conditions['0']
            af1, b1 = conditions['1']
            differences[key[:-1]].append((af1 - af0, b1 - b0))
    domain_means = defaultdict(list)
    for (_, *cell), values in differences.items():
        domain_means[tuple(cell)].append((mean(v[0] for v in values), mean(v[1] for v in values)))
    summary = []
    for cell, domain in sorted(planned.items()):
        status, group, query_type = cell
        pairs = domain_means[cell]
        summary.append(dict(
            status=status, query_group=group, query_type=query_type, recorded_domains=len(domain),
            paired_domains=len(pairs),
            median_mean_delta_af=float(median(v[0] for v in pairs)) if pairs else None,
            median_mean_delta_bytes=float(median(v[1] for v in pairs)) if pairs else None,
        ))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path, nargs='?', default=FIXTURE,
                        help='Local observation CSV or the bundled synthetic example.')
    args = parser.parse_args()
    domain_status, observations = read_observations(args.csv)
    counts = Counter(domain_status.values())
    results = {
        'coverage': {
            'recorded_domains': len(domain_status),
            'observations': len(observations),
            'included_in_analysis': sum(v is not None for v in observations.values()),
        },
        'rm1': {status: counts[status] for status in STATUS},
        'amplification_summary': summarize_rm2(observations),
        'do_pair_summary': summarize_rm3(observations),
    }
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
