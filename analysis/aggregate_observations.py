"""Summarize local DNS observations by status, maximum AF and paired differences."""

import argparse
from collections import Counter, defaultdict
import csv
from fractions import Fraction
import json
from math import ceil
from pathlib import Path
from statistics import mean, median, quantiles, stdev


FIXTURE = Path(__file__).resolve().parent / 'data' / 'synthetic_observations.csv'
RM2_FIXTURE = FIXTURE.with_name('synthetic_rm2_observations.csv')
STATUS = ('delegated-signed', 'island-signed', 'unsigned')
STATUS_LABELS = {
    'unsigned': 'Unsigned', 'island-signed': 'Island-Signed',
    'delegated-signed': 'Delegated-Signed',
}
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


def read_observations(path, *, rm2_only=False):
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
            scenario = row['measurement_group'].strip()
            if rm2_only and (scenario != 'main' or do_value != '1'
                             or query_type not in OPERATIONAL_QUERY_TYPES):
                continue
            group = query_group(scenario, query_type)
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


def describe_af(values):
    if not values:
        return {}
    percentiles = quantiles(values, n=100, method='inclusive') if len(values) > 1 else values * 99
    return {
        'median': float(median(values)), 'mean': float(mean(values)),
        'sd': stdev(values) if len(values) > 1 else None,
        'q1': float(percentiles[24]), 'q3': float(percentiles[74]),
        'iqr': float(percentiles[74] - percentiles[24]),
        'p95': float(percentiles[94]), 'min': float(min(values)), 'max': float(max(values)),
    }


def summarize_rm2_report(domain_status, observations):
    if not observations:
        raise ValueError('No main DO=1 observations for the five operational query types.')
    maxima = defaultdict(dict)
    for (domain, _, _, query_type, _, _), observation in observations.items():
        if observation is not None:
            af, _ = observation
            domain_maxima = maxima[domain]
            domain_maxima[query_type] = max(af, domain_maxima.get(query_type, af))

    counts = Counter(domain_status.values())
    required_query_types = set(OPERATIONAL_QUERY_TYPES)
    by_query = {query_type: {} for query_type in OPERATIONAL_QUERY_TYPES}
    overall = {}
    for status, label in STATUS_LABELS.items():
        same_status = [values for domain, values in maxima.items() if domain_status[domain] == status]
        for query_type in OPERATIONAL_QUERY_TYPES:
            values = [row[query_type] for row in same_status if query_type in row]
            by_query[query_type][label] = {
                'valid_domains': len(values), 'sample_domains': counts[status], **describe_af(values),
            }
        complete = [median(list(row.values())) for row in same_status
                    if row.keys() == required_query_types]
        overall[label] = {
            'valid_domains': len(complete), 'sample_domains': counts[status], **describe_af(complete),
        }
    return by_query, overall


def render_rm2_chart(overall, dataset):
    title = 'Median Faktor Amplifikasi Keseluruhan Menurut Status DNSSEC pada DO=1'
    intervals = 6
    step = max(1, ceil(max(group.get('median', 0) for group in overall.values()) * 1.1 / intervals))
    scale = 212 / (intervals * step)
    baseline = 282
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="840" height="344" viewBox="0 0 840 344" '
        'role="img" aria-labelledby="title">',
        f'<title id="title">{title}</title>',
        '<rect width="840" height="344" fill="white"/>',
        '<g font-family="Calibri, Lato, sans-serif" fill="#17252f">',
        f'<text x="420" y="27" text-anchor="middle" font-size="20" font-weight="bold">{title}</text>',
    ]
    if dataset == 'synthetic':
        svg.append('<text x="420" y="49" text-anchor="middle" font-size="16">Contoh sintetis</text>')
    for tick in range(intervals + 1):
        y = baseline - scale * step * tick
        svg.extend([
            f'<line x1="90" x2="810" y1="{y:.1f}" y2="{y:.1f}" stroke="#dfe4e7"/>',
            f'<text x="77" y="{y + 5:.1f}" text-anchor="end" font-size="17">{tick * step}</text>',
        ])
    svg.extend([
        f'<path d="M 90 70 V {baseline} H 810" fill="none" stroke="#17252f"/>',
        '<text x="24" y="176" transform="rotate(-90 24 176)" text-anchor="middle" font-size="18">AF (×)</text>',
    ])
    for x, color, (label, group) in zip((210, 450, 690), ('#6e808c', '#427b9c', '#174966'), overall.items()):
        value = group.get('median')
        if value is not None:
            height = value * scale
            y = baseline - height
            number = f'{value:.2f}'.replace('.', ',')
            svg.extend([
                f'<rect x="{x - 60}" y="{y:.2f}" width="120" height="{height:.2f}" fill="{color}"/>',
                f'<text x="{x}" y="{y - 9:.2f}" text-anchor="middle" font-size="19" '
                f'font-weight="bold">{number}×</text>',
            ])
        else:
            svg.append(f'<text x="{x}" y="268" text-anchor="middle" font-size="17">Data tidak lengkap</text>')
        svg.append(f'<text x="{x}" y="312" text-anchor="middle" font-size="19">{label}</text>')
    svg.append('</g></svg>')
    return '\n'.join(svg) + '\n'


def write_rm2_report(path, output, dataset, *, chart=True):
    domain_status, observations = read_observations(path, rm2_only=True)
    by_query, overall = summarize_rm2_report(domain_status, observations)
    output.mkdir(parents=True, exist_ok=True)
    with (output / 'rm2_by_query.csv').open('w', encoding='utf-8', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(['dataset', 'query_type', *[column for label in STATUS_LABELS.values()
                        for column in (f'{label}_median_af', f'{label}_valid_domains')]])
        for query_type, groups in by_query.items():
            writer.writerow([dataset, query_type, *[value for group in groups.values()
                            for value in (group.get('median'), group['valid_domains'])]])
    summary = {'dataset': dataset, 'measurement_group': 'main', 'do': 1,
               'operational_query_types': OPERATIONAL_QUERY_TYPES, 'overall': overall, 'by_query': by_query}
    (output / 'rm2_distribution.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    if chart:
        (output / 'rm2_median_af.svg').write_text(render_rm2_chart(overall, dataset), encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path, nargs='?',
                        help='Local observation CSV or the bundled synthetic example.')
    parser.add_argument('--rm2-out', type=Path, help='Write the DO=1 operational RM2 report to this directory.')
    parser.add_argument('--dataset', choices=('synthetic', 'historical'), default='synthetic',
                        help='Label the RM2 report; historical requires an explicit private observation CSV.')
    args = parser.parse_args()
    if args.dataset == 'historical' and (args.csv is None or args.rm2_out is None):
        parser.error('--dataset historical requires a local CSV and --rm2-out.')
    if args.rm2_out is not None:
        write_rm2_report(args.csv or RM2_FIXTURE, args.rm2_out, args.dataset)
        return
    domain_status, observations = read_observations(args.csv or FIXTURE)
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
