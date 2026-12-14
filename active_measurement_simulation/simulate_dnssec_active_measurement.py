"""Run the five-stage DNSSEC simulation using local data."""

import argparse
from collections import Counter
from fractions import Fraction
from ipaddress import ip_address
import json
from pathlib import Path
from statistics import median, mean


DATA = Path(__file__).resolve().parent / 'data'
STATUS = ('Delegated-Signed', 'Island-Signed', 'Unsigned')
QUERY_GROUPS = {
    'A': 'operational', 'AAAA': 'operational', 'NS': 'operational',
    'MX': 'operational', 'TXT': 'operational', 'DNSKEY': 'cryptographic support',
    'ANY': 'additional ANY check', 'NEGATIVE_A': 'additional negative-response check',
}


def format_number(value, digit=3, signed=False):
    return format(float(value), f'{"+" if signed else ""}.{digit}f')


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def normalize_name(label):
    return label.strip().removesuffix('.').upper()


def build_sampling_frame(sources):
    name = {normalize_name(label) for values in sources.values()
            for label in values}
    if '' in name:
        raise ValueError('Empty candidate name.')
    return sorted(name)


def classify_dnssec(evidence):
    if any(type(value) is not bool for value in evidence.values()):
        raise ValueError('Evidence indicators must be true or false.')
    if ((evidence.get('matching_ds') and evidence.get('ds_absent'))
            or (evidence.get('valid_signature') and evidence.get('dnssec_material_absent'))):
        return None
    if evidence.get('valid_signature'):
        if evidence.get('matching_ds'):
            return 'Delegated-Signed'
        if evidence.get('ds_absent'):
            return 'Island-Signed'
    if evidence.get('ds_absent') and evidence.get('dnssec_material_absent'):
        return 'Unsigned'
    return None


def select_endpoints(candidates):
    def ordering(endpoint):
        ip = ip_address(endpoint['address'])
        return ip.version, endpoint['name'].lower(), int(ip)

    selected = []
    address = set()
    for endpoint in sorted((e for e in candidates if e['soa_valid'] is True), key=ordering):
        ip = ip_address(endpoint['address'])
        if ip not in address:
            address.add(ip)
            selected.append(endpoint['label'])
        if len(selected) == 2:
            break
    if len(selected) != len(set(selected)):
        raise ValueError('Duplicate label in selected endpoints.')
    return selected


def calculate_amplification(observations, selected_endpoints, query_types):
    results = {}
    for row in observations:
        domain, endpoint, query, do = (row[key] for key in ('domain', 'endpoint', 'query', 'do'))
        domain = normalize_name(domain)
        key = (domain, endpoint, query, do)
        if (endpoint not in selected_endpoints.get(domain, ()) or query not in query_types
                or type(do) is not int or do not in (0, 1) or key in results):
            raise ValueError(f'Invalid or duplicate observation key: {key}')
        if row.get('status') == 'missing':
            results[key] = None
            continue
        query_size, response_size = row['query_bytes'], row['response_bytes']
        parts = row['section_bytes']
        if (row.get('status') != 'valid' or type(query_size) is not int
                or type(response_size) is not int or query_size <= 0 or response_size <= 0
                or len(parts) != 5 or any(type(x) is not int or x < 0 for x in parts)
                or parts[0] != 12 or sum(parts) != response_size):
            raise ValueError(f'Invalid message section sizes: {key}')
        af = Fraction(response_size, query_size)
        results[key] = (af, response_size)
        print(f'  {domain}/{endpoint} {query} DO={do}: '
              f'{" + ".join(map(str, parts))} = {response_size} B, '
              f'AF {response_size}/{query_size} = {format_number(af)}×')
    expected = {(d, e, q, do) for d, endpoints in selected_endpoints.items()
                for e in endpoints for q in query_types for do in (0, 1)}
    if set(results) != expected:
        raise ValueError('Set the status to "missing" for each missing observation.')
    return results


def aggregate_domains(results, selected_endpoints, query_types):
    group_maxima = {q: [] for q in query_types if QUERY_GROUPS[q] == 'operational'}
    for query in query_types:
        for domain, endpoints in selected_endpoints.items():
            af_do1 = []
            af_differences, byte_differences = [], []
            if len(query_types) > 1:
                print(f'  {domain}, query {query} ({QUERY_GROUPS[query]})')
            for endpoint in endpoints:
                do0, do1 = (results[domain, endpoint, query, do] for do in (0, 1))
                if do1 is not None:
                    af_do1.append(do1[0])
                if do0 is None or do1 is None:
                    missing = '/'.join(str(i) for i, obs in enumerate((do0, do1)) if obs is None)
                    print(f'  {domain}/{endpoint}: incomplete pair (DO={missing} missing)')
                    continue
                delta_af = do1[0] - do0[0]
                delta_byte = do1[1] - do0[1]
                af_differences.append(delta_af)
                byte_differences.append(delta_byte)
                print(f'  {domain}/{endpoint}: ΔS {delta_byte:+} B, ΔAF {format_number(delta_af, signed=True)}×')
            if af_do1:
                maximum = max(af_do1)
                if QUERY_GROUPS[query] == 'operational':
                    group_maxima[query].append((domain, maximum))
                print(f'  {domain}: maximum AF at DO=1 {format_number(maximum)}×')
            else:
                print(f'  {domain}: maximum AF at DO=1 unavailable')
            if af_differences:
                print(f'  {domain}: {len(af_differences)} pairs, mean ΔAF '
                      f'{format_number(mean(af_differences), signed=True)}× and ΔS '
                      f'{format_number(mean(byte_differences), 1, signed=True)} B')
            else:
                print(f'  {domain}: 0 pairs, differences unavailable')
    return group_maxima


def print_historical_summary(summary):
    print('\nHistorical thesis aggregates (P2 revision)')
    coverage = summary['coverage']
    print(f"  Frame {coverage['candidates']}, excluded {coverage['excluded']}, "
          f"sample {coverage['domain']}, endpoints {coverage['endpoint']}.")
    print(f"  {coverage['completed']}/{coverage['planned']} observations completed, "
          f"{coverage['included_in_analysis']} included in analysis.")
    for status, count in summary['rm1_candidate_frame'].items():
        print(f"  RM1 candidate frame, {status}: {count}/{coverage['candidates']}.")
    for status, row in summary['measurement_sample_status'].items():
        print(f"  Measurement sample, {status}: {row['domain']}/{coverage['domain']} ({row['percent']}%).")
    for row in summary['rm2']:
        print(f"  RM2 {row['query']} DO=1, {row['status']}: {row['valid_domains']} valid domains, "
              f"median maximum AF {row['median_maximum_af']}×, median response size {row['median_response_bytes']} B.")
    for row in summary['rm3']:
        print(f"  RM3 {row['query']}, {row['status']}: {row['paired_domains']} paired domains, "
              f"median ΔAF {row['median_delta_af']}×, median ΔS {row['median_delta_bytes']} B.")


def run(data, summary):
    print('Stage 1 | Candidate frame')
    print(f"  Input: {data['description']}")
    frame = build_sampling_frame(data['sources'])
    print(f'  {len(frame)} unique names after normalization.')
    print('\nStage 2 | DNSSEC classification')
    evidence = {normalize_name(name): value for name, value in data['evidence'].items()}
    endpoint_candidates = {normalize_name(name): options for name, options in data['endpoint'].items()}
    status = {}
    for domain in frame:
        status[domain] = classify_dnssec(evidence.get(domain, {}))
        print(f'  {domain}: {status[domain] or "excluded because evidence is incomplete"}')
    counts = Counter(status.values())
    for group in STATUS:
        print(f'  {group}: {counts[group]}')
    print('\nStage 3 | Endpoint selection and query groups')
    selected_endpoints = {
        d: select_endpoints(endpoint_candidates.get(d, [])) for d in frame if status[d]
    }
    for domain, endpoints in selected_endpoints.items():
        print(f'  {domain}: {", ".join(endpoints) or "no valid endpoint"}')
    for query, block in QUERY_GROUPS.items():
        print(f'  {query} → {block}')
    print('\nStage 4 | Message size reconciliation and AF')
    query_types = data['query_types']
    if (not query_types or len(query_types) != len(set(query_types))
            or any(q not in QUERY_GROUPS for q in query_types)):
        raise ValueError('Invalid list of query types.')
    results = calculate_amplification(data['observations'], selected_endpoints, query_types)
    print('\nStage 5 | Domain aggregation and DO pairs')
    maximum = aggregate_domains(results, selected_endpoints, query_types)
    for query, value in maximum.items():
        for group in STATUS:
            values = [af for domain, af in value if status[domain] == group]
            if counts[group]:
                median_text = f'{format_number(median(values))}×' if values else 'unavailable'
                print(f'  RM2 {query} {group}: {len(values)}/{counts[group]} valid domains, '
                      f'median maximum {median_text}')
    print_historical_summary(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=DATA / 'synthetic_scenario.json',
                        help='Local JSON file in the simulation input format.')
    args = parser.parse_args()
    run(read_json(args.data), read_json(DATA / 'historical_group_summary.json'))


if __name__ == '__main__':
    main()
