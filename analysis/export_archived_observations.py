"""Rebuild research CSV exports from a complete SQLite measurement archive."""

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sqlite3
from statistics import mean

if __package__:
    from .measurement_archive import MeasurementArchive
else:
    from measurement_archive import MeasurementArchive


def write_csv(path, rows, omit=()):
    rows = [{k: v for k, v in r.items() if k not in omit} for r in rows]
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with Path(path).open('w', newline='', encoding='utf-8') as f:
        if keys:
            writer = csv.DictWriter(f, keys)
            writer.writeheader()
            writer.writerows(rows)


def export(conn, plan, root):
    observed = [json.loads(r[0]) for r in conn.execute('SELECT data FROM measurement_results')]
    dns_transactions = [json.loads(r[0]) for r in conn.execute('SELECT data FROM dns_transactions')]
    omitted = ('ip', 'ns', 'local_source', 'qname', 'query_id', 'raw_query_base64', 'raw_response_base64', 'rr_records')
    write_csv(root / 'measurement_results.csv', observed, omit=omitted)
    write_csv(root / 'dns_transactions.csv', dns_transactions, omit=omitted)
    # Individual wire lengths are exported without owner names or raw data.
    rr_rows = []
    for r in observed:
        if not r.get('response_valid'):
            continue
        for rr in r.get('rr_records', []):
            rr_rows.append(dict(measurement_id=r['measurement_id'], domain=r['domain'], status=r['status'],
                measurement_group=r['measurement_group'], query_type=r['query_type'], do=r['do'], endpoint_label=r['endpoint_label'],
                tc=r['tc'], natural_apex_nxdomain=r.get('natural_apex_nxdomain',False),
                response_complete=r.get('response_complete',False),
                **{k:v for k,v in rr.items() if k not in ('owner','ttl')}))
    write_csv(root / 'dns_record_sizes.csv', rr_rows)
    write_csv(root / 'natural_apex_nxdomain.csv', [r for r in observed if r.get('natural_apex_nxdomain')], omit=omitted)
    groups = defaultdict(list)
    planned = Counter((r['domain'], r['status'], r['measurement_group'], r['query_type'], r['do']) for r in plan)
    for r in observed:
        groups[(r['domain'], r['status'], r['measurement_group'], r['query_type'], r['do'])].append(r)
    domain_rows = []
    for (domain, status, measurement_group, query_type, do), count in sorted(planned.items()):
        rows = groups[(domain, status, measurement_group, query_type, do)]
        eligible = [r for r in rows if r.get('included_in_analysis') and r.get('amplification_factor') is not None]
        afs = [r['amplification_factor'] for r in eligible]
        resps = [r['response_bytes'] for r in eligible]
        complete_afs = [r['amplification_factor'] for r in eligible if not r.get('tc')]
        no_alias = [r['amplification_factor'] for r in eligible if not r.get('cname_present')]
        domain_rows.append(dict(domain=domain, dnssec_status=status, measurement_group=measurement_group, query_type=query_type, do=do,
            endpoints_planned=count, endpoints_observed=len(rows), endpoints_valid=len(afs),
            endpoints_complete=len(complete_afs), max_amplification_factor=max(afs, default=None),
            mean_amplification_factor=mean(afs) if afs else None,
            max_response_bytes=max(resps, default=None), mean_response_bytes=mean(resps) if resps else None,
            max_no_alias_amplification_factor=max(no_alias, default=None), mean_no_alias_amplification_factor=mean(no_alias) if no_alias else None,
            natural_apex_nxdomain=sum(bool(r.get('natural_apex_nxdomain')) for r in rows),
            max_complete_amplification_factor=max(complete_afs, default=None),
            mean_complete_amplification_factor=mean(complete_afs) if complete_afs else None,
            truncated=sum(bool(r.get('tc')) for r in rows),
            missing=count-len(afs)))
    write_csv(root / 'domain_amplification.csv', [r for r in domain_rows if r['measurement_group'] == 'main'])
    write_csv(root / 'domain_diagnostics.csv', [r for r in domain_rows if r['measurement_group'] != 'main'])
    paired = defaultdict(dict)
    for r in observed:
        if r.get('included_in_analysis') and r.get('amplification_factor') is not None:
            paired[(r['domain'], r['status'], r['endpoint_label'], r['measurement_group'], r['query_type'])][r['do']] = r
    pair_rows = []
    for (domain, status, endpoint, measurement_group, query_type), conditions in sorted(paired.items()):
        if set(conditions) != {0, 1}:
            continue
        a, b = conditions[0], conditions[1]
        pair_rows.append(dict(domain=domain, status=status, endpoint_label=endpoint,
            measurement_group=measurement_group, query_type=query_type, amplification_factor_do0=a['amplification_factor'], amplification_factor_do1=b['amplification_factor'],
            amplification_difference=b['amplification_factor']-a['amplification_factor'], response_bytes_do0=a['response_bytes'],
            response_bytes_do1=b['response_bytes'],
            response_size_difference=b['response_bytes']-a['response_bytes'],
            truncated_either=bool(a.get('tc') or b.get('tc')),
            alias_either=bool(a.get('cname_present') or b.get('cname_present'))))
    write_csv(root / 'endpoint_do_comparison.csv', pair_rows)
    paired_domains = defaultdict(list)
    for r in pair_rows:
        paired_domains[(r['domain'], r['status'], r['measurement_group'], r['query_type'])].append(r)
    pair_domain_rows = []
    for domain, status, measurement_group, query_type in sorted({(d,s,r,q) for d,s,r,q,o in planned}):
        v = paired_domains[(domain,status,measurement_group,query_type)]
        row = dict(domain=domain,status=status,measurement_group=measurement_group,query_type=query_type,
                   n_paired_endpoints=len(v),n_truncated_pairs=sum(r['truncated_either'] for r in v))
        for label, subset in [('',v), ('complete_', [r for r in v if not r['truncated_either']]),
                              ('no_alias_', [r for r in v if not r['alias_either']])]:
            if label: row['n_'+label+'pairs'] = len(subset)
            for field in ('amplification_difference','response_size_difference'):
                values = [r[field] for r in subset]
                row['max_'+label+field] = max(values, default=None)
                row['mean_'+label+field] = mean(values) if values else None
        pair_domain_rows.append(row)
    write_csv(root / 'domain_do_comparison.csv', pair_domain_rows)
    audit = defaultdict(Counter)
    for r in observed:
        key = (r['status'],r['measurement_group'],r['query_type'],r['do'])
        c = audit[key]
        c['observed'] += 1
        c['response_valid'] += bool(r.get('response_valid'))
        c['included_in_analysis'] += bool(r.get('included_in_analysis'))
        c['truncated'] += bool(r.get('tc') and r.get('response_valid'))
        c['natural_apex_nxdomain'] += bool(r.get('natural_apex_nxdomain'))
        if r.get('error'): c['error:'+r['error']] += 1
    plan_counts = Counter((r['status'],r['measurement_group'],r['query_type'],r['do']) for r in plan)
    write_csv(root/'measurement_coverage.csv', [dict(status=k[0],measurement_group=k[1],query_type=k[2],do=k[3],planned=n,
        observed=audit[k]['observed'],response_valid=audit[k]['response_valid'],
        included_in_analysis=audit[k]['included_in_analysis'],truncated=audit[k]['truncated'],
        natural_apex_nxdomain=audit[k]['natural_apex_nxdomain'],
        not_included=n-audit[k]['included_in_analysis'],
        error_counts=json.dumps({x:y for x,y in audit[k].items() if x.startswith('error:')})) for k,n in sorted(plan_counts.items())])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--measurement', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    root, output = args.measurement.resolve(), args.out.resolve()
    if output == root or root in output.parents:
        raise ValueError('Output must be outside the archive.')
    archive = MeasurementArchive(root)
    if not archive.migrated:
        raise ValueError('This exporter expects the measurement_info.json archive format.')
    database = archive.path('checkpoint.private.sqlite3')
    with sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True) as conn:
        conn.execute('PRAGMA query_only=ON')
        rows = [json.loads(data) for (data,) in conn.execute('SELECT data FROM measurement_results')]
        planned = sum(int(row['planned']) for row in read_coverage(archive))
        if len(rows) != planned or len({row['measurement_id'] for row in rows}) != planned:
            raise ValueError('The archive must contain a unique stored result for every planned observation.')
        # Reuse the frozen observation keys only after confirming complete coverage.
        output.mkdir(parents=True, exist_ok=False)
        export(conn, rows, output)
    print(f'Exported {len(rows)} archived observations to {output}')


def read_coverage(archive):
    with archive.path('coverage_audit.csv').open(encoding='utf-8', newline='') as file:
        return list(csv.DictReader(file))


if __name__ == '__main__':
    main()
