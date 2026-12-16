"""Classify stored parent and child evidence; consolidate a frozen thesis archive."""
import argparse
import json
from collections import Counter
from pathlib import Path

from analysis.validate_dnssec_evidence import FIXTURE, classify_rrsets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--evidence', type=Path, help='One evidence object or a JSON array.')
    source.add_argument('--root', type=Path, help='Frozen classification archive.')
    parser.add_argument('--out', type=Path, help='New archive output directory.')
    args = parser.parse_args()
    if args.root:
        if not args.out:
            parser.error('--root requires --out')
        from analysis.consolidate_dnssec_evidence import consolidate
        consolidate(args.root, args.out)
        return
    if args.out:
        parser.error('--out requires --root')
    data = json.loads((args.evidence or FIXTURE).read_text(encoding='utf-8'))
    rows = []
    seen = set()
    for item in data if isinstance(data, list) else [data]:
        zone = item['zone'].lower().rstrip('.')
        if zone in seen:
            parser.error('Duplicate zone in evidence')
        seen.add(zone)
        rows.append({'domain': zone, 'status': classify_rrsets(item)})
    print(json.dumps({'domains': rows, 'counts': Counter(row['status'] for row in rows)}, indent=2))


if __name__ == '__main__':
    main()
