"""Form the candidate frame from a ranked Tranco ZIP and archived OpenINTEL records."""
import argparse
import csv
import io
import re
from pathlib import Path
from zipfile import ZipFile

import duckdb


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tranco', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True,
                        help='Directory of five part-*.parquet files, or the combined Parquet file.')
    parser.add_argument('--out', type=Path, required=True, help='New candidate CSV')
    args = parser.parse_args()
    parts = sorted(args.source.glob('part-*.parquet')) if args.source.is_dir() else [args.source]
    if args.source.is_dir() and len(parts) != 5:
        parser.error('Expected five archived OpenINTEL parts.')
    suffix = re.compile(r'(?:^|\.)([a-z0-9-]+\.ac\.id)$')
    tranco = set()
    with ZipFile(args.tranco) as archive, archive.open('top-1m.csv') as stream:
        for rank, name in csv.reader(io.TextIOWrapper(stream, encoding='utf-8-sig')):
            match = suffix.search(name.strip().lower().rstrip('.'))
            if match:
                tranco.add(match[1])
    with duckdb.connect() as db:
        records = db.read_parquet([str(path) for path in parts], union_by_name=True)
        records.create_view('records')
        query = """SELECT DISTINCT regexp_extract(lower(rtrim(trim(query_name), '.')),
                   '(^|[.])([a-z0-9-]+[.]ac[.]id)$', 2) AS apex FROM records"""
        openintel = {name for name, in db.execute(query).fetchall() if name}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8', newline='') as output:
        writer = csv.writer(output)
        writer.writerow(['domain', 'tranco', 'openintel'])
        for name in sorted(tranco | openintel):
            writer.writerow([name, int(name in tranco), int(name in openintel)])
    print(f'Tranco {len(tranco)}, OpenINTEL {len(openintel)}, union {len(tranco | openintel)}')


if __name__ == '__main__':
    main()
