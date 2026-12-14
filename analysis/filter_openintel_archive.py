"""Extract the academic-domain subset from five archived OpenINTEL Parquet files."""

import argparse
from pathlib import Path

import duckdb


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='Directory with archived Parquet files.')
    parser.add_argument('--out', type=Path, required=True, help='New directory for filtered exports.')
    args = parser.parse_args()
    source, output = args.source.resolve(), args.out.resolve()
    if output == source or source in output.parents:
        raise ValueError('Output must be outside the archive.')
    files = sorted(source.glob('part-*.parquet'))

    if len(files) != 5:
        raise ValueError(
            f"Expected 5 Parquet files, found {len(files)}"
        )

    output.mkdir(parents=True, exist_ok=False)
    con = duckdb.connect()
    con.execute("SET memory_limit='2GB'")
    con.execute("SET threads=2")

    data = con.read_parquet(
        [str(f) for f in files],
        union_by_name=True,
        filename=True
    )

    data.create_view("openintel")

    con.execute("""
    CREATE TABLE acid AS
    SELECT
        regexp_extract(
            lower(rtrim(query_name, '.')),
            '([a-z0-9-]+[.]ac[.]id)$',
            1
        ) AS base_domain,
        *
    FROM openintel
    WHERE regexp_matches(
        lower(rtrim(query_name, '.')),
        '(^|[.])[a-z0-9-]+[.]ac[.]id$'
    )
    """)

    # Preserve all original DNS attributes.
    con.execute("COPY acid TO ? (FORMAT PARQUET, COMPRESSION ZSTD)",
                [str(output / 'openintel_acid_combined.parquet')])

    con.execute("COPY acid TO ? (HEADER, DELIMITER ',')",
                [str(output / 'openintel_acid_combined.csv')])

    print("Domain count:")
    print(con.sql("""
    SELECT COUNT(DISTINCT base_domain)
    FROM acid
    """))

    print("DNS record coverage:")
    print(con.sql("""
    SELECT
        response_type,
        COUNT(*) AS total_records,
        COUNT(DISTINCT base_domain) AS domains
    FROM acid
    GROUP BY response_type
    ORDER BY domains DESC
    """))

    print("Source file coverage:")
    print(con.sql("""
    SELECT
        filename,
        COUNT(*) AS records,
        COUNT(DISTINCT base_domain) AS domains,
        MIN(timestamp) AS first_observation,
        MAX(timestamp) AS last_observation
    FROM acid
    GROUP BY filename
    """))

    print("Extraction completed.")


if __name__ == '__main__':
    main()
