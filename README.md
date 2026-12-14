# Safe DNS Active Measurement

Python code for the DNSSEC amplification thesis by Syifani Adillah Salsabila. The repository contains the offline research pipeline for research questions RM1–RM3 and a five-stage simulation with synthetic data. The research pipeline reads archived evidence and observations. The historical field collection instrument and individual research records are kept in the thesis workspace.

## Review the thesis code

| Thesis question | Where to start | What the code does |
| --- | --- | --- |
| Candidate frame · OpenINTEL source preparation | [Archive filter](analysis/filter_openintel_archive.py) | Reads the five stored Parquet parts and extracts .ac.id records for the source list. |
| RM1 · DNSSEC implementation in the candidate frame | [DNSSEC classification](analysis/classify_archived_dnssec.py), [evidence consolidation](analysis/consolidate_dnssec_evidence.py), [verified status profile](analysis/analyze_metadata_supplement.py) | Checks recorded DNSKEY and SOA exchanges against parent-zone evidence, consolidates classification and denial evidence, and counts the full 1,056-domain candidate frame. |
| RM2 · Amplification by DNSSEC status and query type | [Response decoding](analysis/decode_dns_response.py), [CSV export](analysis/export_archived_observations.py), [statistical analysis](analysis/analyze_amplification.py) | Calculates AF as response bytes divided by query bytes, takes the maximum AF across eligible endpoints for each domain and DO condition, and summarizes the domain-level values by group. |
| RM3 · Changes in AF and response size when the DO bit changes | [CSV export](analysis/export_archived_observations.py), [statistical analysis](analysis/analyze_amplification.py) | Pairs eligible DO=0 and DO=1 observations for the same endpoint and query scenario, calculates ΔAF and ΔS as DO=1 minus DO=0, averages the pairs within each domain, and summarizes those domain means. |
| Measurement checks and supporting analysis | [Wire size check](analysis/verify_wire_sizes.py), [loopback calibration replay](analysis/replay_local_calibration.py), [recorded timing audit](analysis/audit_recorded_timing.py), [metadata supplement](analysis/analyze_metadata_supplement.py) | Checks DNS message sizes, replays the decoder against captured loopback packets, compares recorded timing intervals, and produces algorithm, key-size, and cohort sensitivity summaries. |

The five operational query types are **A, AAAA, NS, MX, and TXT**. DNSKEY supports the cryptographic analysis. ANY and negative responses are additional checks. The field archive preserves its recorded file and column names. Its **main** group includes DNSKEY, so the analysis exports can contain DNSKEY rows alongside the five operational query types. The thesis uses those DNSKEY rows for supporting analysis.

The 1,010 domains in the active measurement sample are the eligible subset of the 1,056-domain RM1 frame. The sample includes 29 Delegated-Signed, 124 Island-Signed, and 857 Unsigned domains. The other 46 candidates are reported as Indeterminate in the full-frame RM1 profile.

## Run the simulation

Use Python 3.12. The simulation and compact CSV summary use the standard library.

```bash
python3 active_measurement_simulation/simulate_dnssec_active_measurement.py
```

The simulation normalizes candidate names, classifies DNSSEC evidence, selects endpoints from recorded SOA evidence, reconciles the five DNS message sections and calculates AF, then aggregates by domain and pairs the DO conditions. E01 uses a 40-byte query and 72- and 176-byte responses, giving ΔAF = +2.600 and ΔS = +104 bytes. E02 has a valid DO=1 response with AF = 5.000. That response contributes to RM2. RM3 requires both responses, so the E02 pair is incomplete.

The [historical group summary](active_measurement_simulation/data/historical_group_summary.json) is labeled separately in the simulation output. It reports historical coverage and RM1 status counts and includes the A and TXT results from Tables 6.2 and 6.3. The source is Syifani Adillah Salsabila, *Evaluasi Faktor Amplifikasi Respons DNS pada Domain .ac.id Berdasarkan Status Implementasi DNSSEC dan Tipe Kueri*, P2 revision, with the full-frame RM1 counts confirmed against the verified archive. The synthetic inputs were created independently of the research data.

## Verify a clean checkout

Run the standard-library examples from the repository root.

```bash
set -eu
script=active_measurement_simulation/simulate_dnssec_active_measurement.py
output=$(mktemp)
trap 'rm -f "$output"' EXIT
python3 -I -B "$script" > "$output"
diff -u active_measurement_simulation/expected/simulation_output.txt "$output"
root=$(pwd)
(cd "${TMPDIR:-/tmp}" && python3 -I -B "$root/$script") > "$output"
diff -u active_measurement_simulation/expected/simulation_output.txt "$output"
python3 -I -B analysis/aggregate_observations.py
test -z "$(git status --porcelain)"
```

Use an isolated Python environment to install the pinned research dependencies. After installation, each command below runs offline.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r analysis/requirements.txt
python analysis/validate_dnssec_evidence.py
python analysis/classify_archived_dnssec.py
python analysis/verify_wire_sizes.py
```

The bundled examples yield **Delegated-Signed**, eight passing classification cases, and **message_size_verified: true**, respectively. The compact CSV example demonstrates the calculation with synthetic rows. The archive-based commands below run the analysis used to check the thesis tables.

## Reproduce the historical analysis locally

These commands require the privately retained archives. Set **archive_root** to the directory containing the frozen classification evidence, endpoint inventory, and field measurement exports. The output directory is outside the archive. Files created by these commands stay on the computer where they run.

```bash
archive_root=/path/to/private/archive
field="$archive_root/results/field_measurement/main_02_wire_audit"
output=$(mktemp -d)

python analysis/consolidate_dnssec_evidence.py \
  --root "$archive_root" --out "$output/classification"

python analysis/analyze_amplification.py \
  --measurement "$field" \
  --endpoints "$archive_root/dataset_b_endpoints.csv" \
  --frame "$output/classification/domain_master_B10.csv" \
  --rm1-status-col B10_Implementation_Status \
  --out "$output/analysis"

python analysis/analyze_metadata_supplement.py \
  --archive "$archive_root/metadata_final_review.zip" \
  --out "$output/metadata"
```

For RM1, open **rm1_status_profile.csv** in the analysis output or **rm1_status_profile_verified.csv** in the metadata output. For RM2, find the **max_observed_af** and **max_response_bytes** rows at DO=1 in **rm2_descriptive.csv**. For RM3, find the **mean_delta_af** and **mean_delta_response_bytes** rows in **rm3_paired_descriptive.csv**. The **n** column gives the number of domains. The five operational query types give 15 status-by-query cells for each question.

Run the source filter, archive integrity and calibration checks separately. The source filter takes the directory containing the five original OpenINTEL Parquet parts.

```bash
python analysis/filter_openintel_archive.py --source /path/to/openintel-parts --out "$output/openintel"

python analysis/export_archived_observations.py \
  --measurement "$field" --out "$output/exports"

python analysis/replay_local_calibration.py \
  --root "$archive_root" --out "$output/calibration"

python analysis/audit_recorded_timing.py \
  --measurement "$field" \
  --local "$archive_root/results/validation/transport_local_v3" \
  --instrument "$archive_root/measure_dns.py" > "$output/timing.json"
```

The timing audit reads the instrument file only to verify its hash. Per-domain CSVs, endpoint inventories, packet captures, archived wire data, SQLite databases, and calibration archives stay in the private workspace.

## License

The code and synthetic inputs are licensed under the [MIT License](LICENSE). Historical aggregate figures are attributed to the thesis as described above.
