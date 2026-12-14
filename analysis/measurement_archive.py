"""Read filenames and column names from historical and migrated measurement exports."""

import hashlib
import json
from pathlib import Path

MIGRATED_FILES = {
    "logical_observations.csv": "measurement_results.csv",
    "transport_attempts.csv": "dns_transactions.csv",
    "domain_main.csv": "domain_amplification.csv",
    "paired_do.csv": "endpoint_do_comparison.csv",
    "domain_paired_do.csv": "domain_do_comparison.csv",
    "rr_wire_sizes.csv": "dns_record_sizes.csv",
    "coverage_audit.csv": "measurement_coverage.csv",
    "manifest.json": "measurement_info.json",
    "progress.json": "measurement_progress.json",
    "checkpoint.private.sqlite3": "dns_measurements.private.sqlite3",
}

HISTORICAL_COLUMNS = {
    "measurement_id": "obs_id",
    "measurement_group": "role",
    "query_type": "qtype",
    "included_in_analysis": "analysis_included",
    "response_complete": "composition_complete",
    "response_type": "semantics",
    "amplification_factor": "af",
    "max_amplification_factor": "max_observed_af",
    "mean_amplification_factor": "mean_observed_af",
    "amplification_difference": "delta_af",
    "response_size_difference": "delta_response_bytes",
}
for statistic in ("max", "mean"):
    for subset in ("complete", "no_alias"):
        HISTORICAL_COLUMNS[f"{statistic}_{subset}_amplification_factor"] = f"{statistic}_{subset}_af"
    for prefix in ("", "complete_", "no_alias_"):
        HISTORICAL_COLUMNS[
            f"{statistic}_{prefix}amplification_difference"
        ] = f"{statistic}_{prefix}delta_af"
        HISTORICAL_COLUMNS[
            f"{statistic}_{prefix}response_size_difference"
        ] = f"{statistic}_{prefix}delta_response_bytes"


class MeasurementArchive:
    def __init__(self, root: Path):
        self.root = root
        original = (root / "manifest.json").is_file()
        migrated = (root / "measurement_info.json").is_file()
        if original == migrated:
            raise ValueError("Expected exactly one historical or migrated measurement manifest")
        self.migrated = migrated

    def path(self, historical_name: str) -> Path:
        name = MIGRATED_FILES.get(historical_name, historical_name) if self.migrated else historical_name
        return self.root / name

    def manifest(self):
        return json.loads(self.path("manifest.json").read_text())

    def verify_instrument(self, instrument: Path, manifest: dict):
        """Check the matching instrument while preserving historical provenance."""
        historical_digest = manifest["protocol_sha256"]
        expected_digest = historical_digest
        if self.migrated:
            migration = manifest["migration"]
            if migration["original_protocol_sha256"] != historical_digest:
                raise ValueError("Historical instrument digest disagrees with migration metadata")
            expected_digest = migration["refactored_protocol_sha256"]
        if hashlib.sha256(instrument.read_bytes()).hexdigest() != expected_digest:
            raise ValueError("Instrument digest does not match measurement manifest")
        return historical_digest

    def analysis_columns(self, columns):
        """Retain the column vocabulary of previously published analysis outputs."""
        names = [
            HISTORICAL_COLUMNS.get(name, name) if self.migrated else name
            for name in columns
        ]
        if len(names) != len(set(names)):
            raise ValueError("Conflicting historical and migrated measurement columns")
        return names
