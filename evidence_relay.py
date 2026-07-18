"""EvidenceRelay: deterministic, reviewable evidence mapping."""

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path


class EvidenceStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Evidence:
    id: str
    provider: str
    kind: str
    title: str
    resource: str
    status: EvidenceStatus
    observed_at: datetime


@dataclass(frozen=True)
class MappingRule:
    id: str
    outcome_id: str
    provider: str
    kind: str
    status: EvidenceStatus
    rationale: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    outcome_id: str
    evidence_id: str
    status: EvidenceStatus
    rationale: str


STARTER_RULES = (
    MappingRule(
        "aws-s3-public-access-block-fail", "PR.DS-01", "aws", "configuration",
        EvidenceStatus.FAIL,
        "Disabled S3 public access blocking requires review of data-protection safeguards; it is not a compliance determination.",
    ),
)


def load_evidence(path: Path) -> Evidence:
    raw = json.loads(path.read_text(encoding="utf-8"))
    required = ("id", "provider", "kind", "title", "resource", "status", "observed_at")
    missing = [key for key in required if not isinstance(raw.get(key), str) or not raw[key]]
    if missing:
        raise ValueError(f"Missing non-empty evidence fields: {', '.join(missing)}")
    try:
        status = EvidenceStatus(raw["status"])
    except ValueError as error:
        raise ValueError("status must be one of: pass, fail, unknown") from error
    return Evidence(
        raw["id"], raw["provider"], raw["kind"], raw["title"], raw["resource"], status,
        datetime.fromisoformat(raw["observed_at"].replace("Z", "+00:00")),
    )


def evaluate(evidence: list[Evidence], rules: tuple[MappingRule, ...] = STARTER_RULES) -> list[Finding]:
    indexed: dict[tuple[str, str, EvidenceStatus], list[MappingRule]] = {}
    for rule in rules:
        indexed.setdefault((rule.provider, rule.kind, rule.status), []).append(rule)
    findings: list[Finding] = []
    for item in evidence:
        for rule in indexed.get((item.provider, item.kind, item.status), []):
            findings.append(Finding(rule.id, rule.outcome_id, item.id, item.status, rule.rationale))
    return findings


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Map evidence to reviewable outcomes.")
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    print(json.dumps([asdict(item) | {"status": item.status.value} for item in evaluate([load_evidence(args.evidence)])], indent=2))
