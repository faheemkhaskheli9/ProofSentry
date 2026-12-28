"""Shared detector output. Findings are evidence, never verdicts or instructions."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # high, medium, low, info
    evidence_kind: str  # observed_fact, external_report, heuristic, model_inference
    excerpt: str
    source_ref: str
    detector_version: str
    limitations: str
    span: tuple[int, int] | None = None  # Unicode code points in the source, end exclusive
    subject: str = ""  # deduplication key; never persisted


@dataclass(frozen=True)
class Check:
    key: str
    state: str  # completed, unavailable, unsupported, skipped, failed
    detector_version: str
    reason: str | None = None
    mandatory: bool = True


@dataclass
class Output:
    findings: list[Finding] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    language: str | None = None

    def extend(self, other: "Output") -> None:
        self.findings += other.findings
        self.checks += other.checks
        self.language = self.language or other.language
