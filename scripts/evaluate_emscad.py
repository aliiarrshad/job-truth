"""Offline detection quality benchmark against the EMSCAD CSV dataset.

Usage:
    python scripts/evaluate_emscad.py path/to/fake_job_postings.csv
"""

import argparse
import csv
from pathlib import Path

from jobtruth.detectors.base import NormalizedPosting
from jobtruth.detectors.channel import ChannelDetector
from jobtruth.detectors.claims import ClaimsQualityDetector
from jobtruth.detectors.financial import FinancialScamDetector
from jobtruth.detectors.identity import IdentityDetector
from jobtruth.schemas import FindingType, RiskLevel
from jobtruth.scoring.engine import score_investigation


def evaluate_csv(csv_path: Path, threshold_levels: set[RiskLevel]) -> dict[str, float | int]:
    """Run deterministic detectors offline over an EMSCAD CSV and compute metrics."""
    detectors = [
        FinancialScamDetector(),
        ChannelDetector(),
        ClaimsQualityDetector(),
        IdentityDetector(),
    ]

    tp = fp = tn = fn = 0
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            actual_fraud = str(row.get("fraudulent", "0")).strip() == "1"
            description_parts = [
                row.get("company_profile", ""),
                row.get("description", ""),
                row.get("requirements", ""),
                row.get("benefits", ""),
            ]
            posting = NormalizedPosting(
                title=row.get("title", "") or "",
                salary_text=row.get("salary_range", "") or "",
                location=row.get("location", "") or "",
                description="\n".join(p for p in description_parts if p),
            )
            items = []
            for det in detectors:
                items.extend(det.analyze(posting))

            verdict = score_investigation(
                posting=posting,
                evidence_items=items,
                verified_facts=[i for i in items if i.finding_type == FindingType.VERIFIED_FACT],
                unverified_claims=[],
                fetch_status="NOT_REQUESTED",
            )
            predicted_fraud = verdict.risk_level in threshold_levels

            if predicted_fraud and actual_fraud:
                tp += 1
            elif predicted_fraud and not actual_fraud:
                fp += 1
            elif not predicted_fraud and not actual_fraud:
                tn += 1
            else:
                fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "total": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate JobTruth detectors on EMSCAD CSV.")
    parser.add_argument("csv_path", type=Path, help="Path to fake_job_postings.csv")
    args = parser.parse_args()

    if not args.csv_path.exists():
        raise SystemExit(f"Dataset file not found: {args.csv_path}")

    metrics = evaluate_csv(
        args.csv_path,
        threshold_levels={RiskLevel.MODERATE_RISK, RiskLevel.HIGH_RISK, RiskLevel.CRITICAL_RISK},
    )
    print("JobTruth EMSCAD Evaluation (Offline Text-Only Detectors):")
    for key, val in metrics.items():
        print(f"  {key}: {val}")


if __name__ == "__main__":
    main()
