"""Unit test for the EMSCAD benchmark evaluation helper."""

from pathlib import Path
import sys

# Ensure scripts/ is importable during test execution
_SCRIPTS_DIR = str(Path(__file__).resolve().parents[2] / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from evaluate_emscad import evaluate_csv  # noqa: E402

from jobtruth.schemas import RiskLevel  # noqa: E402


def test_evaluate_csv_computes_metrics_on_sample_rows(tmp_path: Path) -> None:
    """Evaluation script should compute precision, recall, F1, and confusion counts."""
    sample_csv = tmp_path / "sample_emscad.csv"
    sample_csv.write_text(
        "title,company_profile,description,requirements,benefits,salary_range,location,fraudulent\n"
        '"Data Entry","Fast growth","Pay $45 registration fee and contact on Telegram @scam","None","","$500/day","Remote",1\n'
        '"Python Engineer","Northstar builds cloud software","Build REST APIs in Python and PostgreSQL.","3+ years Python","Health insurance","$110000-$130000","Austin, TX",0\n',
        encoding="utf-8",
    )

    metrics = evaluate_csv(
        sample_csv,
        threshold_levels={RiskLevel.MODERATE_RISK, RiskLevel.HIGH_RISK, RiskLevel.CRITICAL_RISK},
    )
    assert metrics["total"] == 2
    assert metrics["tp"] == 1
    assert metrics["tn"] == 1
    assert metrics["fp"] == 0
    assert metrics["fn"] == 0
    assert metrics["f1"] == 1.0
