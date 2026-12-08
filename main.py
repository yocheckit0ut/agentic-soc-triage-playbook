"""Entry point: parse telemetry, cluster chains, map ATT&CK, emit a playbook."""

import sys
from pathlib import Path

from src.log_parser import build_ip_features, load_events
from src.playbook_generator import render_playbook_markdown
from src.session_clusterer import score_and_classify_ips


def run_pipeline(
    input_path: str | Path = "data/sample_events.jsonl",
    output_path: str | Path = "playbook_report.md",
) -> str:
    """Run the full triage pipeline and write the Markdown playbook to disk."""
    events = load_events(input_path)
    features = build_ip_features(events)
    scored = score_and_classify_ips(features)
    report = render_playbook_markdown(scored)
    Path(output_path).write_text(report, encoding="utf-8")
    return report


if __name__ == "__main__":
    # Windows consoles default to a legacy code page; make the UTF-8 report printable.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(run_pipeline())
