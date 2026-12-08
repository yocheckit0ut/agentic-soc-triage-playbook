from main import run_pipeline


def test_pipeline_generates_playbook(tmp_path):
    report_file = tmp_path / "report.md"
    output = run_pipeline("data/sample_events.jsonl", report_file)
    assert report_file.exists()
    assert report_file.read_text(encoding="utf-8") == output
    assert "198.51.100.24" in output
    assert "P1-High" in output
    assert "T1083" in output
    assert "T1110" in output
    assert "T1530" in output


def test_benign_traffic_is_not_escalated(tmp_path):
    report_file = tmp_path / "report.md"
    output = run_pipeline("data/sample_events.jsonl", report_file)
    section = output.split("## IP: `203.0.113.88`")[1]
    assert "P3-Low" in section
    assert "Baseline / Low-Risk Activity" in section
