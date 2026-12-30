from workbench import verify


def test_record_and_read(tmp_path, monkeypatch):
    monkeypatch.setenv("SECFLOW_LOG", str(tmp_path / "log.jsonl"))
    verify.record("r1", "finding one", "accept", "ok")
    verify.record("r2", "finding two", "reject", "bad")
    assert len(verify.entries()) == 2
    assert len(verify.accepted_findings()) == 1
    assert verify.accepted_findings()[0]["result_id"] == "r1"
