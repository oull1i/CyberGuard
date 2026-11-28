"""Integration checks against the actual offline analyzer; synthetic fixtures only."""
import json
import pytest
from analyzer import analyze, URLValidationError
from triage_lab import scan_rows, evaluate, read_csv, metrics

def test_actual_analyzer_and_private_report():
    url = "http://paypa1.example/verify/password?private=never-echo"
    report = scan_rows([{"url": url, "label": "phishing"},
                        {"url": "https://example.com", "label": "benign"},
                        {"url": "not a URL", "label": "benign"}],
                       analyze, URLValidationError, labeled=True)
    assert report["results"][0]["score"] == analyze(url)["risk_score"]
    assert report["analyzed"] == 2 and report["invalid"] == 1
    assert report["evaluation"]["production_high_threshold"]["tp"] == 1
    assert report["evaluation"]["roc_auc"] == 1
    assert "never-echo" not in json.dumps(report)
    assert "paypa1.example" not in json.dumps(report)

def test_duplicate_and_invalid_label():
    with pytest.raises(ValueError, match="Duplicate"):
        scan_rows([{"url":"https://example.com","label":"benign"}]*2,
                  analyze, URLValidationError, labeled=True)
    with pytest.raises(ValueError, match="Invalid label"):
        scan_rows([{"url":"https://example.com","label":"unknown"}],
                  analyze, URLValidationError, labeled=True)

def test_auc_ties_and_single_class():
    assert evaluate([{"score": 20,"label":"phishing"},{"score":20,"label":"benign"}])["roc_auc"] == .5
    assert evaluate([{"score": 20,"label":"benign"}])["roc_auc"] is None
    assert metrics([], 50)["accuracy"] is None

def test_csv_roundtrip(tmp_path):
    p = tmp_path/"input.csv"
    p.write_text("url,label\nhttps://example.com,benign\n", encoding="utf-8")
    assert read_csv(p, labeled=True) == [{"url":"https://example.com","label":"benign"}]
    p.write_text("url,url\nx,y\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate"):
        read_csv(p)
