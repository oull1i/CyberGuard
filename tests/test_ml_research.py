import json
import pytest
from ml_research import benchmark, KEYS

def fixture(path, domain):
    path.write_text("url,label\n"
                    f"https://a.{domain}.example,benign\n"
                    f"https://b.{domain}.example,benign\n"
                    f"http://c.{domain}.example/verify,phishing\n"
                    f"http://d.{domain}.example/password,phishing\n",encoding="utf-8")

def test_benchmark_uses_separate_holdout(tmp_path):
    a,b=tmp_path/"train.csv",tmp_path/"holdout.csv"
    fixture(a,"training"); fixture(b,"holdout")
    r=benchmark(a,b)
    assert r["training_rows"]==r["holdout_rows"]==4
    assert len(r["model"]["coefficients"])==len(KEYS)+1
    assert r["holdout_model"]["labeled_valid_rows"]==4
    assert r["holdout_rules"]["labeled_valid_rows"]==4
    assert "training.example" not in json.dumps(r)
    assert r==benchmark(a,b)

def test_overlap_rejected(tmp_path):
    a=tmp_path/"train.csv"; fixture(a,"same")
    with pytest.raises(ValueError,match="overlap"):
        benchmark(a,a)
