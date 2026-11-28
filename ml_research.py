"""Train an experimental local logistic classifier; evaluate on an explicit holdout.

No network access, pickle, bundled training data, or changes to production scoring.
"""
from __future__ import annotations
import argparse
import json
import math
from pathlib import Path
from analyzer import WEIGHTS, parse_url, features_for, analyze
from triage_lab import read_csv, evaluate

KEYS = tuple(WEIGHTS)


def dataset(path: Path) -> tuple[list, set]:
    return dataset_rows(read_csv(path, labeled=True))


def dataset_rows(source) -> tuple[list, set]:
    rows, hosts, urls = [], set(), set()
    for row in source:
        label = (row.get("label") or "").strip().lower()
        if label not in {"phishing", "benign"}:
            raise ValueError("Labels must be phishing or benign.")
        parsed = parse_url(row.get("url"))
        if parsed.raw in urls:
            raise ValueError("Duplicate URL within dataset.")
        urls.add(parsed.raw)
        hosts.add(parsed.hostname)
        flags = features_for(parsed)
        rows.append(([1.0]+[float(flags[k]) for k in KEYS], int(label=="phishing"), parsed.raw))
    if len(rows)<4 or {r[1] for r in rows}!={0,1}:
        raise ValueError("Each dataset requires at least four valid rows and both classes.")
    return rows, hosts


def sigmoid(x: float) -> float:
    return 1/(1+math.exp(-max(-60,min(60,x))))


def predict(weights: list[float], x: list[float]) -> float:
    return sigmoid(sum(a*b for a,b in zip(weights,x)))


def train(rows: list, epochs: int = 200, rate: float = .5, l2: float = .01) -> list[float]:
    weights = [0.0]*(len(KEYS)+1)
    for _ in range(epochs):
        grad = [0.0]*len(weights)
        for x,y,_ in rows:
            error = predict(weights,x)-y
            for i,v in enumerate(x):
                grad[i] += error*v
        for i in range(len(weights)):
            weights[i] -= rate*(grad[i]/len(rows)+(l2*weights[i] if i else 0))
    return weights


def benchmark(train_path: Path, holdout_path: Path) -> dict:
    return benchmark_datasets(dataset(train_path), dataset(holdout_path))


def benchmark_datasets(training_data, holdout_data) -> dict:
    training, train_hosts = training_data
    holdout, test_hosts = holdout_data
    if train_hosts & test_hosts:
        raise ValueError("Exact hostname overlap between training and holdout; separate the datasets.")
    weights = train(training)
    model_rows, baseline_rows = [], []
    for x,y,url in holdout:
        label = "phishing" if y else "benign"
        model_rows.append({"label":label,"score":round(predict(weights,x)*100)})
        baseline_rows.append({"label":label,"score":analyze(url)["risk_score"]})
    return {"schema":"cyberguard.ml-research.v1",
            "model":{"type":"binary_logistic_regression","features":["intercept",*KEYS],
                     "coefficients":weights,"epochs":200,"learning_rate":.5,"l2":.01},
            "training_rows":len(training),"holdout_rows":len(holdout),
            "holdout_model":evaluate(model_rows),"holdout_rules":evaluate(baseline_rows),
            "limitations":["User-provided labels are not independently verified.",
                           "Exact hostnames are disjoint, but related domains and campaign leakage can still occur.",
                           "Model outputs are uncalibrated and rounded to integer points for evaluation.",
                           "The model threshold is 50; production_high_threshold is the shared metrics field name, not deployment.",
                           "No production deployment or safety verdict. Use representative data, temporal splits and independent validation."]}


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("training",type=Path)
    parser.add_argument("holdout",type=Path)
    parser.add_argument("-o","--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        if args.output.resolve() in {args.training.resolve(),args.holdout.resolve()}:
            raise ValueError("Output must not overwrite a dataset.")
        result=benchmark(args.training,args.holdout)
        args.output.write_text(json.dumps(result,indent=2,allow_nan=False)+"\n",encoding="utf-8")
    except (OSError,ValueError) as exc:
        parser.exit(2,f"Error: {exc}\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
