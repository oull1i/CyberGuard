"""Offline batch URL triage and detection evaluation; no destination requests."""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
from typing import Callable, Iterable

MAX_BYTES = 5_000_000
MAX_ROWS = 10_000
THRESHOLDS = (*range(0, 101, 10), 101)


def read_csv(path: Path, labeled: bool = False) -> list[dict]:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Input exceeds 5 MB.")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        required = {"url", "label"} if labeled else {"url"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("Missing required CSV columns.")
        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError("Duplicate CSV column names.")
        rows = []
        for row in reader:
            if len(rows) >= MAX_ROWS or None in row:
                raise ValueError("CSV exceeds row limit or has extra fields.")
            rows.append(row)
    return rows


def scan_rows(rows: Iterable[dict], analyze: Callable, validation_error: type[Exception], *, labeled: bool = False) -> dict:
    results, seen, duplicates = [], set(), 0
    for index, row in enumerate(rows, 1):
        if index > MAX_ROWS:
            raise ValueError("Input exceeds 10,000 rows.")
        url = row.get("url")
        label = str(row.get("label", "")).strip().lower() if labeled else None
        if labeled and label not in ("phishing", "benign"):
            raise ValueError(f"Invalid label at row {index}.")
        if isinstance(url, str):
            if url in seen:
                duplicates += 1
                if labeled:
                    raise ValueError(f"Duplicate URL at row {index}.")
            seen.add(url)
        item = {"row": index}
        if labeled:
            item["label"] = label
        try:
            result = analyze(url)
            score = result["risk_score"]
            if type(score) is not int or not 0 <= score <= 100:
                raise RuntimeError("Unexpected score contract.")
            item.update(status="analyzed", score=score, risk_level=result["risk_level"],
                        indicators=[x["key"] for x in result["indicators"] if x["active"]])
        except validation_error:
            item.update(status="invalid_input")
        results.append(item)
    valid = [r for r in results if r["status"] == "analyzed"]
    report = {"schema": "cyberguard.triage-lab.v1", "total": len(results),
              "analyzed": len(valid), "invalid": len(results)-len(valid),
              "duplicate_input_rows": duplicates, "results": results,
              "score_note": "Heuristic points, not calibrated probabilities or safety verdicts."}
    if labeled:
        report["evaluation"] = evaluate(valid, invalid=report["invalid"])
    return report


def _ratio(a: int, b: int) -> float | None:
    return round(a/b, 6) if b else None


def metrics(rows: list[dict], threshold: int) -> dict:
    tp = fp = tn = fn = 0
    for r in rows:
        positive = r["score"] >= threshold
        phishing = r["label"] == "phishing"
        if positive and phishing: tp += 1
        elif positive: fp += 1
        elif phishing: fn += 1
        else: tn += 1
    return {"threshold": threshold, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": _ratio(tp, tp+fp), "recall": _ratio(tp, tp+fn),
            "specificity": _ratio(tn, tn+fp), "false_positive_rate": _ratio(fp, fp+tn),
            "f1": _ratio(2*tp, 2*tp+fp+fn), "accuracy": _ratio(tp+tn, len(rows))}


def evaluate(rows: list[dict], *, invalid: int = 0) -> dict:
    positives = sum(r["label"] == "phishing" for r in rows)
    negatives = len(rows)-positives
    rank_sum = 0.0
    ordered = sorted(rows, key=lambda r: r["score"])
    i = 0
    while i < len(ordered):
        j = i+1
        while j < len(ordered) and ordered[j]["score"] == ordered[i]["score"]:
            j += 1
        rank_sum += ((i+1+j)/2)*sum(r["label"]=="phishing" for r in ordered[i:j])
        i = j
    auc = (rank_sum-positives*(positives+1)/2)/(positives*negatives) if positives and negatives else None
    return {"labeled_valid_rows": len(rows), "excluded_invalid_rows": invalid,
            "phishing": positives, "benign": negatives,
            "coverage": _ratio(len(rows), len(rows)+invalid),
            "roc_auc": round(auc, 6) if auc is not None else None,
            "production_high_threshold": metrics(rows, 50),
            "threshold_sweep": [metrics(rows, t) for t in THRESHOLDS],
            "limitations": ["Operator-supplied labels, not independently verified.",
                            "Metrics describe this dataset only; reserve an independent holdout.",
                            "Invalid inputs are excluded from classification metrics.",
                            "Threshold 101 is a sweep endpoint, not a deployed threshold."]}


def main() -> int:
    from analyzer import analyze, URLValidationError
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("batch", "evaluate"))
    parser.add_argument("csv", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    try:
        if args.output and args.output.resolve() == args.csv.resolve():
            raise ValueError("Output must not overwrite input.")
        labeled = args.mode == "evaluate"
        report = scan_rows(read_csv(args.csv, labeled), analyze, URLValidationError, labeled=labeled)
        content = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)+"\n"
        if args.output:
            args.output.write_text(content, encoding="utf-8")
        else:
            print(content, end="")
        return 0
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(2, f"Input/output error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
