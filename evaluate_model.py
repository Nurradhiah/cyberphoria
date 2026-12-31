import json
import os
import time

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_recall_fscore_support,
                             roc_auc_score)
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_DIR = "models/bert_phishing"
MAX_LEN = 128          # same as train_bert.py
BATCH = 32
OUT_DIR = "results"

os.makedirs(OUT_DIR, exist_ok=True)
tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR)
model.eval()


def describe(path):
    df = pd.read_csv(path)
    counts = df["label"].value_counts().to_dict()
    return df, {"rows": int(len(df)),
                "safe": int(counts.get(0, 0)),
                "phishing": int(counts.get(1, 0))}


def predict_all(texts):
    probs = []
    for i in range(0, len(texts), BATCH):
        enc = tokenizer(texts[i:i + BATCH], truncation=True, max_length=MAX_LEN,
                        padding="max_length", return_tensors="pt")
        with torch.no_grad():
            logits = model(**enc).logits
        probs += torch.softmax(logits, dim=1)[:, 1].tolist()
        done = min(i + BATCH, len(texts))
        if (i // BATCH) % 10 == 0:
            print(f"  predicted {done}/{len(texts)}")
    return np.array(probs)


# ---------- dataset description ----------
report = {"model": "distilbert-base-uncased (fine-tuned)", "max_len": MAX_LEN}
splits = {}
for name in ["train", "val", "test"]:
    _, info = describe(f"data/processed/{name}.csv")
    splits[name] = info
    print(name, info)
report["splits"] = splits

raw = {}
for name in ["phishing_legit.csv", "Phishing_Email.csv"]:
    path = os.path.join("data", "raw", name)
    if os.path.exists(path):
        raw[name] = int(len(pd.read_csv(path)))
report["raw_files_rows"] = raw
print("raw files:", raw)

# ---------- evaluation on the held-out test set ----------
test_df, _ = describe("data/processed/test.csv")
texts = test_df["text"].astype(str).tolist()
y_true = test_df["label"].astype(int).to_numpy()

print("\nEvaluating on test.csv ...")
start = time.time()
probs = predict_all(texts)
elapsed = time.time() - start
y_pred = (probs >= 0.5).astype(int)

acc = accuracy_score(y_true, y_pred)
prec, rec, f1, _ = precision_recall_fscore_support(
    y_true, y_pred, average="binary", pos_label=1)
auc = roc_auc_score(y_true, probs)
tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()

report["test"] = {
    "accuracy": round(float(acc), 4),
    "precision_phishing": round(float(prec), 4),
    "recall_phishing": round(float(rec), 4),
    "f1_phishing": round(float(f1), 4),
    "roc_auc": round(float(auc), 4),
    "confusion_matrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)},
    "false_positive_rate": round(float(fp / (fp + tn)), 4),
    "false_negative_rate": round(float(fn / (fn + tp)), 4),
    "seconds_per_email": round(elapsed / len(texts), 4),
}

print("\n" + classification_report(y_true, y_pred, target_names=["Safe", "Phishing"]))
print(json.dumps(report["test"], indent=2))

# ---------- save results and the misclassified emails ----------
with open(os.path.join(OUT_DIR, "model_metrics.json"), "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)

wrong = test_df.copy()
wrong["pred"] = y_pred
wrong["phish_prob"] = probs.round(3)
wrong = wrong[wrong["pred"] != wrong["label"]]
wrong["text"] = wrong["text"].astype(str).str.slice(0, 300)
wrong.to_csv(os.path.join(OUT_DIR, "misclassified.csv"), index=False)

print(f"\nSaved results to {OUT_DIR}\\model_metrics.json")
print(f"Saved {len(wrong)} misclassified emails to {OUT_DIR}\\misclassified.csv")