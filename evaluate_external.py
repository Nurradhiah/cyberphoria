import json
import os
import re

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             precision_recall_fscore_support, roc_auc_score)
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_DIR = "models/bert_phishing"
MAX_LEN = 128
BATCH = 32
PER_CLASS = 500
SEED = 42
os.makedirs("results", exist_ok=True)


def norm(text):
    return re.sub(r"\s+", " ", str(text).lower()).strip()


# ---------- load and clean the external dataset ----------
raw = pd.read_csv("data/raw/Phishing_Email.csv")[["Email Text", "Email Type"]].dropna()
raw["text"] = raw["Email Text"].astype(str)
raw["label"] = raw["Email Type"].str.lower().str.contains("phish").astype(int)
raw = raw[raw["text"].str.strip().str.len() > 20].drop_duplicates(subset="text")

# Remove anything the model saw during training
train = pd.read_csv("data/processed/train.csv")
seen = set(train["text"].map(norm))
raw = raw[~raw["text"].map(norm).isin(seen)]

# Take the same number of emails from each class
parts = [raw[raw["label"] == c].sample(PER_CLASS, random_state=SEED) for c in (0, 1)]
sample = pd.concat(parts).reset_index(drop=True)
print(f"External sample: {len(sample)} emails, {PER_CLASS} per class")

texts = sample["text"].tolist()
y_true = sample["label"].to_numpy()

# ---------- predict with the fine-tuned DistilBERT ----------
tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR)
model.eval()

probs = []
for i in range(0, len(texts), BATCH):
    enc = tokenizer(texts[i:i + BATCH], truncation=True, max_length=MAX_LEN,
                    padding="max_length", return_tensors="pt")
    with torch.no_grad():
        probs += torch.softmax(model(**enc).logits, dim=1)[:, 1].tolist()
    if (i // BATCH) % 5 == 0:
        print(f"  predicted {min(i + BATCH, len(texts))}/{len(texts)}")
probs = np.array(probs)
pred = (probs >= 0.5).astype(int)

# ---------- metrics ----------
p, r, f, _ = precision_recall_fscore_support(y_true, pred, average="binary", pos_label=1)
tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
result = {
    "sample": len(sample),
    "accuracy": round(float(accuracy_score(y_true, pred)), 4),
    "precision": round(float(p), 4),
    "recall": round(float(r), 4),
    "f1": round(float(f), 4),
    "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
    "TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp),
}
print(json.dumps(result, indent=2))

with open("results/external_metrics.json", "w", encoding="utf-8") as fh:
    json.dump(result, fh, indent=2)

sample["bert_prob"] = probs.round(3)
sample["pred"] = pred
wrong = sample[sample["pred"] != sample["label"]].copy()
wrong["text"] = wrong["text"].str.slice(0, 300)
wrong[["label", "pred", "bert_prob", "text"]].to_csv(
    "results/external_misclassified.csv", index=False)
print(f"Saved {len(wrong)} misclassified emails to results\\external_misclassified.csv")