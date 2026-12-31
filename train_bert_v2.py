import json
import os
import sys
import time

import pandas as pd
import torch
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix)
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_NAME = "distilbert-base-uncased"
MAX_LEN = 128
BATCH = 16
EPOCHS = 2
LR = 2e-5
DATA_DIR = "data/processed_v2"

# Usage: python train_bert_v2.py        -> full run
#        python train_bert_v2.py 160    -> smoke test on 160 emails per split
LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 else None
SAVE_DIR = "models/_smoke_test" if LIMIT else "models/bert_phishing_v2"

torch.manual_seed(42)
tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)


class EmailDataset(Dataset):
    def __init__(self, path):
        df = pd.read_csv(path)
        if LIMIT:
            df = df.head(LIMIT)
        self.texts = df["text"].astype(str).tolist()
        self.labels = df["label"].tolist()

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, i):
        enc = tokenizer(self.texts[i], truncation=True, max_length=MAX_LEN,
                        padding="max_length", return_tensors="pt")
        item = {k: v.squeeze(0) for k, v in enc.items()}
        item["labels"] = torch.tensor(self.labels[i])
        return item


train_dl = DataLoader(EmailDataset(f"{DATA_DIR}/train.csv"), batch_size=BATCH, shuffle=True)
val_dl = DataLoader(EmailDataset(f"{DATA_DIR}/val.csv"), batch_size=32)
test_dl = DataLoader(EmailDataset(f"{DATA_DIR}/test.csv"), batch_size=32)
optimizer = torch.optim.AdamW(model.parameters(), lr=LR)


def evaluate(dl):
    model.eval()
    preds, labels = [], []
    with torch.no_grad():
        for batch in dl:
            inputs = {k: v for k, v in batch.items() if k != "labels"}
            preds += model(**inputs).logits.argmax(dim=1).tolist()
            labels += batch["labels"].tolist()
    return labels, preds


total_start = time.time()
for epoch in range(EPOCHS):
    model.train()
    start = time.time()
    for step, batch in enumerate(train_dl, 1):
        loss = model(**batch).loss
        loss.backward()
        optimizer.step()
        optimizer.zero_grad()
        if step % 10 == 0 or step == len(train_dl):
            elapsed = time.time() - start
            eta = elapsed / step * (len(train_dl) - step)
            print(f"epoch {epoch + 1}/{EPOCHS} | step {step}/{len(train_dl)} | "
                  f"loss {loss.item():.4f} | {elapsed:.0f}s elapsed | "
                  f"about {eta / 60:.1f} min left in this epoch")
    y, p = evaluate(val_dl)
    print(f"==> Epoch {epoch + 1} validation accuracy: {accuracy_score(y, p):.4f}")
    model.save_pretrained(SAVE_DIR)          # keep progress after every epoch
    tokenizer.save_pretrained(SAVE_DIR)

print(f"\nTraining time: {(time.time() - total_start) / 60:.1f} minutes")

print("\nFINAL TEST RESULTS (real emails)")
y, p = evaluate(test_dl)
print(classification_report(y, p, target_names=["Safe", "Phishing"]))
tn, fp, fn, tp = confusion_matrix(y, p).ravel()
print(f"Confusion matrix: TN={tn} FP={fp} FN={fn} TP={tp}")

if not LIMIT:
    with open("results/model_v2_test.json", "w", encoding="utf-8") as f:
        json.dump({"accuracy": accuracy_score(y, p), "TN": int(tn), "FP": int(fp),
                   "FN": int(fn), "TP": int(tp)}, f, indent=2)
print("Model saved to", SAVE_DIR)