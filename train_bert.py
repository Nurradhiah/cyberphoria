import time
import torch
import pandas as pd
from torch.utils.data import DataLoader, Dataset
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import classification_report, accuracy_score

MODEL_NAME = "distilbert-base-uncased"   # faster on CPU; later try "bert-base-uncased"
MAX_LEN = 128
BATCH = 16
EPOCHS = 2
LR = 2e-5
LIMIT = None          # smoke test first! set to None for the full run
SAVE_DIR = "models/bert_phishing"

torch.manual_seed(42)
tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)


class EmailDataset(Dataset):
    def __init__(self, path):
        df = pd.read_csv(path)
        if LIMIT:
            df = df.head(LIMIT)
        self.texts = df["text"].tolist()
        self.labels = df["label"].tolist()

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, i):
        enc = tokenizer(self.texts[i], truncation=True, max_length=MAX_LEN,
                        padding="max_length", return_tensors="pt")
        item = {k: v.squeeze(0) for k, v in enc.items()}
        item["labels"] = torch.tensor(self.labels[i])
        return item


train_dl = DataLoader(EmailDataset("data/processed/train.csv"), batch_size=BATCH, shuffle=True)
val_dl = DataLoader(EmailDataset("data/processed/val.csv"), batch_size=32)
test_dl = DataLoader(EmailDataset("data/processed/test.csv"), batch_size=32)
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


for epoch in range(EPOCHS):
    model.train()
    start = time.time()
    for step, batch in enumerate(train_dl, 1):
        loss = model(**batch).loss
        loss.backward()
        optimizer.step()
        optimizer.zero_grad()
        if step % 10 == 0:
            print(f"epoch {epoch+1} | step {step}/{len(train_dl)} | "
                  f"loss {loss.item():.4f} | {time.time()-start:.0f}s")
    y, p = evaluate(val_dl)
    print(f"==> Epoch {epoch+1} validation accuracy: {accuracy_score(y, p):.4f}")

print("\nFINAL TEST RESULTS")
y, p = evaluate(test_dl)
print(classification_report(y, p, target_names=["Safe", "Phishing"]))

model.save_pretrained(SAVE_DIR)
tokenizer.save_pretrained(SAVE_DIR)
print("Model saved to", SAVE_DIR)