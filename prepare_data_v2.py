import os
import re

import pandas as pd

SEED = 42
OUT_DIR = "data/processed_v2"
os.makedirs(OUT_DIR, exist_ok=True)


def norm(text):
    return re.sub(r"\s+", " ", str(text).lower()).strip()


# ---------- load and clean ----------
raw = pd.read_csv("data/raw/Phishing_Email.csv")[["Email Text", "Email Type"]].dropna()
raw["text"] = raw["Email Text"].astype(str)
raw["label"] = raw["Email Type"].str.lower().str.contains("phish").astype(int)
raw = raw[raw["text"].str.strip().str.len() > 20].drop_duplicates(subset="text")

# Same exclusion and sampling as evaluate_external.py, so the test set is identical
old_train = pd.read_csv("data/processed/train.csv")
seen = set(old_train["text"].map(norm))
raw = raw[~raw["text"].map(norm).isin(seen)].copy()

test = pd.concat([raw[raw["label"] == c].sample(500, random_state=SEED)
                  for c in (0, 1)])

# ---------- remainder, without leakage into the test set ----------
rest = raw.drop(test.index).copy()
rest["norm"] = rest["text"].map(norm)
rest["prefix"] = rest["norm"].str.slice(0, 150)
test_prefix = set(test["text"].map(norm).str.slice(0, 150))

rest = rest[~rest["prefix"].isin(test_prefix)]       # no near-duplicate of a test email
rest = rest.drop_duplicates(subset="prefix")         # no near-duplicates inside train/val

val = pd.concat([rest[rest["label"] == c].sample(400, random_state=SEED + 1)
                 for c in (0, 1)])
rest = rest.drop(val.index)
train = pd.concat([rest[rest["label"] == c].sample(2500, random_state=SEED + 2)
                   for c in (0, 1)])

# ---------- save ----------
for name, df in [("train", train), ("val", val), ("test", test)]:
    out = df[["text", "label"]].sample(frac=1, random_state=SEED).reset_index(drop=True)
    out.to_csv(os.path.join(OUT_DIR, f"{name}.csv"), index=False)
    counts = out["label"].value_counts().to_dict()
    print(f"{name}: {len(out)} rows (safe {counts.get(0, 0)}, phishing {counts.get(1, 0)})")

# ---------- leakage check ----------
def prefixes(df):
    return set(df["text"].map(norm).str.slice(0, 150))

print("\nLeakage check (should all be 0)")
print("train and test, same first 150 chars:", len(prefixes(train) & prefixes(test)))
print("val and test, same first 150 chars  :", len(prefixes(val) & prefixes(test)))
print("train and val, same first 150 chars :", len(prefixes(train) & prefixes(val)))

words = train["text"].str.split().str.len()
print(f"\nWords per email in train: median {words.median():.0f}, "
      f"min {words.min()}, max {words.max()}")