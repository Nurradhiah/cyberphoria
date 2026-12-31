import re

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_recall_fscore_support


def norm(text):
    return re.sub(r"\s+", " ", str(text).lower()).strip()


splits = {}
for name in ["train", "val", "test"]:
    df = pd.read_csv(f"data/processed/{name}.csv")
    df["norm"] = df["text"].map(norm)
    df["prefix"] = df["norm"].str.slice(0, 150)
    splits[name] = df

# ---------- 1. duplicates inside each split ----------
print("== Duplicate texts inside each split ==")
for name, df in splits.items():
    dups = int(df["norm"].duplicated().sum())
    print(f"{name}: {dups} duplicated rows out of {len(df)}")

# ---------- 2. overlap between splits (data leakage) ----------
print("\n== Overlap between splits ==")
for a, b in [("train", "test"), ("train", "val"), ("val", "test")]:
    exact = len(set(splits[a]["norm"]) & set(splits[b]["norm"]))
    near = len(set(splits[a]["prefix"]) & set(splits[b]["prefix"]))
    print(f"{a} and {b}: {exact} identical texts, {near} sharing the same first 150 characters")

# ---------- 3. text length per class ----------
print("\n== Words per email (train) ==")
train = splits["train"]
train["words"] = train["norm"].str.split().str.len()
print(train.groupby("label")["words"].describe()[["mean", "50%", "min", "max"]].round(1))

# ---------- 4. simple baseline: TF-IDF + logistic regression ----------
print("\n== Baseline: TF-IDF + logistic regression ==")
vec = TfidfVectorizer(max_features=20000, ngram_range=(1, 2), min_df=2)
x_train = vec.fit_transform(splits["train"]["norm"])
x_test = vec.transform(splits["test"]["norm"])
clf = LogisticRegression(max_iter=1000).fit(x_train, splits["train"]["label"])
pred = clf.predict(x_test)
y = splits["test"]["label"]
p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", pos_label=1)
print(f"accuracy {accuracy_score(y, pred):.4f} | precision {p:.4f} | recall {r:.4f} | f1 {f:.4f}")

names = vec.get_feature_names_out()
order = clf.coef_[0].argsort()
print("\nWords that push towards SAFE    :", ", ".join(names[order[:15]]))
print("Words that push towards PHISHING:", ", ".join(names[order[-15:]]))