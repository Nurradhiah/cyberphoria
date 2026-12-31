import pandas as pd
from sklearn.model_selection import train_test_split

# ====== EDIT THESE THREE LINES TO MATCH YOUR FILE ======
FILE = "data/raw/phishing_legit.csv"
TEXT_COL = "Email Text"        # <- name of the email text column
LABEL_COL = "Email Type"       # <- name of the label column
# Map every label value to 0 (legit) or 1 (phishing).
# If the labels are already 0 and 1, use {0: 0, 1: 1}
LABEL_MAP = {0: 0, 1: 1}  # <- change to your values
# ========================================================

df = pd.read_csv(FILE)
df = df.rename(columns={TEXT_COL: "text", LABEL_COL: "label"})
df = df[["text", "label"]]

print("Label values found:", df["label"].unique())

# 1. remove missing, very short and duplicate emails
df = df.dropna(subset=["text"])
df["text"] = df["text"].astype(str).str.strip()
df = df[df["text"].str.len() > 20]
df = df.drop_duplicates(subset="text")

# 2. turn labels into numbers
df["label"] = df["label"].map(LABEL_MAP)
df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)
print("\nClass counts after cleaning:")
print(df["label"].value_counts())

# 3. balance the classes and limit size (CPU-friendly)
PER_CLASS = 2500
n = min(PER_CLASS, df["label"].value_counts().min())
df = pd.concat([g.sample(n, random_state=42) for _, g in df.groupby("label")])
df = df.sample(frac=1, random_state=42)

# 4. split 70% train / 15% validation / 15% test
train, temp = train_test_split(df, test_size=0.30, stratify=df["label"], random_state=42)
val, test = train_test_split(temp, test_size=0.50, stratify=temp["label"], random_state=42)

train.to_csv("data/processed/train.csv", index=False)
val.to_csv("data/processed/val.csv", index=False)
test.to_csv("data/processed/test.csv", index=False)
print(f"\nSaved: train={len(train)}, val={len(val)}, test={len(test)}")