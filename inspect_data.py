import pandas as pd

df = pd.read_csv("data/raw/phishing_legit.csv")

print("Rows:", len(df))
print("Columns:", list(df.columns))
print()
print(df.head(3))
print()
print("Missing values:")
print(df.isnull().sum())

print()
print(df.iloc[:, -1].value_counts())   # shows the values in the last column