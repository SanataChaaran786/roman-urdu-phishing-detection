import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

# ===========================
# Project Paths
# ===========================
BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "dataset"

files = [
    DATASET_DIR / "english" / "legitimate.csv",
    DATASET_DIR / "english" / "phishing.csv",
    DATASET_DIR / "roman_urdu" / "legitimate.csv",
    DATASET_DIR / "roman_urdu" / "phishing.csv",
]

# ===========================
# Load all datasets
# ===========================
dataframes = []

for file in files:
    print(f"Loading {file.name}...")

    df = pd.read_csv(
        file,
        on_bad_lines="skip",
        encoding="utf-8"
    )

    # Keep only required columns
    df = df[["message", "label"]]

    dataframes.append(df)

# ===========================
# Combine datasets
# ===========================
df = pd.concat(dataframes, ignore_index=True)

# Remove blank rows
df = df.dropna()

# Remove duplicate header rows
df = df[df["message"] != "message"]
df = df[df["label"] != "label"]

# Convert labels to numeric
df["label"] = pd.to_numeric(df["label"], errors="coerce")

# Remove invalid labels
df = df.dropna(subset=["label"])

# Convert labels to integers
df["label"] = df["label"].astype(int)

# Keep only labels 0 and 1
df = df[df["label"].isin([0, 1])]

# Remove duplicate messages
df = df.drop_duplicates(subset=["message"])

# Shuffle dataset
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

# Save combined dataset
combined_file = DATASET_DIR / "combined_dataset.csv"
df.to_csv(combined_file, index=False)

# ===========================
# Display Information
# ===========================
print("\n" + "=" * 50)
print("Dataset Loaded Successfully!")
print(f"Total Samples: {len(df)}")

print("\nClass Distribution:")
print(df["label"].value_counts())

print("\nLabel Datatype:")
print(df["label"].dtype)

print("\nFirst Five Rows:")
print(df.head())

# ===========================
# Train/Test Split
# ===========================
X = df["message"]
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\nTraining Samples:", len(X_train))
print("Testing Samples:", len(X_test))

print("\nCombined dataset saved at:")
print(combined_file)

print("=" * 50)
# ===========================
# Final Cleanup
# ===========================

# Force message to string
df["message"] = df["message"].astype(str)

# Force label to integer
df["label"] = pd.to_numeric(df["label"], errors="coerce")
df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

print("\nData Types:")
print(df.dtypes)

print("\nUnique Labels:")
print(df["label"].unique())

print("\nLabel Counts:")
print(df["label"].value_counts())

print("\nFirst 10 Labels:")
print(df["label"].head(10).tolist())

# STOP HERE
exit()