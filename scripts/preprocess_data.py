import re
import pandas as pd
from pathlib import Path

# ===========================
# Project Paths
# ===========================
BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "dataset"

INPUT_FILE = DATASET_DIR / "combined_dataset.csv"
OUTPUT_FILE = DATASET_DIR / "processed_dataset.csv"

# ===========================
# Load Dataset
# ===========================
df = pd.read_csv(INPUT_FILE)

print(f"Loaded {len(df)} samples.")

# ===========================
# Text Cleaning Function
# ===========================
def clean_text(text):
    text = str(text).lower()

    # Remove URLs
    text = re.sub(r"http\S+|www\S+", "", text)

    # Remove email addresses
    text = re.sub(r"\S+@\S+", "", text)

    # Remove numbers
    text = re.sub(r"\d+", "", text)

    # Remove punctuation
    text = re.sub(r"[^\w\s]", "", text)

    # Remove extra spaces
    text = re.sub(r"\s+", " ", text).strip()

    return text

# ===========================
# Apply Cleaning
# ===========================
df["clean_message"] = df["message"].apply(clean_text)

# Remove empty rows
df = df[df["clean_message"] != ""]

# Save processed dataset
df.to_csv(OUTPUT_FILE, index=False)

print("\nPreprocessing Completed Successfully!")
print(f"Processed Samples: {len(df)}")
print("\nFirst Five Records:\n")
print(df[["message", "clean_message", "label"]].head())

print(f"\nSaved to:\n{OUTPUT_FILE}")