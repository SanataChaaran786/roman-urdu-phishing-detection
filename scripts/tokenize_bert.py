import pandas as pd
from pathlib import Path
from transformers import BertTokenizer

# ==================================
# Project Paths
# ==================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_DIR = BASE_DIR / "dataset"
MODEL_DIR = BASE_DIR / "models"

INPUT_FILE = DATASET_DIR / "processed_dataset.csv"

MODEL_DIR.mkdir(exist_ok=True)

# ==================================
# Load Dataset
# ==================================

df = pd.read_csv(INPUT_FILE)

texts = df["clean_message"].astype(str).tolist()
labels = df["label"].astype(int).tolist()

print(f"Loaded {len(texts)} samples.")

# ==================================
# Load BERT Tokenizer
# ==================================

MODEL_NAME = "bert-base-uncased"

tokenizer = BertTokenizer.from_pretrained(MODEL_NAME)

# Save tokenizer locally
tokenizer.save_pretrained(MODEL_DIR / "bert_tokenizer")

print("\nBERT tokenizer downloaded successfully.")

# ==================================
# Tokenize
# ==================================

encodings = tokenizer(
    texts,
    truncation=True,
    padding="max_length",
    max_length=64,
    return_tensors="pt"
)

print("\nTokenization Completed Successfully!")

print("Input IDs Shape:", encodings["input_ids"].shape)
print("Attention Mask Shape:", encodings["attention_mask"].shape)

print("\nExample Input IDs:")
print(encodings["input_ids"][0])

print("\nExample Attention Mask:")
print(encodings["attention_mask"][0])

print("\nTokenizer saved to:")
print(MODEL_DIR / "bert_tokenizer")