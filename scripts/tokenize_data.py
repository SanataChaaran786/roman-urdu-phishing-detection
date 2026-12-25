import pandas as pd
from pathlib import Path
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences
import pickle

# ===========================
# Project Paths
# ===========================
BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "dataset"
MODEL_DIR = BASE_DIR / "models"

MODEL_DIR.mkdir(exist_ok=True)

INPUT_FILE = DATASET_DIR / "processed_dataset.csv"

# ===========================
# Load Dataset
# ===========================
df = pd.read_csv(INPUT_FILE)

texts = df["clean_message"].astype(str)
labels = df["label"].astype(int)

print(f"Loaded {len(df)} samples.")

# ===========================
# Tokenizer Settings
# ===========================
VOCAB_SIZE = 5000
MAX_LENGTH = 50
OOV_TOKEN = "<OOV>"

tokenizer = Tokenizer(
    num_words=VOCAB_SIZE,
    oov_token=OOV_TOKEN
)

tokenizer.fit_on_texts(texts)

# Convert text to sequences
sequences = tokenizer.texts_to_sequences(texts)

# Pad sequences
padded_sequences = pad_sequences(
    sequences,
    maxlen=MAX_LENGTH,
    padding="post",
    truncating="post"
)

# Save tokenizer
tokenizer_path = MODEL_DIR / "tokenizer.pkl"

with open(tokenizer_path, "wb") as f:
    pickle.dump(tokenizer, f)

# Save processed sequences
sequence_df = pd.DataFrame(padded_sequences)
sequence_df["label"] = labels.values

output_file = DATASET_DIR / "lstm_dataset.csv"
sequence_df.to_csv(output_file, index=False)

print("\nTokenization Completed Successfully!")
print(f"Vocabulary Size: {len(tokenizer.word_index)}")
print(f"Sequence Length: {MAX_LENGTH}")
print(f"Dataset Shape: {sequence_df.shape}")

print(f"\nTokenizer saved to:\n{tokenizer_path}")
print(f"Processed dataset saved to:\n{output_file}")