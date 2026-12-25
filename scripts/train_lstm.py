import pickle
import pandas as pd
import numpy as np
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

import matplotlib.pyplot as plt
import seaborn as sns

from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Embedding, Bidirectional, LSTM, Dense, Dropout
from tensorflow.keras.callbacks import EarlyStopping


# ==========================================
# Project Paths
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATASET = BASE_DIR / "dataset" / "lstm_dataset.csv"
TOKENIZER = BASE_DIR / "models" / "tokenizer.pkl"
MODEL_DIR = BASE_DIR / "models"

MODEL_DIR.mkdir(exist_ok=True)


# ==========================================
# Load Tokenizer
# ==========================================

with open(TOKENIZER, "rb") as f:
    tokenizer = pickle.load(f)

VOCAB_SIZE = len(tokenizer.word_index) + 1

print("=" * 50)
print("Vocabulary Size:", VOCAB_SIZE)


# ==========================================
# Load Dataset
# ==========================================

df = pd.read_csv(DATASET)

X = df.iloc[:, :-1].values.astype(np.int32)
y = df.iloc[:, -1].values.astype(np.float32)

print("Dataset Shape:", X.shape)


# ==========================================
# Train-Test Split
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# ==========================================
# Build LSTM Model
# ==========================================

model = Sequential()

model.add(
    Embedding(
        input_dim=VOCAB_SIZE,
        output_dim=64,
        input_length=50
    )
)

model.add(
    Bidirectional(
        LSTM(64)
    )
)

model.add(Dropout(0.3))

model.add(Dense(32, activation="relu"))

model.add(Dense(1, activation="sigmoid"))

model.compile(
    optimizer="adam",
    loss="binary_crossentropy",
    metrics=["accuracy"]
)

print("\nModel Summary")
model.summary()


# ==========================================
# Train Model
# ==========================================

early_stop = EarlyStopping(
    monitor="val_loss",
    patience=5,
    restore_best_weights=True
)

history = model.fit(
    X_train,
    y_train,
    validation_split=0.2,
    epochs=20,
    batch_size=16,
    callbacks=[early_stop],
    verbose=1
)


# ==========================================
# Save Training History
# ==========================================

history_df = pd.DataFrame(history.history)
history_df.to_csv(
    MODEL_DIR / "lstm_training_history.csv",
    index=False
)

print("\nTraining history saved.")


# ==========================================
# Evaluate Model
# ==========================================

pred = model.predict(X_test)

pred = (pred > 0.5).astype(int)

accuracy = accuracy_score(y_test, pred)

print("\n" + "=" * 50)
print("LSTM Accuracy:", accuracy)

print("\nClassification Report\n")

print(
    classification_report(
        y_test,
        pred,
        zero_division=0
    )
)


# ==========================================
# Confusion Matrix
# ==========================================

cm = confusion_matrix(y_test, pred)

plt.figure(figsize=(6, 5))

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Legitimate", "Phishing"],
    yticklabels=["Legitimate", "Phishing"]
)

plt.xlabel("Predicted Label")
plt.ylabel("True Label")
plt.title("LSTM Confusion Matrix")

plt.tight_layout()

plt.savefig(
    MODEL_DIR / "lstm_confusion_matrix.png",
    dpi=300
)

plt.show()

print("Confusion Matrix saved.")


# ==========================================
# Save Model
# ==========================================

model.save(MODEL_DIR / "lstm_model.keras")

print("\nLSTM model saved successfully.")

print("=" * 50)