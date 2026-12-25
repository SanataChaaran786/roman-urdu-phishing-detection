import pandas as pd
import re
import string
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# ==========================================
# Load Dataset
# ==========================================

df = pd.read_csv("Dataset/Final/final_messages.csv")

print("=" * 50)
print("Dataset Loaded Successfully")
print("=" * 50)

print("Columns:")
print(df.columns)

print("\nFirst 5 Rows:")
print(df.head())

# ==========================================
# Remove Missing Values
# ==========================================

df = df.dropna(subset=["message", "label"])

# Remove accidental header rows inside dataset
df = df[df["label"] != "label"]

# Convert labels to string
df["label"] = df["label"].astype(str)

print("\nLabel Counts:")
print(df["label"].value_counts())

# ==========================================
# Text Cleaning
# ==========================================

def clean_text(text):

    text = str(text).lower()

    text = re.sub(r"http\S+|www\S+", "", text)

    text = text.translate(
        str.maketrans("", "", string.punctuation)
    )

    text = re.sub(r"\s+", " ", text).strip()

    return text


# Use clean_message if available
if "clean_message" in df.columns:
    X = df["clean_message"].fillna(df["message"])
else:
    X = df["message"].apply(clean_text)

y = df["label"]

# ==========================================
# TF-IDF
# ==========================================

vectorizer = TfidfVectorizer()

X = vectorizer.fit_transform(X)

# ==========================================
# Train Test Split
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42
)

# ==========================================
# Train SVM
# ==========================================

model = LinearSVC()

model.fit(X_train, y_train)

# ==========================================
# Predictions
# ==========================================

predictions = model.predict(X_test)

# ==========================================
# Evaluation
# ==========================================

accuracy = accuracy_score(y_test, predictions)

print("\nAccuracy")
print(f"{accuracy*100:.2f}%")

print("\nClassification Report")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix")
print(confusion_matrix(y_test, predictions))

# ==========================================
# Save Model
# ==========================================

joblib.dump(model, "models/svm_model.pkl")
joblib.dump(vectorizer, "models/tfidf_vectorizer.pkl")

print("\nModel Saved Successfully!")