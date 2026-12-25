import os
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

# ==================================================
# Base Directory
# ==================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL_PATH = os.path.join(BASE_DIR, "models", "bert_model")

# ==================================================
# CPU
# ==================================================

device = torch.device("cpu")

# ==================================================
# Load Model Once
# ==================================================

print("Loading BERT model...")

tokenizer = AutoTokenizer.from_pretrained(
    MODEL_PATH,
    local_files_only=True
)

model = AutoModelForSequenceClassification.from_pretrained(
    MODEL_PATH,
    local_files_only=True
)

model.to(device)
model.eval()

print("BERT model loaded successfully!")

# ==================================================
# Prediction
# ==================================================

@torch.inference_mode()
def predict_message(text):

    inputs = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        max_length=128
    )

    inputs = {k: v.to(device) for k, v in inputs.items()}

    outputs = model(**inputs)

    probs = torch.softmax(outputs.logits, dim=1)

    confidence, pred = torch.max(probs, dim=1)

    result = "Phishing" if pred.item() == 1 else "Legitimate"

    return {
        "prediction": result,
        "confidence": round(confidence.item() * 100, 2)
    }