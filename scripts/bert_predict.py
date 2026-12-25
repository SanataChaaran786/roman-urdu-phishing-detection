
import os

os.environ["USE_TF"] = "0"

import torch
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification
)

# =====================================
# PROJECT PATHS
# =====================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "FYP_BERT_Improved",
    "multilingual_bert_partial_v2"
)

# =====================================
# LOAD BERT V2
# =====================================

device = torch.device("cpu")
torch.set_num_threads(4)

print("Loading Multilingual BERT V2...")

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

print("Multilingual BERT V2 loaded successfully!")

# =====================================
# PHISHING PREDICTION FUNCTION
# =====================================

@torch.inference_mode()
def predict_message(text):

    if not isinstance(text, str) or not text.strip():
        return {
            "prediction": "Invalid Input",
            "confidence": 0.0,
            "phishing_probability": 0.0
        }

    inputs = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        max_length=128
    )

    inputs = {
        key: value.to(device)
        for key, value in inputs.items()
    }

    outputs = model(**inputs)

    probabilities = torch.softmax(
        outputs.logits,
        dim=1
    )[0]

    phishing_probability = probabilities[1].item()

    prediction = (
        "Phishing"
        if phishing_probability >= 0.50
        else "Legitimate"
    )

    confidence = (
        phishing_probability
        if prediction == "Phishing"
        else 1 - phishing_probability
    )

    return {
        "prediction": prediction,
        "confidence": round(confidence * 100, 2),
        "phishing_probability": round(
            phishing_probability * 100, 2
        )
    }
