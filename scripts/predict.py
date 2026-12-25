
import os
import joblib

# ==========================================
# PROJECT CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "models",
    "multilingual_phishing.joblib"
)

# ==========================================
# LOAD MULTILINGUAL SVM
# ==========================================

print("Loading Multilingual SVM model...")

model = joblib.load(MODEL_PATH)

print("Multilingual SVM loaded successfully!")


# ==========================================
# PREDICTION FUNCTION
# ==========================================

def predict_svm(text):

    if not isinstance(text, str) or not text.strip():
        return {
            "prediction": "Invalid Input"
        }

    prediction = model.predict([text])[0]

    result = (
        "Phishing"
        if int(prediction) == 1
        else "Legitimate"
    )

    return {
        "prediction": result
    }


# ==========================================
# INTERACTIVE TEST
# ==========================================

if __name__ == "__main__":

    print("\n" + "=" * 50)
    print("MULTILINGUAL SVM PHISHING DETECTOR")
    print("=" * 50)

    print("Supports Urdu, Roman Urdu and English")
    print("Type 'exit' to quit.\n")

    while True:

        message = input("Enter message: ")

        if message.lower() == "exit":
            break

        result = predict_svm(message)

        print(
            "\nPrediction:",
            result["prediction"]
        )

        print("-" * 50)
