
import time
import re
from flask import Flask, render_template, request

from scripts.bert_predict import predict_message
from scripts.url_detector import extract_urls, remove_urls
from scripts.virus_total import check_url

app = Flask(__name__)


# ==========================================
# PHISHING REVIEW LOGIC
# ==========================================

def review_reasons(text, prediction):
    """Identify conflicting BERT predictions for review."""

    text = " ".join(text.casefold().split())
    reasons = []

    credential = r"\b(?:otp|password|pin|cvv|passcode)\b"

    # English and Roman Urdu safety warnings
    safety_patterns = [
        r"\bnever\s+(?:share|send|reveal|give)\b",
        r"\b(?:do not|don't)\s+(?:share|send|reveal|give)\b",
        r"\b(?:never|will never)\s+(?:request|ask)\b",
        r"\b(?:share|send)\s+na\s+(?:karo|karein|karen)\b",
        r"\bkisi\s+(?:ke|k)\s+sath\s+share\s+na\s+(?:karo|karein|karen)\b",
        r"\bkisi\s+ko\s+(?:mat|na)\s+(?:batana|batao|batayein)\b",
        r"\b(?:mat|na)\s+(?:batana|batao|bhejna|bhejo)\b",
    ]

    safety_warning = (
        bool(re.search(credential, text))
        and any(re.search(p, text) for p in safety_patterns)
    )

    # Explicit credential requests
    request_patterns = [
        r"\b(?:bhejo|bhejein|bhejen|send|share|batao|batayein)\b",
        r"\b(?:provide|submit|enter|verify)\b",
    ]

    credential_request = (
        bool(re.search(credential, text))
        and any(re.search(p, text) for p in request_patterns)
    )

    # English salary notifications
    salary_notice = bool(
        re.search(r"\b(?:salary|payroll)\b", text)
        and re.search(
            r"\b(?:credited|received|deposited)\b",
            text
        )
    )

    # Roman Urdu fee notifications
    fee_notice = bool(
        re.search(r"\b(?:fees|fee)\b", text)
        and re.search(
            r"\b(?:jama|paid|received)\b",
            text
        )
    )

    if prediction == "Phishing":

        if safety_warning:
            reasons.append(
                "Possible legitimate credential safety warning"
            )

        if salary_notice:
            reasons.append(
                "Possible legitimate salary notification"
            )

        if fee_notice:
            reasons.append(
                "Possible legitimate fee payment notification"
            )

    elif prediction == "Legitimate":

        if credential_request and not safety_warning:
            reasons.append(
                "Possible request for sensitive credentials"
            )


    # Routine notifications: review possible false positives.
    # Do not automatically classify these messages as safe.
    routine_patterns = [
        r"\b(?:order|delivery|deliver|parcel)\b.*\b(?:confirm|confirmed|arrive|deliver|shipped|hoga|hogaya)\b",
        r"\b(?:bill|bijli|electricity)\b.*\b(?:due|date|mahine|month|rupay|rs)\b",
        r"\b(?:ride|uber|careem|captain)\b.*\b(?:confirm|confirmed|arriv|minute|pohanch)\b",
        r"\b(?:assignment|deadline|submission)\b.*\b(?:extend|extended|barha|portal|parso)\b",
        r"\b(?:gym|office|school)\b.*\b(?:closed|band|maintenance)\b",
        r"\b(?:result|division)\b.*\b(?:agaya|first division|pass)\b",
        r"\b(?:bisp|easypaisa)\b.*\b(?:qist|wallet|add kardi|jama hogae)\b",
    ]

    routine_notice = any(
        re.search(pattern, text) for pattern in routine_patterns
    )

    # Do not treat messages requesting sensitive information as routine.
    sensitive_request = (
        credential_request and not safety_warning
    )

    # Detect possible emergency-payment impersonation scams.
    emergency_pattern = bool(
        re.search(
            r"\b(?:phone kho gaya|mobile kho gaya|naya no|new number)\b",
            text
        )
        and re.search(
            r"\b(?:jazzcash|easypaisa|bhej do|send money|transfer)\b",
            text
        )
    )

    if prediction == "Phishing":
        if routine_notice and not sensitive_request:
            reasons.append(
                "Possible routine notification; verify sender and context"
            )

    elif prediction == "Legitimate":
        if emergency_pattern:
            reasons.append(
                "Possible emergency-payment impersonation scam"
            )

    return reasons


# ==========================================
# FLASK ROUTE
# ==========================================

@app.route("/", methods=["GET", "POST"])
def index():

    result = None
    confidence = None
    risk = None
    processing_time = None
    user_message = ""

    detected_urls = []
    url_results = []

    if request.method == "POST":

        start_time = time.perf_counter()

        user_message = request.form.get("message", "")

        detected_urls = extract_urls(user_message)
        text_only = remove_urls(user_message).strip()

        # ==================================
        # BERT TEXT ANALYSIS
        # ==================================

        if text_only:

            prediction = predict_message(text_only)

            result = prediction["prediction"]
            confidence = prediction["confidence"]

            reasons = review_reasons(text_only, result)

            if reasons:
                result = "Needs Review"
                risk = "Review Required"

            elif result == "Phishing":
                risk = "High"

            elif result == "Legitimate":
                risk = "Low (Text Only)"

            else:
                risk = "Unknown"

        elif detected_urls:

            result = "URL Analysis Only"
            risk = "Check URL Results"

        else:

            result = "No Message Provided"
            risk = "Unknown"

        # ==================================
        # VIRUSTOTAL URL ANALYSIS
        # ==================================

        for url in detected_urls:

            try:
                vt_result = check_url(url)

            except Exception as e:
                vt_result = {
                    "success": False,
                    "error": str(e)
                }

            url_results.append({
                "url": url,
                "result": vt_result
            })

        # ==================================
        # COMBINE TEXT AND URL RISK
        # ==================================

        if detected_urls:

            malicious_url = any(
                item["result"].get("success")
                and item["result"].get("verdict") == "Malicious"
                for item in url_results
            )

            suspicious_url = any(
                item["result"].get("success")
                and item["result"].get("verdict") == "Suspicious"
                for item in url_results
            )

            url_error = any(
                not item["result"].get("success")
                for item in url_results
            )

            if malicious_url:
                risk = "High"

                if result in (
                    "Legitimate",
                    "URL Analysis Only"
                ):
                    result = "Needs Review"

            elif suspicious_url:
                risk = "Review Required"

                if result in (
                    "Legitimate",
                    "URL Analysis Only"
                ):
                    result = "Needs Review"

            elif result == "Legitimate":
                risk = "Check URL Results"

            elif result == "URL Analysis Only":
                risk = (
                    "URL Analysis Incomplete"
                    if url_error
                    else "No Threats Detected"
                )

        # ==================================
        # PROCESSING TIME
        # ==================================

        processing_time = round(
            time.perf_counter() - start_time,
            2
        )

    # ==================================
    # RENDER WEBSITE
    # ==================================

    return render_template(
        "index.html",
        result=result,
        confidence=confidence,
        risk=risk,
        processing_time=processing_time,
        message=user_message,
        detected_urls=detected_urls,
        url_results=url_results
    )


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(debug=False)
