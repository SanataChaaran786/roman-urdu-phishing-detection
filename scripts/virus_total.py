
import os
import time
import requests
from urllib.parse import urlparse

# ==========================================
# VIRUSTOTAL CONFIGURATION
# ==========================================

BASE_URL = "https://www.virustotal.com/api/v3"


def get_headers():
    """
    Read the API key from the environment.
    """
    api_key = os.environ.get(
        "VIRUSTOTAL_API_KEY", ""
    ).strip()

    if not api_key:
        return None

    return {
        "x-apikey": api_key,
        "Accept": "application/json"
    }


# ==========================================
# ERROR HANDLING
# ==========================================

def get_error(response):

    try:
        data = response.json()
        error = data.get("error", {})

        if isinstance(error, dict):
            return error.get(
                "message",
                response.text[:300]
            )

        return str(error)

    except ValueError:
        return response.text[:300]


# ==========================================
# CHECK URL
# ==========================================

def check_url(url):

    headers = get_headers()

    if headers is None:
        return {
            "success": False,
            "error": "VirusTotal API key is not configured"
        }

    if not isinstance(url, str):
        return {
            "success": False,
            "error": "Invalid URL"
        }

    url = url.strip()
    parsed = urlparse(url)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
    ):
        return {
            "success": False,
            "error": "A valid HTTP or HTTPS URL is required"
        }

    try:

        # ==================================
        # STEP 1: SUBMIT URL
        # ==================================

        submit = requests.post(
            f"{BASE_URL}/urls",
            headers=headers,
            data={"url": url},
            timeout=20
        )

        if submit.status_code not in (200, 201):
            return {
                "success": False,
                "error": (
                    f"Submission failed "
                    f"({submit.status_code}): "
                    f"{get_error(submit)}"
                )
            }

        analysis_id = submit.json()["data"]["id"]

        # ==================================
        # STEP 2: WAIT FOR ANALYSIS
        # ==================================

        stats = None

        for attempt in range(6):

            time.sleep(3)

            analysis = requests.get(
                f"{BASE_URL}/analyses/{analysis_id}",
                headers=headers,
                timeout=20
            )

            if analysis.status_code != 200:
                return {
                    "success": False,
                    "error": (
                        f"Analysis failed "
                        f"({analysis.status_code}): "
                        f"{get_error(analysis)}"
                    )
                }

            attributes = analysis.json()["data"]["attributes"]

            if attributes.get("status") == "completed":
                stats = attributes.get("stats", {})
                break

        if stats is None:
            return {
                "success": False,
                "error": "VirusTotal analysis is still pending"
            }

        # ==================================
        # STEP 3: ANALYSIS RESULTS
        # ==================================

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        total = sum(
            value for value in stats.values()
            if isinstance(value, (int, float))
        )

        score = (
            ((malicious + suspicious) / total) * 100
            if total > 0 else 0
        )

        # ==================================
        # STEP 4: VERDICT
        # ==================================

        if total == 0:
            verdict = "Unknown"

        elif score >= 20:
            verdict = "Malicious"

        elif score >= 5:
            verdict = "Suspicious"

        elif malicious > 0 or suspicious > 0:
            verdict = "Suspicious"

        else:
            verdict = "No threats detected"

        return {
            "success": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "score": round(score, 2),
            "verdict": verdict
        }

    except requests.exceptions.RequestException as e:
        return {
            "success": False,
            "error": f"Network error: {e}"
        }

    except (KeyError, TypeError, ValueError) as e:
        return {
            "success": False,
            "error": f"Unexpected API response: {e}"
        }


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    result = check_url("https://www.google.com")

    print(result)
