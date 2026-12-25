
import re
from urllib.parse import urlparse

# Detect URLs with or without http(s) / www
URL_PATTERN = re.compile(
    r"(?<![\w@])"
    r"(?:https?://|www\.)?"
    r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
    r"(?::\d{1,5})?"
    r"(?:[/?#][^\s<>'\"،؛]*)?",
    re.IGNORECASE
)

TRAILING = ".,!?;:،؛۔)]}"


def extract_url_matches(text):
    """
    Return URL information while preserving
    the original message positions.
    """

    if not isinstance(text, str):
        return []

    matches = []
    seen = set()

    for match in URL_PATTERN.finditer(text):
        original = match.group(0).rstrip(TRAILING)

        if not original:
            continue

        normalized = original

        if not normalized.lower().startswith(
            ("http://", "https://")
        ):
            normalized = "https://" + normalized

        parsed = urlparse(normalized)

        if not parsed.hostname:
            continue

        # Avoid duplicate URL scans
        key = normalized.lower()

        if key not in seen:
            matches.append({
                "original": original,
                "url": normalized,
                "start": match.start(),
                "end": match.start() + len(original)
            })
            seen.add(key)

    return matches


def extract_urls(text):
    """
    Preserve the original function name
    for compatibility with existing code.
    """
    return [
        item["url"]
        for item in extract_url_matches(text)
    ]


def remove_urls(text):
    """
    Remove URLs from the message before BERT.
    """

    if not isinstance(text, str):
        return ""

    matches = extract_url_matches(text)

    for item in reversed(matches):
        text = (
            text[:item["start"]]
            + " "
            + text[item["end"]:]
        )

    return " ".join(text.split())


if __name__ == "__main__":

    tests = [
        "Visit https://www.google.com.",
        "Open www.google.com/login now!",
        "Verify at example.com/login",
        "یہ لنک کھولیں: https://example.com/verify، شکریہ",
        "Links: https://example.com and https://www.google.com",
        "Email us at support@example.com"
    ]

    for message in tests:
        print("\nMessage:", message)
        print("URLs:", extract_urls(message))
        print("Text:", remove_urls(message))
