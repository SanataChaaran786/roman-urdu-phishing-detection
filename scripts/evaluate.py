"""
scripts/evaluate.py  -  run from the project root:

    python -m scripts.evaluate

Evaluates BERT alone and BERT + review rules on every labelled file in SOURCES.
Files that do not exist are skipped, so you can add your own file any time.
"""
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix, classification_report, ConfusionMatrixDisplay

from scripts.bert_predict import predict_message
from scripts.url_detector import remove_urls
from scripts.review_rules import review_reasons   # rules now live in their own file

# ==========================================
# SETTINGS
# ==========================================
BASE = "Final_Evaluation"
USED_FILE = f"{BASE}/previously_used_messages.csv"
LABELS = ["Phishing", "Legitimate"]

# (file, text column, label column)
SOURCES = [
    (f"{BASE}/Audit/fresh_validation_candidates.csv", "text", "manual_label"),
    (f"{BASE}/Audit/roman_urdu_review_first20_labeled.csv", "text", "manual_label"),
    (f"{BASE}/Public_Data/roman_urdu_scam_bias/scam_eval.csv", "text", "is_scam"),
    (f"{BASE}/fyp_dataset_test.csv", "message", "label"),
    (f"{BASE}/urdu_focus_test.csv", "message", "label"),     # Urdu + Roman Urdu test set
    (f"{BASE}/my_real_messages.csv", "message", "label"),    # your own collected messages
]

# language to assume when a file has no language column
DEFAULT_LANG = {
    "roman_urdu_review_first20_labeled.csv": "Roman Urdu",
    "fresh_validation_candidates.csv": "Roman Urdu",
}

OPTIONAL_COLS = ["scenario", "language"]

LABEL_MAP = {
    "phishing": "Phishing", "spam": "Phishing", "smishing": "Phishing",
    "scam": "Phishing", "fraud": "Phishing", "malicious": "Phishing",
    "true": "Phishing", "yes": "Phishing", "1": "Phishing", "1.0": "Phishing",
    "legitimate": "Legitimate", "legit": "Legitimate", "ham": "Legitimate",
    "safe": "Legitimate", "benign": "Legitimate", "not_scam": "Legitimate",
    "not scam": "Legitimate", "false": "Legitimate", "no": "Legitimate",
    "0": "Legitimate", "0.0": "Legitimate",
}

LANG_MAP = {
    "english": "English", "en": "English",
    "roman_urdu": "Roman Urdu", "roman urdu": "Roman Urdu", "romanurdu": "Roman Urdu",
    "urdu": "Urdu", "urdu script": "Urdu",
}

THRESHOLDS = [0.50, 0.60, 0.70, 0.80, 0.90, 0.95]


def norm(s):
    return " ".join(str(s).casefold().split())


def clean_lang(value, text, default):
    v = str(value).strip().lower().replace("-", " ")
    if v in LANG_MAP:
        return LANG_MAP[v]
    if any("\u0600" <= ch <= "\u06ff" for ch in str(text)):
        return "Urdu"
    return default or "unknown"


# ==========================================
# LOAD ALL SOURCES
# ==========================================
frames = []
for path, tcol, lcol in SOURCES:
    if not os.path.exists(path):
        print("Missing, skipped:", path)
        continue
    d = pd.read_csv(path, encoding="utf-8-sig")
    if tcol not in d.columns or lcol not in d.columns:
        print(f"Skipped {path}: columns are {list(d.columns)}")
        continue

    keep = [tcol, lcol] + [c for c in OPTIONAL_COLS if c in d.columns]
    d = d[keep].rename(columns={tcol: "message", lcol: "raw_label"})
    for c in OPTIONAL_COLS:
        if c not in d.columns:
            d[c] = ""
    d["source"] = os.path.basename(path)
    d["language"] = [clean_lang(l, m, DEFAULT_LANG.get(d["source"].iloc[0]))
                     for l, m in zip(d["language"], d["message"])]
    print(f"{os.path.basename(path)}: {len(d)} rows, label values: "
          f"{d['raw_label'].astype(str).unique()[:6].tolist()}")
    frames.append(d)

if not frames:
    raise SystemExit("No source files could be loaded.")

df = pd.concat(frames, ignore_index=True).dropna(subset=["message", "raw_label"])
df["true"] = df["raw_label"].astype(str).str.strip().str.lower().map(LABEL_MAP)

bad = df[df["true"].isna()]["raw_label"].unique()
if len(bad):
    print("\nSkipped unrecognized labels:", list(bad)[:10], "(add to LABEL_MAP if needed)")
df = df.dropna(subset=["true"])

# Remove duplicates and anything already seen in training
df["key"] = df["message"].map(norm)
before = len(df)
df = df.drop_duplicates(subset="key")
print(f"\nRemoved {before - len(df)} duplicate messages")

if os.path.exists(USED_FILE):
    used = set(pd.read_csv(USED_FILE, encoding="utf-8-sig")["message"].map(norm))
    before = len(df)
    df = df[~df["key"].isin(used)]
    print(f"Removed {before - len(df)} messages found in previously_used_messages.csv")

if len(df) == 0:
    raise SystemExit("No usable rows left.")

print(f"\nTotal test messages: {len(df)}")
print(df["true"].value_counts())
print("\nBy language:")
print(df["language"].value_counts())

# ==========================================
# PREDICT (same steps as app.py)
# ==========================================
rows = []
total = len(df)
for i, r in enumerate(df.itertuples(), 1):
    text_only = remove_urls(str(r.message)).strip()
    if not text_only:
        continue
    p = predict_message(text_only)
    pred = p["prediction"]
    reasons = review_reasons(text_only, pred)
    rows.append({
        "message": r.message,
        "source": r.source,
        "language": r.language,
        "scenario": r.scenario,
        "true": r.true,
        "bert": pred,
        "phishing_prob": p["phishing_probability"] / 100.0,
        "pipeline": "Needs Review" if reasons else pred,
        "review_reasons": "; ".join(reasons),
    })
    if i % 100 == 0:
        print(f"  processed {i}/{total}")

out = pd.DataFrame(rows)
print(f"\nEvaluated {len(out)} messages")

# ==========================================
# BERT ALONE
# ==========================================
cm = confusion_matrix(out["true"], out["bert"], labels=LABELS)
print("\n=== BERT ALONE (rows = true, cols = predicted) ===")
print(pd.DataFrame(cm, index=[f"true {l}" for l in LABELS],
                   columns=[f"pred {l}" for l in LABELS]))
print(classification_report(out["true"], out["bert"], labels=LABELS, zero_division=0))

os.makedirs("outputs", exist_ok=True)
ConfusionMatrixDisplay(cm, display_labels=LABELS).plot(cmap="Blues")
plt.title("BERT Phishing Detection - Confusion Matrix")
plt.savefig("outputs/confusion_matrix.png", dpi=300, bbox_inches="tight")
plt.close()

# ==========================================
# BERT + REVIEW RULES
# ==========================================
print("=== BERT + REVIEW RULES ===")
print(pd.crosstab(out["true"], out["pipeline"]))
print(f"Sent to review: {(out['pipeline'] == 'Needs Review').sum()} of {len(out)}")

print("\n=== BERT + REVIEW RULES, BY LANGUAGE ===")
print(pd.crosstab([out["language"], out["true"]], out["pipeline"]))

# ==========================================
# BREAKDOWNS (BERT alone)
# ==========================================
out["correct"] = out["true"] == out["bert"]
out["fp"] = (out["true"] == "Legitimate") & (out["bert"] == "Phishing")
out["fn"] = (out["true"] == "Phishing") & (out["bert"] == "Legitimate")

print("\n=== BERT ACCURACY PER SOURCE ===")
for src, g in out.groupby("source"):
    print(f"{src}: {g['correct'].mean():.1%} on {len(g)} messages "
          f"(FP {g['fp'].sum()}, FN {g['fn'].sum()})")

print("\n=== BERT ALONE, BY LANGUAGE ===")
print(out.groupby("language").agg(
    n=("correct", "size"), accuracy=("correct", "mean"),
    false_pos=("fp", "sum"), false_neg=("fn", "sum")).round(3))

scen = out[out["scenario"].astype(str).str.len() > 0]
if len(scen):
    print("\n=== BY SCENARIO (worst first) ===")
    table = scen.groupby(["scenario", "true"]).agg(
        n=("correct", "size"), accuracy=("correct", "mean"),
        false_pos=("fp", "sum"), false_neg=("fn", "sum")).round(3)
    print(table.sort_values("accuracy").head(15))
    table.to_csv("outputs/scenario_breakdown.csv")

# ==========================================
# THRESHOLD SWEEP (BERT alone, no review rules)
# ==========================================
print("\n=== THRESHOLD SWEEP ===")
print(f"{'thr':>5} {'FP':>5} {'FN':>5} {'prec':>7} {'recall':>7} {'F1':>7} {'acc':>7}")
sweep = []
is_phish = out["true"] == "Phishing"
for t in THRESHOLDS:
    pred_phish = out["phishing_prob"] >= t
    tp = int((pred_phish & is_phish).sum())
    fp = int((pred_phish & ~is_phish).sum())
    fn = int((~pred_phish & is_phish).sum())
    tn = int((~pred_phish & ~is_phish).sum())
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    acc = (tp + tn) / len(out)
    sweep.append((t, fp, fn, prec, rec, f1, acc))
    print(f"{t:>5.2f} {fp:>5} {fn:>5} {prec:>7.3f} {rec:>7.3f} {f1:>7.3f} {acc:>7.3f}")
pd.DataFrame(sweep, columns=["threshold", "FP", "FN", "precision",
                             "recall", "F1", "accuracy"]).to_csv(
    "outputs/threshold_sweep.csv", index=False)

# ==========================================
# SAVE
# ==========================================
cols = ["message", "source", "language", "scenario", "true", "bert",
        "phishing_prob", "pipeline", "review_reasons"]
out[~out["correct"]][cols].to_csv("outputs/bert_mistakes.csv", index=False, encoding="utf-8-sig")
out[cols].to_csv("outputs/all_predictions.csv", index=False, encoding="utf-8-sig")
print("\nSaved to outputs/: confusion_matrix.png, bert_mistakes.csv, "
      "all_predictions.csv, scenario_breakdown.csv, threshold_sweep.csv")
