"""
scripts/diagnose.py   -   run from the project root:

    python -m scripts.diagnose

PART A  counts messages by language (Urdu script / Roman Urdu / English)
PART B  checks whether BERT really needs fine-tuning, using the results that
        scripts/evaluate.py saved in outputs/all_predictions.csv
PART C  (optional, slow) runs BERT on a sample of previously_used_messages.csv
        to see what kind of text the model treats as phishing

Run `python -m scripts.evaluate` first so that outputs/all_predictions.csv is
up to date (it must be produced with the newest review_rules.py).
"""

import os
import re
import pandas as pd

BASE = "Final_Evaluation"
FILES_TO_COUNT = [
    f"{BASE}/previously_used_messages.csv",
    f"{BASE}/fyp_dataset_train.csv",
    f"{BASE}/fyp_dataset_test.csv",
    f"{BASE}/Audit/fresh_validation_candidates.csv",
    f"{BASE}/Audit/roman_urdu_review_first20_labeled.csv",
    f"{BASE}/Public_Data/roman_urdu_scam_bias/scam_eval.csv",
]
PREDICTIONS = "outputs/all_predictions.csv"
USED_FILE = f"{BASE}/previously_used_messages.csv"

RUN_PART_C = True        # set False to skip the slow BERT run
PART_C_SAMPLE = 600      # how many previously-used messages to run through BERT

# ==========================================
# LANGUAGE DETECTION (heuristic, approximate)
# ==========================================
URDU_SCRIPT = re.compile(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")

# Roman Urdu marker words (avoid words that are also common in English)
RU_WORDS = set("""
hai hain hoga hogi tha thi hum tum aap apna apni apne mera meri mere tera teri
tumhara ka ki ke ko se mein par pe aur nahi nahin nhi kya kyun kaise kab kahan
mai yeh ye woh wo iss uss bhi bhai yaar abhi kal aaj agar lekin magar toh tu
tujhe mujhe tumhe unhe jab tab bohat bahut bhut kuch kuchh sab kar karo karna
karein karen kijiye kiya gaya gayi gaye raha rahi rahe wala wali wale liye lye
sath saath baad pehle phir jao aao dekho bata batao bhej bhejo bhejein shukriya
mubarak salam ghar paisay paise rupay raqam jama hogaya hogayi karwayein
""".split())

EN_WORDS = set("""
the is are was were your you to of and for in on please will has have a an this
that with from be it as at by or not can we our if
""".split())


def detect_language(text):
    t = str(text)
    if URDU_SCRIPT.search(t):
        return "Urdu script"
    tokens = re.findall(r"[a-z]+", t.casefold())
    ru = sum(w in RU_WORDS for w in tokens)
    en = sum(w in EN_WORDS for w in tokens)
    if ru >= 2 and ru >= en:
        return "Roman Urdu"
    if ru >= 1 and en == 0:
        return "Roman Urdu"
    return "English"


def normalise_lang(v):
    v = str(v).strip().lower().replace("_", " ")
    if v in ("english", "en"):
        return "English"
    if v in ("roman urdu", "romanurdu", "ru"):
        return "Roman Urdu"
    if v in ("urdu", "urdu script"):
        return "Urdu script"
    return None


def pick_text_col(df):
    for c in ("message", "text", "sms", "content", "body", "msg"):
        if c in df.columns:
            return c
    return df.columns[0]


# ==========================================
# PART A - LANGUAGE COUNTS
# ==========================================
print("=" * 60)
print("PART A: MESSAGES BY LANGUAGE")
print("=" * 60)
rows = []
for path in FILES_TO_COUNT:
    if not os.path.exists(path):
        continue
    df = pd.read_csv(path)
    tcol = pick_text_col(df)
    df = df.dropna(subset=[tcol])
    if len(df) == 0:
        continue
    how = "heuristic"
    if "language" in df.columns:
        langs = df["language"].map(normalise_lang)
        if langs.notna().all():
            how = "language column"
        else:
            langs = df[tcol].map(detect_language)
    else:
        langs = df[tcol].map(detect_language)
    counts = langs.value_counts()
    rows.append({
        "file": os.path.basename(path),
        "total": len(df),
        "English": int(counts.get("English", 0)),
        "Roman Urdu": int(counts.get("Roman Urdu", 0)),
        "Urdu script": int(counts.get("Urdu script", 0)),
        "method": how,
    })
print(pd.DataFrame(rows).to_string(index=False))
print("\nNote: 'heuristic' counts are approximate. Mixed English/Roman Urdu "
      "messages can land in either group.")

if os.path.exists(USED_FILE):
    u = pd.read_csv(USED_FILE)
    tcol = pick_text_col(u)
    u = u.dropna(subset=[tcol]).copy()
    u["lang"] = u[tcol].map(detect_language)
    print("\nSpot check of previously_used_messages.csv (check the labels by eye):")
    for lang in ("English", "Roman Urdu", "Urdu script"):
        g = u[u["lang"] == lang]
        if len(g):
            print(f"\n  -- {lang} ({len(g)}) --")
            for m in g[tcol].sample(min(4, len(g)), random_state=3):
                print("   ", str(m)[:110])

# ==========================================
# PART B - DOES THE MODEL NEED FINE-TUNING?
# ==========================================
print("\n" + "=" * 60)
print("PART B: DOES BERT NEED FINE-TUNING?")
print("=" * 60)

if not os.path.exists(PREDICTIONS):
    print("Run `python -m scripts.evaluate` first, then run this again.")
else:
    from sklearn.metrics import roc_auc_score
    from scripts.review_rules import routine_category
    from scripts.url_detector import remove_urls

    d = pd.read_csv(PREDICTIONS)
    d["y"] = (d["true"] == "Phishing").astype(int)
    leg = d[d["true"] == "Legitimate"].copy()
    phi = d[d["true"] == "Phishing"].copy()

    # 1. Overall error rates of BERT alone
    fp_rate = (leg["bert"] == "Phishing").mean()
    fn_rate = (phi["bert"] == "Legitimate").mean()
    print(f"\n1) BERT alone, all {len(d)} messages")
    print(f"   Legitimate wrongly called Phishing: {fp_rate:.1%}")
    print(f"   Phishing missed (called Legitimate): {fn_rate:.1%}")

    # 2. Can a different threshold fix it? (AUC = how well scores separate classes)
    auc = roc_auc_score(d["y"], d["phishing_prob"])
    print(f"\n2) Can a threshold fix it?  ROC-AUC = {auc:.3f}")
    print("   (1.0 = scores separate the classes perfectly; 0.5 = random.)")
    print("   A low AUC (below about 0.90) means the scores overlap, so moving "
          "the threshold cannot remove the false alarms.")

    # 3. Is the weakness about transactional messages?
    def kind(m):
        cat = routine_category(remove_urls(str(m)))
        return "chat/other" if cat in (None, "personal message") else "transactional"

    leg["kind"] = leg["message"].map(kind)
    g = leg.groupby("kind").agg(
        n=("bert", "size"),
        **{"BERT wrongly Phishing": ("bert", lambda s: (s == "Phishing").mean())},
        **{"mean phishing_prob": ("phishing_prob", "mean")},
    )
    print("\n3) Legitimate messages by type (BERT alone)")
    print(g.round(3).to_string())
    fp_trans = g.loc["transactional", "BERT wrongly Phishing"] \
        if "transactional" in g.index else float("nan")

    # 4. Independent sets only
    print("\n4) Independent (not-written-by-me) data")
    for src, x in d.groupby("source"):
        if src.startswith("fyp_dataset"):
            continue
        l = x[x["true"] == "Legitimate"]
        if len(l):
            print(f"   {src}: {len(l)} legitimate, BERT wrongly Phishing "
                  f"{(l['bert'] == 'Phishing').sum()} ({(l['bert'] == 'Phishing').mean():.0%})")

    # 5. What the user sees after the rules
    review_rate = (leg["pipeline"] == "Needs Review").mean()
    hard_fp = (leg["pipeline"] == "Phishing").mean()
    scam_review = (phi["pipeline"] == "Needs Review").mean()
    scam_missed = (phi["pipeline"] == "Legitimate").mean()
    print("\n5) After BERT + review rules")
    print(f"   Legitimate sent to Needs Review: {review_rate:.1%}")
    print(f"   Legitimate shown as hard Phishing: {hard_fp:.1%}")
    print(f"   Scams sent to Needs Review: {scam_review:.1%}")
    print(f"   Scams shown as Legitimate: {scam_missed:.1%}")

    # Verdict
    print("\n" + "-" * 60)
    print("READING THE RESULT")
    print("-" * 60)
    needs = []
    if fp_rate > 0.20:
        needs.append(f"BERT alone flags {fp_rate:.0%} of legitimate messages")
    if auc < 0.90:
        needs.append(f"AUC is only {auc:.2f}, so a threshold cannot fix it")
    if fp_trans == fp_trans and fp_trans > 0.25:
        needs.append(f"{fp_trans:.0%} of transactional legitimate messages are flagged")
    if review_rate > 0.20:
        needs.append(f"{review_rate:.0%} of legitimate messages still need review")
    if needs:
        print("The model has a real weakness. Evidence:")
        for n in needs:
            print("  -", n)
        print("Fine-tuning on legitimate transactional messages (ideally real ones) "
              "would reduce it.")
        print("The review rules hide the problem for users but do not remove it.")
    else:
        print("The numbers do not show a strong need to fine-tune. "
              "The review rules look sufficient.")
    print("Caution: most rows come from synthetic data. Re-run after adding real "
          "messages before you rely on this verdict.")

# ==========================================
# PART C - WHAT DOES BERT CALL PHISHING IN ITS OLD DATA?
# ==========================================
if RUN_PART_C and os.path.exists(USED_FILE):
    print("\n" + "=" * 60)
    print(f"PART C: BERT ON {PART_C_SAMPLE} PREVIOUSLY-USED MESSAGES")
    print("=" * 60)
    from scripts.bert_predict import predict_message
    from scripts.review_rules import routine_category, scam_signals
    from scripts.url_detector import remove_urls

    u = pd.read_csv(USED_FILE)
    tcol = pick_text_col(u)
    s = u[tcol].dropna().astype(str).sample(
        min(PART_C_SAMPLE, len(u)), random_state=1)
    out = []
    for m in s:
        txt = remove_urls(m).strip() or m
        p = predict_message(txt)
        out.append((m, p["prediction"], p["phishing_probability"]))
    r = pd.DataFrame(out, columns=["message", "pred", "prob"])
    print("\nPredicted labels:")
    print(r["pred"].value_counts().to_string())

    ph = r[r["pred"] == "Phishing"].copy()
    ph["category"] = ph["message"].map(lambda m: routine_category(remove_urls(m)))
    ph["signals"] = ph["message"].map(lambda m: bool(scam_signals(remove_urls(m))))
    look_routine = ph[(ph["category"].notna()) & (~ph["signals"])
                      & (ph["category"] != "personal message")]
    print(f"\nPredicted Phishing: {len(ph)}. Of these, {len(look_routine)} "
          f"look like routine notifications with no scam signs.")
    print("\nExamples BERT calls Phishing that look routine:")
    for m in look_routine["message"].head(10):
        print("   ", m[:110])
    print("\nExamples BERT calls Legitimate:")
    for m in r[r["pred"] == "Legitimate"]["message"].head(10):
        print("   ", m[:110])
    print("\nIf the Legitimate examples are mostly casual chat and the "
          "'looks routine' list is long, the training data had few genuine "
          "notifications, and fine-tuning on them is justified.")

print("\nDone.")
