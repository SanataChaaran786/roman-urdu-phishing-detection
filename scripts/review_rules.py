"""
review_rules.py  -  "Needs Review" layer that sits on top of BERT.
Supports English, Roman Urdu and Urdu script (اردو).

BERT says Phishing:
    * clear scam signals found          -> stay "Phishing"   (no review reason)
    * no scam signals + routine notice
      or safety warning                 -> "Needs Review"
    * otherwise                         -> stay "Phishing"
BERT says Legitimate:
    * scam signals found                -> "Needs Review"
    * otherwise                         -> stay "Legitimate"

review_reasons(text, prediction) returns a list of reason strings
(an empty list means "keep BERT's verdict").
Pass the text WITHOUT urls (the URL check is done separately by VirusTotal).
"""

import re

# ----------------------------------------------------------
# Text normalisation (also unifies Urdu/Arabic letter variants)
# ----------------------------------------------------------
_CHAR_MAP = str.maketrans({
    "ي": "ی", "ى": "ی", "ې": "ی", "ك": "ک", "ۃ": "ہ", "ە": "ہ",
    "\u200c": "", "\u200d": "", "\u200b": "", "\ufeff": "",
    "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
    "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
})
_DIACRITICS = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")


def _norm(text):
    t = str(text).translate(_CHAR_MAP)
    t = _DIACRITICS.sub("", t)
    return " ".join(t.casefold().split())


def _find(rx, t):
    return re.search(rx, t) is not None


# ----------------------------------------------------------
# 1. Safety warnings ("never share your OTP", "kisi ko mat batana")
# ----------------------------------------------------------
SAFETY = [
    # English
    r"\bnever\s+(?:share|send|reveal|give|ask|asks|request|requests)\b",
    r"\b(?:do not|don't|dont)\s+(?:share|send|reveal|give|click|tell)\b",
    r"\bwill\s+never\s+(?:request|ask|asks)\b",
    r"\bkeep\s+(?:it|this|them)?\s*(?:confidential|private|secret)\b",
    r"\bonly\s+(?:with|to)\s+(?:the\s+)?driver\b",
    # Roman Urdu
    r"\bshare\s+na\s+kar\w*",
    r"\b(?:mat|na)\s+(?:batana|batao|batayein|batayen|bhejna|bhejo)\b",
    r"\bkabhi\s+(?:bhi\s+)?(?:nahi|nahin|nhi)\s+(?:mangta|mangti|mangte|poochta)\b",
    r"\bkhufiya\b",
    r"\bsirf\s+\w+\s+ko\b",
    r"\b(?:beware|stay\s+alert|hoshiyar|ehtiyat)\b",
    # Urdu script
    r"شیئر\s+نہ\s+کر",
    r"(?:مت|نہ)\s+بتا\w*",
    r"کبھی\s+(?:بھی\s+)?نہیں\s+مانگتا",
    r"ہوشیار",
    r"خفیہ",
    r"صرف\s+\S+\s+کو\s+بتا",
]

# ----------------------------------------------------------
# 2. Scam signals
# ----------------------------------------------------------
CREDENTIAL = (r"\b(?:otp|pin|password|passcode|cvv|cvc|atm pin|card number|"
              r"card details|account number|bank login|login details|selfie)\b|"
              r"او\s*ٹی\s*پی|\bپن\b|پاس\s*ورڈ|سی\s*وی\s*وی|کارڈ\s+نمبر|"
              r"اکاؤنٹ\s+نمبر|کارڈ\s+کی\s+تفصیلات|بینک\s+لاگ\s*ان|سیلفی")
SHARE_VERB = (r"\b(?:send|share|give|enter|reply|provide|submit|tell|forward|"
              r"type|dalein|dal|bhejein|bhejain|bhejen|bhejo|bhej|bata|batao|"
              r"batayein|batayen|batain|dein|likhein|ada\w*)\b|"
              r"بھیج\w*|بتا\w*|شیئر|درج|ریپلائی|دیں|فارورڈ|لکھیں|ادا")
CODE_REQUEST = (r"(?:6|six)[ -]?digit|\bcode\b.{0,60}\b(?:forward|send|bhej|share)\b|"
                r"\b(?:forward|send|bhej|share)\w*\b.{0,40}\bcode\b|"
                r"کوڈ.{0,50}(?:بھیج|بتا|شیئر|فارورڈ)|"
                r"(?:بھیج|بتا|شیئر|فارورڈ).{0,40}کوڈ|6\s*ہندسوں")

MONEY = (r"\brs\.?\s?[\d,]+|\b[\d,]{3,}\s*(?:rs|rupay|rupees)\b|"
         r"\b\d[\d,]*\s*(?:روپے|روپیہ|روپئے)|(?:روپے|روپیہ)\s*\d")
MONEY_LOOSE = r"\b\d{4,6}\b|\b\d{1,3}(?:,\d{2,3})+\b"
WALLET = (r"\b(?:jazzcash|easypaisa|sadapay|nayapay|upaisa|bhej\s+do|bhej\s+dein)\b|"
          r"جاز\s*کیش|ایزی\s*پیسہ|سادا\s*پے|نیا\s*پے|یو\s*پیسہ")
URGENT = (r"\b(?:urgent|urgently|immediately|right now|abhi|abi|foran|fori|emergency|"
          r"zaroori|turant|asap|hospital|trouble|museebat|stuck|phans\w*)\b|"
          r"فوراً|فورا|فوری|ایمرجنسی|ضروری|ابھی|ہسپتال|مشکل|پھنس|پریشان")
SEND_MONEY_VERB = (r"\b(?:send|transfer|return|refund|bhej\w*|wapis|wapas|"
                   r"deposit|jama)\b|بھیج|ٹرانسفر|واپس|جمع")
PERSONAL_NUMBER = (r"\b(?:to|on|par)\s+(?:this|is|my)\s+(?:personal\s+|new\s+)?"
                   r"(?:\w+\s+)?(?:number|account|no)\b|"
                   r"\bis\s+(?:personal\s+)?(?:number|no)\s+par\b|"
                   r"\bpersonal\s+(?:number|account)\b|"
                   r"اس\s+(?:\S+\s+)?نمبر\s+پر|ذاتی\s+(?:نمبر|اکاؤنٹ)")

SIGNALS = [
    ("prize or lottery claim",
     r"\b(?:you\s+have\s+won|you\s+won|winner|lucky\s+draw|selected\s+for|"
     r"jeeta|jeet\s+liya|inaa?m|lottery|claim\s+(?:your|now|at)|select\s+hua|"
     r"qurandazi)\b|جیتا|جیت\s+لیا|انعام|لکی\s+ڈرا|قرعہ|منتخب\s+ہو|خوش\s+قسمت\s+فاتح"),
    ("advance fee request",
     r"\b(?:registration|processing|customs|verification|insurance|delivery|"
     r"clearance|advance|visa|training|release|handling|activation)\s+"
     r"(?:fees?|charges|payment)\b|\badvance\b|\bsecure\s+your\s+seat\b|"
     r"\bseat\s+ke\s+liye\b|\bvisa\s+processing\b|\bdocuments?\s+ki\s+fees?\b|"
     r"\bregistration\b.{0,40}(?:rs\s?[\d,]+|jama|deposit|pay|bhej|dein)|"
     r"(?:rs\s?[\d,]+|jama|deposit|pay|bhej|dein).{0,40}\bregistration\b|"
     r"\bclear\s+dues\b|\bchhurwa\b|"
     r"\bpehle\b.{0,40}\b(?:load|rs\s?[\d,]+|rupay)\b|"
     r"\brs\s?[\d,]+.{0,25}\b(?:bhej|jama|load|dein)\w*\s*(?:kar|ke)?\b.{0,30}"
     r"\b(?:hasil|lene|milne|claim|payen|release)\b|"
     r"(?:رجسٹریشن|پروسیسنگ|کسٹم|کلیئرنس|ڈیلیوری|ویزا|تصدیقی|انشورنس)\s*(?:فیس|چارجز)|"
     r"ایڈوانس|دستاویزات\s+کی\s+فیس|پہلے\s+[^۔]{0,30}(?:روپے|لوڈ)"),
    ("threat of blocking or disconnection",
     r"\b(?:blocked|block\s+ho\w*|suspended|suspend|disabled|disconnect\w*|"
     r"terminat\w*|deactivat\w*|deleted|delete\s+ho\w*|locked|lock\s+hai|"
     r"restricted|limited|permanently|cut\s+(?:off|today)|kat\s+(?:ja\w*|di\w*)|"
     r"band\s+(?:ho\s*ja\w*|kar\s+di\w*)|removed|hata\s+di\w*|unregistered)\b|"
     r"\b(?:account|wallet|sim|page|line)\b.{0,25}\bwill\s+be\s+(?:closed|shut)|"
     r"بلاک|معطل|بند\s+(?:ہو|کر\s+دیا)|منسوخ|کاٹ\s+دیا|کٹ\s+جائے|ڈیلیٹ|"
     r"ختم\s+ہو\s+جائے|ہٹا\s+دیا"),
    ("asks to verify or update account details",
     r"\b(?:verify|re-?verify|confirm|update|re-?activate|unlock|re-?enter|"
     r"validate)\b.{0,50}\b(?:account|kyc|details|identity|wallet|login|cnic|"
     r"pin|password|number|card|address)\b|"
     r"\b(?:account|details|kyc|cnic|login|pin|wallet)\b.{0,30}\b(?:verify|"
     r"update|confirm|unlock|dalein)\b|\bkyc\b|\bverify\s+nahi\b|"
     r"\b(?:not|nahi)\s+(?:been\s+)?verif\w+|"
     r"\bverification\s+(?:failed|expired|required|pending)\b|"
     r"\bre-?verification\b|\bbiometric\b|\bverify\s+honi\b|"
     r"(?:تصدیق|اپڈیٹ|اپ\s*ڈیٹ|بحال|کنفرم)\s*(?:کریں|کر\s+دیں|کرائیں|کروائیں)|"
     r"(?:اکاؤنٹ|معلومات|تفصیلات|شناختی|والٹ|لاگ\s*ان)[^۔]{0,30}(?:تصدیق|اپڈیٹ|بحال)|"
     r"کے\s*وائی\s*سی|ایکسپائر|دوبارہ\s+تصدیق|فوری\s+تصدیق"),
    ("suspicious-activity scare",
     r"\b(?:suspicious\s+(?:activity|login|transaction)|unusual\s+(?:login|activity)|"
     r"unauthori[sz]ed|shak-e-\w+|ghair\s+(?:mujaz|qanooni)|fraudulent|flagged)\b|"
     r"مشکوک|غیر\s+معمولی\s+لاگ|غیر\s+قانونی|غیر\s+مجاز"),
    ("job, investment or easy-money offer",
     r"\b(?:earn|kamayein|kamaye\w*|kamayen)\b.{0,30}\b(?:daily|roz|rozana|per\s+week|"
     r"hafte|weekly|monthly)\b|\b(?:daily|roz|rozana)\b.{0,30}\b(?:earn|kamayein|kamayen)\b|"
     r"\bwork\s+from\s+home\b|\bghar\s+baithe\b|\bjob\s+guaranteed\b|"
     r"\bnaukri\s+pakki\b|\btyping\s+job\b|\bhiring\s+now\b|"
     r"\bdouble\b|\bpaisay\s+double\b|\b2x\b|\bguaranteed\b|\bzero\s+risk\b|"
     r"\bkoi\s+risk\s+nahi\b|\bmunafa\b|\bprofit\b|\blagay?en\b|"
     r"\bforex\b|\bcrypto\b|\bjob\s+offer\b|\babroad\s+job\b|"
     r"روزانہ\s+[\d,]+\s+روپے\s+کمائ|گھر\s+بیٹھے|منافع|گارنٹی|دگنے|ٹریڈنگ|"
     r"کرپٹو|نوکری\s+پکی|دبئی\s+میں\s+نوکری|آسامیاں"),
    ("fine or penalty demand",
     r"\b(?:pay|bharein|bharain|bharen|dein|adaa?|jama)\b.{0,40}\b(?:fine|penalty|"
     r"jurmana)\b|\b(?:fine|penalty|jurmana)\b.{0,40}\b(?:within|warna|warnah|to\s+avoid)\b|"
     r"\be-?challan\b|\btraffic\s+police\b|"
     r"(?:جرمانہ|چالان)[^۔]{0,40}(?:ادا|جمع)|ای\s*چالان|ٹریفک\s+پولیس"),
    ("loan or grant that needs action",
     r"\bapproved\s+for\s+you\b|\bmanzoor\s+hu[ie]\b|\bmanzoor\s+hog\w*|\bpre-?approved\b|"
     r"\bwithout\s+documents\b|\bbina\s+documents\b|\binstant\s+loan\b|"
     r"\bloan\s+(?:approved|manzoor|ready|tayyar)\b|\bloan\s+hai\b|"
     r"\b(?:bisp|ehsaas|relief\s+fund)\b.{0,80}\b(?:claim|selected|registration|"
     r"approved\s+for\s+you)\b|"
     r"قرض\s+(?:منظور|تیار)|منظور\s+ہو\w*|بغیر\s+کاغذات|پہلے\s+سے\s+منظور|فوری\s+قرض"),
    ("scholarship, admission or free-gift offer",
     r"\bscholarship\b.{0,60}\b(?:fee|pay|pending|selected|select|cnic|pin|"
     r"verification|tasdeeq)\b|\bfree\s+laptop\b|\blose\s+your\s+seat\b|"
     r"\bseat\s+khatam\b|\blaptop\s+scheme\b|"
     r"لیپ\s*ٹاپ\s+اسکیم|مفت\s+لیپ\s*ٹاپ|اسکالرشپ[^۔]{0,50}(?:فیس|رکی|پن|شناختی)|سیٹ\s+ختم"),
    ("tax or government notice that needs action",
     r"\b(?:fbr|ntn|income\s+tax|tax\s+refund)\b.{0,60}\b(?:refund|penalty|"
     r"suspend\w*|verify|pending|manzoor|jurmana)\b|"
     r"(?:ایف\s*بی\s*آر|این\s*ٹی\s*این)[^۔]{0,60}(?:ریفنڈ|جرمانہ|معطل|منظور)"),
    ("social account scare",
     r"\b(?:whatsapp|facebook|instagram)\b.{0,60}\b(?:deactivat|removed|deleted|"
     r"banned|hata|band|policy|verify|code|appeal)\w*|"
     r"(?:واٹس\s*ایپ|فیس\s*بک|انسٹاگرام)[^۔]{0,60}(?:بند|کوڈ|ہٹا|ڈی\s*ایکٹیو|تصدیق)"),
    ("asks to install an app or share the screen",
     r"\b(?:install|download)\b.{0,30}\b(?:app|apk)\b|\bscreen\s+share\b|"
     r"\bshare\s+your\s+screen\b|انسٹال|اسکرین\s+شیئر"),
    ("delivery problem that asks for payment or details",
     r"\bdelivery\s+failed\b|\bcould\s+not\s+be\s+delivered\b|\bdeliver\s+nahi\b|"
     r"\bon\s+hold\b|\bruka\s+hua\b|\bheld\s+at\b|"
     r"روک\s+لیا\s+گیا|ڈیلیور\s+نہیں|ڈیلیوری\s+نہیں"),
]

ROUTINE = [
    ("bill", r"\b(?:bill|bijli|electricity|gas|ptcl|internet|utility)\b|"
             r"\b(?:بل|بجلی|گیس|انٹرنیٹ)\b"),
    ("payment", r"\b(?:credited|received|deposited|debited|payroll|salary|stipend|"
                r"wazifa|payment|transaction\s+id|transfer(?:red)?|successful|"
                r"kamyab|jama|mosool|muntaqil|credit\s+hue|top-?up|load|balance|"
                r"recharge|add\s*kar\s*di\w*|shukriya|thank\s+you\s+for)\b|"
                r"جمع\s+ہو|موصول|تنخواہ|ٹرانزیکشن|کامیاب|بیلنس|کیش\s*بیک|شامل\s+کر|"
                r"شکریہ|ریچارج|لوڈ|منتقل"),
    ("appointment or health", r"\b(?:appointment|doctor|dr|dentist|lab\s+report|"
                              r"prescription|medicine|dawai|reception)\b|"
                              r"اپائنٹمنٹ|ڈاکٹر|لیب|رپورٹ|دوا|ریسیپشن"),
    ("delivery or ride", r"\b(?:parcel|order|delivered|delivery|rider|captain|ride|"
                         r"driver|dispatched|courier|track|uber|careem|bykea|arriving|"
                         r"on\s+the\s+way|plate)\b|"
                         r"پارسل|آرڈر|ڈیلیور|رائیڈ|کیپٹن|ڈرائیور|رائیڈر|کرایہ|سفر"),
    ("school or work", r"\b(?:assignment|deadline|submission|exam|result|class|"
                       r"lecture|semester|challan|portal|fees|school|university|"
                       r"college|division|meeting|office|hr)\b|"
                       r"اسائنمنٹ|ڈیڈ\s*لائن|نتیجہ|کلاس|فیس|پورٹل|میٹنگ|ایچ\s*آر|"
                       r"ڈویژن|لیکچر|سمسٹر"),
    ("government payment", r"\b(?:bisp|ehsaas|qist|8171)\b|"
                           r"بی\s*آئی\s*ایس\s*پی|احساس|قسط|8171|وظیفہ"),
    ("account or package", r"\b(?:statement|e-statement|account\s+ending|debit\s+card|"
                           r"package|bundle|sim\s+is\s+active|renew)\b|"
                           r"اسٹیٹمنٹ|پیکج|ری\s*نیو"),
    ("notice or closure", r"\b(?:closed|band\s+rahe|maintenance|holiday|outage|"
                          r"bandish|resume|normal\s+(?:hours|timing))\b|"
                          r"بند\s+رہ|مینٹیننس|تعطیل|بندش|معمول"),
    ("personal message", r"\b(?:milte\s+hain|reschedule|late|birthday|salgirah|eid|"
                         r"mubarak|mubarik|dinner|khana|ammi|abu|mom|happy|congratulations|"
                         r"proud|new\s+job|fakhar|beta|yaar|plan)\b|"
                         r"مبارک|سالگرہ|عید|امی|ابو|کھانا|شادی|بیٹا|پلان|یار|ملتے|کینسل"),
]


def scam_signals(text):
    """Return a list of scam-signal names found in text."""
    t = _norm(text)
    safety = any(_find(p, t) for p in SAFETY)
    found = []

    # asking for a credential or a code (ignored if it is a safety warning)
    if not safety:
        if _find(CREDENTIAL, t) and _find(SHARE_VERB, t):
            found.append("asks for OTP, PIN, password or card details")
        elif _find(CODE_REQUEST, t):
            found.append("asks for a verification code")

    for name, rx in SIGNALS:
        if _find(rx, t):
            found.append(name)

    has_money = _find(MONEY, t) or (_find(MONEY_LOOSE, t) and _find(WALLET, t))
    if has_money and _find(SEND_MONEY_VERB, t) and _find(URGENT, t):
        found.append("urgent request to send money")
    if has_money and _find(PERSONAL_NUMBER, t):
        found.append("payment to a personal number or account")
    if has_money and (
            _find(r"\b(?:mistake|ghalti|ghalat|galat|accident\w*|error)\b", t)
            or _find(r"غلطی\s+سے|غلط\s+ٹرانسفر", t)) and (
            _find(r"\b(?:return|wapis|wapas|refund|send\s+it\s+back)\b", t)
            or _find(r"واپس", t)):
        found.append("'sent by mistake, please return it' pattern")
    if has_money and _find(
            r"\b(?:new|naya|naye|nayi)\s+(?:number|no|num)\b|"
            r"\bphone\s+(?:lost|kho\s+gaya|chori)\b|\bmobile\s+kho\b|"
            r"\bsave\s+kar\s+lo\b|نیا\s+نمبر|فون\s+گم|موبائل\s+گم|فون\s+چوری|"
            r"نمبر\s+سیو", t):
        found.append("new-number money request")
    return found


def routine_category(text):
    t = _norm(text)
    for name, rx in ROUTINE:
        if _find(rx, t):
            return name
    return None


def review_reasons(text, prediction):
    """Return reasons to send a message to 'Needs Review' (empty = keep BERT)."""
    t = _norm(text)
    if not t or prediction not in ("Phishing", "Legitimate"):
        return []

    signals = scam_signals(t)

    if prediction == "Phishing":
        if signals:
            return []                       # real scam signs: stay Phishing
        if any(_find(p, t) for p in SAFETY):
            return ["Possible legitimate safety warning; no scam signs found"]
        cat = routine_category(t)
        if cat:
            return [f"Possible routine {cat} message; no scam signs found, "
                    f"verify the sender"]
        return []

    # prediction == "Legitimate"
    if signals:
        return ["Possible scam signs: " + "; ".join(signals[:3])]
    return []
