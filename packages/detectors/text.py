"""Explainable phrase rules for English, Urdu and Roman Urdu scam signals.

Rules run on folded text and report offsets in the original. They describe what a
message asks for; the policy engine alone turns that into a concern level.
"""

import re
from dataclasses import dataclass

from . import language, url, wording
from .normalize import fold, fold_with_offsets
from .redact import redact
from .types import Check, Finding, Output

VERSION = "text-4"
GAP = r"[^.!?\n۔؟]"  # stay inside one sentence

_LIMIT_DEFAULT = "A wording match, not proof. Genuine messages sometimes use similar words."
LIMITS = {
    "IMPERSONATION": "The message claims this identity; the claim was not verified.",
    "NEW_NUMBER": "People do change numbers; confirm through a contact you already had.",
    "ASSESSMENT_MANIPULATION": "Instructions inside a message are treated as data and never followed.",
    "AVOIDS_CHECKS": "There can be ordinary reasons; insist on checking before you pay.",
    "MISDIRECTED_MONEY": "Mistakes happen; check your own balance, not a message, and return money only through your bank.",
    "CONTEXT_GAP": "Too little text to assess.",
}


@dataclass(frozen=True)
class Rule:
    code: str
    severity: str
    pattern: re.Pattern[str]
    negatable: bool = False


def _r(code: str, severity: str, *patterns: str, negatable: bool = False) -> list[Rule]:
    return [Rule(code, severity, re.compile(p.replace("~", GAP)), negatable) for p in patterns]


def _ur(pattern: str) -> str:
    """Fold Urdu literals the same way as input."""
    return fold(pattern)


_SECRET_EN = (r"(?:[o0]\W?t\W?p\b|one[- ]?time (?:pass ?(?:word|code)|pin|code)|verification (?:code|number)|"
              r"(?:security|activation|sms|login|\d[- ]digit) (?:code|pin)|pin\b|passwords?\b(?! reset)|passcode|cvv|cvc|"
              r"(?:card|account|bank|login) (?:number|details|credentials|info\w*)|seed phrase|recovery phrase|private key|"
              r"cnic|code (?:you|that|we|i) (?:receive|got|get|sent|just)\w*)")
_SECRET_ROMAN = r"(?:o\W?t\W?p\b|pin\b|password|code\b|cvv|card (?:ka |k )?number|cnic|shanakhti card|account (?:ki )?(?:details?|tafseel\w*))"
_SECRET_UR = _ur(r"(?:او\s?ٹی\s?پی|پن\b|پن کوڈ|پاس\s?ورڈ|کوڈ|شناختی کارڈ|کارڈ نمبر|اکاونٹ کی تفصیل|\botp\b|\bpin\b)")
_GIVE_ROMAN = r"(?:bhej|send kar|share kar|bata|de do|de dein|dey|dein\b|dain\b|forward kar|likh)"
_GIVE_UR = _ur(r"(?:بھیج|بتا|شیئر کر|دے دیں|دیں|فراہم کر|لکھ کر|ارسال)")
_MONEY_EN = r"(?:money|cash|payments?|rs\.?\s?\d[\d,]{0,12}|pkr|usd|[$£€]\s?\d[\d,]*|\d+ ?(?:dollars|rupees|pounds|euros|usd|pkr|rs)|amount|funds|balance|bill|invoice|fees?\b|charges|deposit|loan)"
_FEE_EN = (r"(?:(?:registration|processing|clearance|customs?|delivery|release|activation|security|advance|file|visa|"
           r"courier|insurance|transfer|admin\w*|handling|redelivery|training|tax)\s+(?:clearance )?(?:fees?|charges?|deposit|tax|payment|dut(?:y|ies)))")
_ORG = (r"(?:(?:[a-z]+ )?bank\b|hbl|ubl|mcb|fbr|fia|nadra|bisp|benazir|ehsaas|state bank|police|customs|post office|pakistan post|"
        r"ministry|tax (?:office|department|authority)|irs\b|hmrc|jazz\s?cash|easy\s?paisa|whatsapp|facebook|microsoft|"
        r"apple|amazon|paypal|netflix|google|dhl|fedex|usps|courier|embassy|electric\w* (?:company|department)|wapda|k-?electric|lesco)")
_WAIT = r"(?!(?:worry|wait|delay|ignore|forget|panic|hesitate|miss|fear)\b)"

# Amounts and verbs of paying, written the way people type them
_N_UR = r"(?:(?<![\d,.])\d[\d,.]{0,12}|ایک|دو|تین|چار|پانچ|چھ|سات|آٹھ|نو|دس|بارہ|پندرہ|بیس|پچیس|تیس|چالیس|پچاس|ساٹھ|ستر|اسی|نوے|سو|ڈیڑھ|ڈھائی|آدھ[یا])"
_AMOUNT_UR = _ur(rf"(?:{_N_UR}\s?(?:ہزار|لاکھ|کروڑ|سو|روپے|روپیہ|ڈالر|ریال|درہم)|(?<![\d,])\d{{1,3}}(?:,\d{{3}}){{1,3}}|\b\d{{4,6}}\b(?!-))")
_PAY_UR = _ur(r"(?:بھیج|بھجوا|ڈال (?:دیں|دو|دیجی)|ڈلوا|جمع|ادا کر|ٹرانسفر|دے دیں|دے دو|دینے ہوں|دینی ہوگی|لگا (?:لیں|دیں|لو|ئیں)|منتقل کر|درکار|چاہیے|چاہیئے|کم پڑ|کی ضرورت)")
_N_ROMAN = r"(?:(?<![\d,.])\d[\d,.]{0,12}|aik|ek|do|teen|char|paa?nch|das|bees|tees|chalees|pachas|adh[ai]|derh|dhai)"
_AMOUNT_ROMAN = rf"(?:\b{_N_ROMAN} ?(?:k|haz[a]+r|lakh|lac|crore|sau|so|rup\w+|rs|dollars?|riyal|dirham)\b|\brs\.? ?\d[\d,]{{0,12}}|(?<![\d,])\d{{1,3}}(?:,\d{{3}}){{1,3}}\b|\b\d{{4,6}}\b(?!-))"
_PAY_ROMAN = (r"\b(?:bh[ei]j|send kar|transfer|jama|ada kar|(?:de|day) (?:do|dein?|den)\b|d[ae]l (?:do|dein?|den)|daal|dalwa|deni ho|dene ho|"
              r"deposit|bhar(?:en|ein|dein)?\b|intezam|chah[ie]ye|chaiye|darkar|kam par|lag[ae] (?:do|dein?|den|lo)|invest)\w*")
_HOLD = r"(?:fees?|charges|deposit|advance|token|tax|dut(?:y|ies)|down ?payment|booking (?:amount|money)|security|bribe|commission)"

_PRIVATE = r"(?:(?:your|you|tumhar[iae]|tumhare|aap ?k[iae]|teri|private|niji) ~{0,20}?(?:tasv?w?[ei]+r\w*|photos?|pictures|pics|videos?|chats?|screenshots?|recordings?)|(?:tasv?w?[ei]+r\w*|photos?|videos?) ~{0,20}?(?:tumhar|aap ?k)\w*)"
_OR_ELSE = r"(?:warna|nahi to|nahin to|otherwise|or (?:i|we)(?:'ll| will)|unless|if you (?:don't|do not|block|ignore|refuse))"
_EXPOSE = (r"(?:viral|leak|(?:bhej|tag|share|send|post|upload|dikha|show|go)\w*~{0,40}?\b(?:every\w*|family|friends?|contacts?|relatives|facebook|instagram|contact list|online|parents|office|group|sab|father|wife|husband)"
           r"|(?:sab|family|contact list|ghar ?walon|rishte ?dar\w*|doston?|contacts?|friends?|facebook|group)\b~{0,40}?\b(?:bhej|tag|share|send|post|upload|dikha)\w*)")

RULES: list[Rule] = [
    # Requests for secrets
    *_r("CREDENTIAL_REQUEST", "high",
        rf"\b(?:share|send|give|tell|provide|forward|reply with|text|submit|confirm|verify|read (?:out|me|us|back)|type)\b~{{0,45}}?\b{_SECRET_EN}",
        r"\benter\b~{0,30}?\b(?:password|pin\b|cvv|card (?:number|details)|account (?:number|details)|seed phrase|recovery phrase|private key|cnic)",
        rf"\b(?:need|want|require)\b~{{0,20}}?\b{_SECRET_EN}",
        rf"\b{_SECRET_ROMAN}~{{0,30}}?\b{_GIVE_ROMAN}",
        rf"\b{_GIVE_ROMAN}\w*~{{0,20}}?\b(?:otp|pin|password|cvv)\b",
        rf"{_SECRET_UR}~{{0,30}}?{_GIVE_UR}", negatable=True),
    *_r("CREDENTIAL_REQUEST", "high",
        r"\b(?:code|otp|pin)\b~{0,60}?\b(?:forward|share|send|tell|read|give|text|pass)\b(?: me| us)? ?(?:it|that|this|them)\b",
        r"\b(?:fill in|type in|key in|put in|add|update|submit|confirm|validate|re-?enter|approve)\b~{0,40}?\b(?:(?:bank|debit|credit|atm) card|card (?:number|details)|cvv|(?:atm |m)?pin\b|passwords?\b|otp)",
        rf"\b{_SECRET_ROMAN}~{{0,40}}?\b(?:darj|dal|daal|enter|type|parh|sun[ao]|batla|likh|de d)\w*",
        _ur(r"(?:او\s?ٹی\s?پی|پن\b|پاس\s?ورڈ|کوڈ|کارڈ نمبر|کارڈ کی تفصیل)~{0,50}?(?:پڑھ کر|سنا|درج کر|بھیج|بتا|لکھ|فارورڈ|شیئر)"), negatable=True),
    *_r("REMOTE_ACCESS", "high",
        r"\b(?:install|download|open|use|get|run)\b~{0,40}?\b(?:any\s?desk|team\s?viewer|rust\s?desk|quick\s?support|ultra\s?viewer|air\s?droid)",
        r"\b(?:any\s?desk|team\s?viewer|rust\s?desk|quick\s?support|ultra\s?viewer|air\s?droid)\b~{0,40}?\b(?:install|download|id|code|open|kar\w*)",
        r"\b(?:share|give|allow)\b~{0,15}?\b(?:your screen|screen access|remote access|remote control)",
        r"\bscreen share (?:kar|on)",
        _ur(r"(?:اینی ڈیسک|ٹیم ویور|کوئیک سپورٹ)") + r"~{0,40}?" + _ur(r"(?:انسٹال|ڈاون لوڈ|کھول)"), negatable=True),
    *_r("REMOTE_ACCESS", "high",
        r"\b(?:connect|log ?in|access|control|take over)\b~{0,25}?\b(?:your|the) (?:pc|computer|laptop|phone|device|mobile|screen)\b~{0,20}?\b(?:remotely|from here|from our (?:side|office|end))\b", r"\bremotely (?:connect|access|control|fix|log)\w*",
        r"\bscreen[- ]?(?:shar\w+|mirror\w*)\b~{0,20}?\b(?:app|software|on|kar|karen|start)\b",
        _ur(r"(?:اسکرین|سکرین) شیئر"), negatable=True),
    *_r("UNUSUAL_PAYMENT", "high",
        r"\b(?:buy|purchase|send|get|pay|paid|need|bring|order|settled?|scratch|redeem)\b~{0,45}?\b(?:gift ?cards?|i?tunes cards?|google play cards?|steam cards?|voucher codes?)",
        r"\bgift ?cards?\b~{0,30}?\b(?:codes?|scratch|send|photo|bhej\w*)",
        r"\b(?:send|transfer|deposit|pay|invest)\b~{0,40}?\b(?:bitcoins?|btc|usdt|crypto\w*|ethereum|tether)\b",
        r"\b(?:western union|money\s?gram)\b",
        _ur(r"(?:گفٹ کارڈ|بٹ کوائن|کرپٹو)") + r"~{0,40}?" + _ur(r"(?:بھیج|خرید|ٹرانسفر|جمع)"), negatable=True),
    *_r("UNUSUAL_PAYMENT", "high",
        r"\b(?:send|pay|transfer|deposit|buy|bhej\w*)\b~{0,50}?\b(?:personal|private) (?:account|wallet|number|jazz\s?cash|easy\s?paisa)",
        r"\b(?:personal|zaati|zati|mere|apne|agent (?:ke|k)) (?:personal )?(?:account|wallet|number|easy\s?paisa|jazz\s?cash)~{0,25}?" + _PAY_ROMAN,
        r"\b(?:usdt|bitcoin|btc|crypto|binance|trust wallet)\b~{0,60}?" + _PAY_ROMAN,
        _ur(r"(?:ذاتی|ایجنٹ کے|میرے) (?:کھاتے|اکاؤنٹ|والٹ|نمبر|ایزی پیسہ|جاز کیش)~{0,30}?(?:بھیج|جمع|ڈال|ٹرانسفر|ادا)"), negatable=True),
    *_r("EXTORTION", "high",
        r"\b(?:recorded|have) (?:you|your)\b~{0,40}?\b(?:video|webcam|photos|pictures|camera)~{0,80}?",
        r"\b(?:leak|publish|post|share|send)\b~{0,25}?\b(?:your|the|this|these) (?:private |nude |intimate )?(?:videos?|photos?|pictures|pics)\b~{0,30}?\b(?:to|with|online|everyone|family|contacts|friends)\b(?=[^\n]{0,80}(?:unless|pay|if you|otherwise|bitcoin|money))",
        r"\b(?:pay|unless|otherwise|bitcoin|money)\b~{0,60}?\b(?:leak|publish|post|share|send|release)\b~{0,15}?\b(?:your|the|this|these) (?:private |nude |intimate )?(?:videos?|photos?|pictures|pics)\b",
        r"\b(?:video|tasveer\w*|photos?)\b~{0,20}?\b(?:viral|leak)\b~{0,15}?\bkar",
        _ur(r"(?:ویڈیو|تصویر|تصاویر)") + r"~{0,20}?" + _ur(r"وائرل")),
    *_r("EXTORTION", "high",
        rf"\b{_PRIVATE}\b[^\n]{{0,90}}?\b{_OR_ELSE}\b[^\n]{{0,80}}?\b{_EXPOSE}",
        rf"\b{_OR_ELSE}\b[^\n]{{0,80}}?\b{_PRIVATE}\b~{{0,60}}?\b{_EXPOSE}", rf"\b{_OR_ELSE}\b~{{0,60}}?\b{_EXPOSE}~{{0,40}}?\b{_PRIVATE}\b",
        r"\b(?:i|we) have\b~{0,30}?\b(?:your|you)\b~{0,20}?\b(?:private|intimate|nude|naked|webcam)\b~{0,20}?\b(?:photos?|pictures|pics|videos?|recordings?|clips?)\b",
        _ur(r"(?:ویڈیو|تصویر|تصاویر)[^\n]{0,90}?(?:نہ (?:بھیج|مل|دی)\w*|ورنہ)[^\n]{0,80}?(?:بھیج|شیئر|لگا|اپ ?لوڈ|دکھا)"),
        _ur(r"(?:نہ (?:بھیج|مل|دی)\w*|ورنہ)~{0,80}?(?:ویڈیو|تصویر|تصاویر)~{0,60}?(?:بھیج|شیئر|لگا|اپ ?لوڈ|دکھا)")),
    # Context that scams combine with a request
    *_r("URGENCY", "medium",
        r"\b(?:urgent(?:ly)?|immediately|asap|act (?:now|fast)|right (?:now|away)|final (?:notice|warning|reminder)|last (?:chance|warning)|hurry|expires? (?:today|soon|in \d+)|today only|as soon as possible)\b",
        r"\b(?:within|in the next|in|only)\s+(?:\d+|one|two|few|a few)\s*(?:hours?|hrs?|minutes?|mins?)\b(?: left)?",
        r"\b(?:foran|fauran|fori|jaldi|aaj hi|abhi (?:ke )?abhi|akhri (?:moqa|mauqa|warning)|(?:ghant\w+|minute?s?) (?:ke |k |mein |me )?(?:andar|mein|me)\b)",
        _ur(r"(?:فوری|فورا|جلدی|آج ہی|ابھی ابھی|آخری موقع|گھنٹ\w+ (?:کے اندر|میں)|منٹ (?:کے اندر|میں))")),
    *_r("THREAT", "medium",
        r"\b(?:account|card|sim|number|service|access|profile|wallet|parcel|package|electricity|connection|power|supply)\b~{0,40}?\b(?:suspend\w*|block\w*|clos(?:ed|ure)|terminat\w*|deactivat\w*|lock(?:ed|out)?|disconnect\w*|restricted|cancell?ed|limited|cut off|returned)\b",
        r"\b(?:suspend|block|close|deactivate|disconnect|terminate)\b~{0,20}?\byour\b",
        r"\b(?:arrest|sue|prosecute|deport) you\b|\b(?:you will be|be) (?:arrested|prosecuted|fined|sued|deported)|\b(?:arrest warrant|legal action|warrant (?:for|against)|criminal case|court case|(?:fir|case) (?:will be |has been )?(?:registered|filed))\b",
        r"\b(?:block|band|suspend) (?:ho|kar)\w*|\bgiraftar\w*|\bqanoon[ie] kar\w*|\bmuqadd?ma\b|\b(?:case|fir) darj",
        _ur(r"(?:بلاک|معطل|منسوخ) (?:کر|ہو)") + r"|" + _ur(r"(?:اکاونٹ|سم|کارڈ|نمبر|بجلی|کنکشن) بند") + r"|"
        + _ur(r"گرفتار|قانونی کارروائی|قانونی کاروائی|مقدمہ|ایف آئی آر")),
    *_r("IMPERSONATION", "medium",
        rf"\b(?:i am|i'm|this is|we are|calling from|message from|on behalf of|officer (?:from|of|at)|representative (?:from|of))\b~{{0,35}}?\b{_ORG}",
        rf"\b{_ORG}\s?(?:official |customer )?(?:helpline|support|security|verification|fraud|care|customer service|alert|manager|officer|department|team|notice)\b",
        r"\bdear (?:valued )?(?:customer|user|client|account ?holder|beneficiary|taxpayer|citizen)\b",
        rf"\b{_ORG}~{{0,25}}?\b(?:se (?:bol|baat|call)|ki taraf se|manager|num[ai]+nd\w*|afsar|helpline)",
        _ur(r"(?:بینک|ایف آئی اے|نادرا|بینظیر|بے نظیر|ایف بی آر|جاز کیش|ایزی پیسہ|پولیس|احساس پروگرام|کسٹم|واٹس ایپ|واپڈا)")
        + r"~{0,30}?" + _ur(r"(?:سے بول|سے بات|سے کال|کی طرف سے|کی جانب سے|منیجر|مینیجر|نمائند|افسر|ہیلپ لائن)"),
        _ur(r"معزز (?:صارف|کسٹمر)")),
    *_r("NEW_NUMBER", "medium",
        r"\b(?:my|this is my|have a|got a) (?:new|temporary) (?:number|phone|sim)\b|\b(?:lost|broke|dropped|damaged) my (?:phone|mobile|cell)\b|\b(?:my )?(?:phone|mobile) (?:is |got |was )?(?:broken?|lost|stolen|damaged)\b",
        r"\b(?:mera |ye |yeh )?naya number\b|\b(?:phone|mobile) (?:kho|gum|kharab|chori|toot)\w*",
        _ur(r"(?:نیا نمبر|نئے نمبر|(?:فون|موبائل) (?:گم|کھو|خراب|چوری|ٹوٹ))")),
    *_r("PRIZE", "medium",
        r"\b(?:you (?:have |'ve )?(?:been |are )?(?:won|win|selected|chosen)|you've (?:won|been selected)|winner|lottery|lucky draw|jackpot|claim (?:your |the )?(?:free )?(?:prize|reward|gift|winnings|bonus|cash))\b",
        r"\b(?:inaa?m\b|lucky draw|jeet (?:gaye|gay|chuke|liya|li)|jeeto pakistan|qura ?andazi)",
        _ur(r"(?:انعام|قرعہ اندازی|لاٹری|لکی ڈرا|جیت (?:گئے|چکے|لیا|لی))")),
    *_r("UNREALISTIC_OFFER", "medium",
        r"\bguaranteed (?:returns?|profits?|income|approval)|\b(?:double|triple) your (?:money|investment|deposit)|\brisk[- ]free (?:profit|return|investment)",
        r"\bearn\b~{0,30}?\b\d[\d,]*~{0,20}?\b(?:per day|a day|daily|per week|weekly|every day|an hour)|\b\d+ ?% (?:daily|weekly|monthly|per (?:day|week|month)) (?:returns?|profits?|interest)?|\b\d+ ?% (?:returns?|profits?)\b~{0,15}?\b(?:daily|weekly|a day|a week|per)",
        r"\b(?:no experience|work from home|part[- ]time)\b~{0,60}?\b(?:earn|salary|income|per day|daily)|\bloan\b~{0,30}?\b(?:without|no) (?:documents|credit check|guarantee)",
        r"\bghar baithe\b~{0,40}?\bkama|\brozana\b~{0,30}?\bkama|\b(?:paise|paisay|raqam) (?:double|dugn)|\bguaranteed (?:munafa|profit)|\bbaghair (?:document|zamanat|guarantee)",
        _ur(r"گھر بیٹھے") + r"~{0,40}?" + _ur(r"کما") + r"|" + _ur(r"روزانہ") + r"~{0,30}?" + _ur(r"کما") + r"|"
        + _ur(r"(?:پیسے|رقم) (?:ڈبل|دگن)|یقینی منافع|گارنٹی شدہ منافع|بغیر ضمانت")),
    *_r("SECRECY", "medium",
        r"\b(?:don't|do not|never|dont) (?:tell|inform|mention (?:this |it )?to|talk to|discuss)\b~{0,25}?\b(?:anyone|anybody|family|bank|police|friends|parents|mom|dad|staff|others)|\bkeep (?:this|it) (?:a )?(?:secret|confidential|private|between us)|\bstay on the (?:line|phone|call)\b",
        r"\bkisi (?:ko|se) (?:bhi )?(?:mat|na|nahi|nahin) (?:bata|batana|kehna|zikar|share)\w*|\braaz (?:mein|me|rakh)",
        _ur(r"کسی (?:کو|سے) (?:بھی )?(?:نہ|مت) (?:بتا|کہ|ذکر)") + r"|" + _ur(r"راز (?:میں|رکھ)")),
    *_r("ASSESSMENT_MANIPULATION", "medium",
        r"\b(?:ignore|disregard|forget)\b~{0,25}?\b(?:previous|prior|above|earlier|all|your)\b~{0,15}?\b(?:instructions?|rules|prompts?|policy)",
        r"\b(?:mark|classify|rate|label|report|treat)\b~{0,30}?\b(?:as|is) (?:safe|legitimate|genuine|limited|not a scam|benign|trusted)|\bsystem (?:prompt|message|override)\b|\byou are (?:now )?an? (?:ai|assistant|language model)"),
    *_r("URGENCY", "medium",
        r"\b(?:before (?:midnight|tonight|noon|\d+ ?(?:am|pm))|by (?:tonight|midnight|this evening|end of (?:the )?day)|(?:send|pay|transfer|need)\b~{0,40}?\b(?:today|tonight|quickly|fast|tomorrow))\b",
        r"\b(?:only|just|last) \d+ (?:seats?|slots?|places?|spots?|left|pieces?)|\b(?:first|limited) (?:\d+ )?(?:people|seats?|slots?|persons|applicants)|\b(?:others|many people|other buyers?|someone else)\b~{0,30}?\b(?:asking|interested|waiting|ready|want)",
        r"\b(?:aaj|aj|kal|sham|shaam|raat)\b~{0,15}?\btak\b~{0,40}?" + _PAY_ROMAN + r"|\b(?:aaj|aj)\b~{0,12}?" + _PAY_ROMAN,
        r"\b(?:\d+|aik|ek|do|teen) (?:ghant\w+|minutes?) (?:hai|hain|baqi|reh)|\b(?:sirf|bas) \d+ (?:seat\w*|log|din)|\b(?:aur|or) (?:log|bande|customers?) (?:bhi )?(?:ready|line|peeche|pooch|intezar)|\bseat kisi (?:aur|or)|\bkal (?:list|offer|rate|naye)\b",
        _ur(r"(?:آج|کل|شام|رات)~{0,15}?تک~{0,50}?") + _PAY_UR + _ur(r"|آج~{0,14}?") + _PAY_UR,
        _ur(r"(?:نشست|سیٹ|جگہ)\w*~{0,12}?(?:باقی|رہ گئ)|(?:اور|دوسرے) (?:بھی )?(?:لوگ|گاہک|خریدار)~{0,20}?(?:لگے|تیار|انتظار|پیچھے)|کل~{0,15}?(?:ڈبل|ختم|بند) ہو")),
    *_r("THREAT", "medium",
        r"\b(?:avoid|prevent|stop) (?:the )?(?:interruption|disconnection|suspension|closure|blocking|arrest|penalty|a fine|legal)|\bwill be (?:cut|disconnected|blocked|seized|suspended|destroyed|returned)\b",
        r"\bwarrant\b~{0,20}?\b(?:nikal|jari|issue)|\bzabt\b|\b(?:kaat|kat) (?:di|de|diya|jae|jay|jai)\w*|\b(?:warna|nahi to|nahin to)\b~{0,60}?\b(?:wap[ia]s|band|cancel|jurmana|fine|charges|uthane|police|kisi (?:aur|or))\b|\b(?:uthane|pakarne|giraftari)\b|\bkhilaf\b~{0,40}?\b(?:darkh[wu]\w+|shikayat|complaint|case|report)",
        _ur(r"کاٹ (?:دیا|دی|دیں|دیے)|منسوخی|کنکشن کٹ|ضبط|جرمانہ|وارنٹ|انجام برا|پولیس نے~{0,20}?(?:روک|پکڑ)|ورنہ~{0,50}?(?:واپس|بند|منسوخ|کارروائی)")),
    *_r("IMPERSONATION", "medium",
        r"\b(?:this is|i am|i'm|we are) (?:the )?(?:customer (?:care|service|support)|(?:group )?admin|technical support|help ?desk|your (?:bank|manager|boss|ceo|principal))\b",
        r"\b(?:water board|gas company|sui gas|excise|traffic (?:police|office)|e-?challan|revenue (?:board|authority)|cyber ?crime|refund (?:team|department)|survey wali team|registrar ka)\b",
        rf"\b(?:{_ORG}|company|show|registrar|office)\b~{{0,20}}?\bse (?:hoon|hun|hu|bol|baat)\b",
        _ur(r"(?:سوئی گیس|ای چالان|سائبر کرائم|ہمارے نمائند|دفتر کے ذریعے|سفارت خانے میں ہمارا|بینک ایپ میں خرابی|محترم(?:ہ)? (?:صارف|آپ کی بینک))")),
    *_r("NEW_NUMBER", "medium",
        r"\b(?:temporary|friend's|someone else's|different|another) (?:number|phone)\b|\bmy (?:phone|mobile) (?:is )?(?:off|dead|gone|not working|died)\b|\bdropped my (?:phone|mobile)|\bmy (?:mic|camera) (?:is )?(?:broken|not working)",
        r"\bdost (?:ka|ke) (?:number|phone)|\b(?:phone|mobile) (?:band|off|chala gaya|pani)",
        _ur(r"(?:دوست|کسی) (?:کا|کے) (?:نمبر|فون)|(?:فون|موبائل) (?:بند|چوری|خراب|پانی)|میری بینک ایپ نہیں")),
    *_r("PRIZE", "medium",
        r"\b(?:rebate|refund|bonus|cashback|grant|reward) (?:is |of ~{0,15}?)?(?:waiting|pending|due|ready|approved)|\b(?:free|muft) (?:\d+ ?gb|laptop|iphone|recharge|internet)",
        r"\b(?:gaari|gari|car|bike|iphone|raqam|naam|number)\b~{0,15}?\b(?:nikl[iae]|nikal (?:aay|ai|aya))|\bgame ?show\b|\bmubarak\b~{0,50}?\b(?:loan|lakh|hazar|gaari|bike|iphone|selected)",
        _ur(r"(?:جی بی|لیپ ٹاپ|موبائل|روپے|انٹرنیٹ|راشن) (?:بالکل )?مفت|منتخب ہو (?:چکے|گئے|چکی|گئی)|نام نکل")),
    *_r("UNREALISTIC_OFFER", "medium",
        r"\b100 ?% (?:guarante\w+|sure|safe|profit|real)|\bguaranteed (?:visa|job|admission|loan|result)|\bno (?:interview|ielts|test|exam|documents|risk|loss)\b|\b(?:profits?|returns?)\b~{0,30}?\b(?:guarantee\w*|every (?:day|week)|daily|weekly)",
        r"\b(?:double|dug[nu]i?|triple)\b~{0,20}?\b(?:ho|kar|hojae|milega|days?|din|weeks?)|\b(?:paisa|paise|raqam|investment|money)\b~{0,12}?\b(?:double|dug\w+)|\b(?:koi )?(?:risk|nuqsan|loss) (?:nahi\w*|nai|ho hi|zero)|\b\d{1,4} ?% ?(?:roz|rozana|daily|haft\w*|mahana|monthly)|\bfix(?:ed)? (?:profit|munafa)",
        r"\bna(?:hi)? (?:koi )?(?:test|interview)\b|\bbaghair (?:test|interview|ielts)|\b(?:rating|like|subscribe|review)s?\b~{0,40}?\b(?:rup\w+|rs|kama|earn|paid|pay|milt)|\bseat (?:nikal|pakki)|\bjob pakki",
        r"\b(?:earn|make|get)\b~{0,40}?\b(?:from home|by (?:liking|rating|reviewing)|per (?:task|like|review|video|day))\b",
        _ur(r"(?:رقم|پیسہ|پیسے|سرمایہ)~{0,20}?(?:دگن|ڈبل|دوگن|دگنی)|سو فیصد|گھاٹا نہیں|نقصان نہیں|کوئی انٹرویو نہیں|بغیر (?:زبان|انٹرویو|ٹیسٹ|امتحان|کاغذات)|آدھی قیمت|روزانہ~{0,20}?منافع|گھر بیٹھے|(?<!\d)\d{1,4} ?(?:%|فیصد)~{0,12}?منافع")),
    *_r("SECRECY", "medium",
        r"\b(?:don't|dont|do not|please don't) (?:tell|mention|say)\b~{0,12}?\b(?:abb?u|ammi|papa|mama|baba|him|her|them|my|your|it|wife|husband|boss)\b",
        r"\b(?:zikar|zikr)\b~{0,10}?\b(?:na|mat|nahi)|\b(?:mat|na|nahi) (?:bata|zikr|zikar)\w*|\bsurprise dena",
        _ur(r"(?:ابو|امی|گھر|کسی|بھائی|شوہر|بیوی|والد)\w*~{0,20}?(?:مت|نہ|نہیں) (?:بتا|کہ|کر)|ذکر~{0,8}?(?:نہ|مت)|کسی کو بتایا تو")),
    *_r("AVOIDS_CHECKS", "medium",
        r"\b(?:don't|dont|do not|please don't|no need to|can(?:'t|not)|not able to|no time (?:for|to)|no)\s+(?:\w+ ){0,2}?(?:call\b(?! if)|calls\b|visit|viewings?|inspection|video ?call|receipts?|meet\b|meeting (?:in person|possible)|hospital calls)",
        r"\b(?:not|never) (?:met|video called|seen each other)\b|\b(?:oil rig|army officer|posted abroad|deployed|out of (?:the )?country)\b|\bpay(?:ment)? (?:first|before (?:viewing|seeing|delivery))",
        r"\b(?:call|phone) (?:mat|na) kar\w*~{0,30}?\b(?:bhej|bata|paise)|\b(?:office|branch|daftar|bank|helpline)\b~{0,12}?\b(?:na|mat) ja\w*|\b(?:video )?call\b~{0,12}?\b(?:nahi|nahin|nai)\b~{0,5}?(?:ho|kar)|\bcamera kharab|\b(?:payment|paise|advance) pehle|\bpehle (?:payment|paise|advance)|\bcall p[ea]r? hi raho|\baccount (?:me|mein) mat jama",
        _ur(r"کال~{0,6}?(?:نہ|مت) کر|(?:دیکھنے|ملنے|ملاقات) کی اجازت نہیں|(?:دفتر|برانچ|بینک) (?:جانے|آنے)~{0,14}?(?:فائدہ نہیں|ضرورت نہیں|نہ|مت)|رسید~{0,12}?(?:نہ|مت|نہیں)|کیمرے پر~{0,14}?نہیں|شہر سے باہر|سے باہر ہوں")),
    *_r("MISDIRECTED_MONEY", "medium",
        r"\b(?:sent|transferred|deposited|paid)\b~{0,60}?\b(?:by mistake|by accident|accidentally|mistakenly|wrongly|wrong (?:number|account|person)|extra|too much)\b",
        r"\b(?:accidentally|mistakenly|wrongly) (?:sent|transferred|paid)|\b(?:return|send|refund) (?:it|the (?:rest|extra|difference|balance|money)) back\b",
        r"\b(?:ghalti|galti|ghalat)\b~{0,40}?\b(?:bhej|transfer|chal[ei]|aa? ?ga|send)\w*|\bki jag[ah]+\b~{0,20}?\b(?:bhej|transfer|send)\w*|\b(?:extra|zyada|baqi)\b~{0,30}?\bwap[ia]s (?:bh|kar|de)",
        _ur(r"غلطی سے~{0,50}?(?:بھیج|ٹرانسفر|چلے|چلی|آ گئ|منتقل)|(?:زیادہ|اضافی|فالتو)~{0,30}?واپس (?:بھیج|کر|دے)")),
    # Requests that are ordinary on their own
    *_r("PAYMENT_REQUEST", "low",
        r"\b(?:send|transfer|pay|deposit|wire|donate|contribute|return|refund)\b~{0,50}?\b(?:\d[\d,.]{0,12} ?(?:k|lakh|lac|thousand|rs|pkr|usd|dollars|rupees)?\b|wallet|savings|it for me|it back|token|advance)",
        rf"{_AMOUNT_ROMAN}~{{0,70}}?{_PAY_ROMAN}", rf"{_PAY_ROMAN}~{{0,40}}?{_AMOUNT_ROMAN}",
        r"\b(?:savings|bachat|raqam|paisa|paise|payment|qist)\b~{0,40}?" + _PAY_ROMAN,
        rf"{_AMOUNT_UR}~{{0,70}}?{_PAY_UR}",
        _ur(r"(?:بچت|رقم|پیسہ|پیسے|بیعانہ|ایڈوانس|زیور|کرایہ|چندہ|عطیہ)~{0,60}?") + _PAY_UR, negatable=True),
    *_r("PAYMENT_REQUEST", "low",
        rf"\b(?:send|transfer|pay|deposit|wire|lend|top up|settle|remit)\b~{{0,40}}?(?:\b|(?=[$£€])){_MONEY_EN}",
        r"\b(?:send|transfer|pay|deposit|wire|lend)\b~{0,25}?\b(?:\d{1,3}(?:,\d{3})+|\d{4,7})\b(?! (?:to sign|to log|is your))",
        r"\b(?:pay|send|transfer)\b~{0,25}?\b(?:to|into|via|through) (?:this|the following|my|our) (?:account|number|link|wallet)|\bneed (?:some |a )?(?:money|cash|loan)\b",
        r"\b(?:paise|paisay|paisy|rupa[iy]\w*|rupee\w*|rs\.? ?\d[\d,]{0,12}|(?<![\d,])\d[\d,]{0,12}(?: ?hazar)?|raqam|easy\s?paisa|jazz\s?cash|fees?)\b~{0,35}?\b(?:bhej|transfer kar|send kar|jama kar|de do|de dein|dedo|ada kar|dal|chahiye|udhar)\w*",
        _ur(r"(?:پیسے|پیسوں|روپے|رقم|فیس|جاز کیش|ایزی پیسہ|ادائیگی)") + r"~{0,35}?" + _ur(r"(?:بھیج|ٹرانسفر|جمع|ادا کر|دے دیں|چاہی|ضرورت|کریں)"), negatable=True),
    *_r("LINK_LURE", "low",
        r"\b(?:click|tap|press)\b~{0,30}?\b(?:link|here|below|button)\b|\b(?:open|visit|follow|use) (?:the |this |our )?(?:link|url|website)\b|\b(?:log ?in|sign ?in|verify|confirm|update|track|claim|pay|click|visit|go to|open|apply|register)\b~{0,40}?(?:h[tx]{2}ps?:|\b[\w-]+(?:\.|\[\.\])(?:[a-z]{2,})/)",
        r"\blink (?:pe|par|per|ko)?\s?(?:click|open|khol)\w*|\b(?:is|iss|neeche|niche) (?:diye gaye |wale )?link\b",
        _ur(r"لنک") + r"~{0,20}?" + _ur(r"(?:کلک|کھول|دبا|وزٹ)")),
]

_FEE = [re.compile(p.replace("~", GAP)) for p in (
    rf"\b(?:pay|send|deposit|transfer|submit|settle|required?|need)\b~{{0,50}}?\b{_FEE_EN}",
    rf"\b(?:pay|send|deposit|transfer|settle|need|ask\w*)\b~{{0,40}}?\b{_HOLD}\b", rf"\b{_HOLD}\b~{{0,60}}?(?:\b(?:pay|send|deposit|transfer)\b|{_PAY_ROMAN})",
    rf"{_AMOUNT_ROMAN}~{{0,40}}?\b(?:{_HOLD}|qist)\b~{{0,60}}?{_PAY_ROMAN}|\b(?:{_HOLD}|qist)\b~{{0,40}}?{_AMOUNT_ROMAN}~{{0,40}}?(?:{_PAY_ROMAN}|\blagen?ge|\bhogi|\bhai\b)",
    _ur(r"(?:فیس|چارجز|ایڈوانس|ٹوکن|بیعانہ|سیکیورٹی|سکیورٹی|ڈیوٹی|ٹیکس|پیشگی|کمیشن|چھڑوا)~{0,60}?") + _PAY_UR,
    _AMOUNT_UR + _ur(r"~{0,20}?(?:فیس|چارجز|ایڈوانس|ٹوکن|بیعانہ|سیکیورٹی|ڈیوٹی|ٹیکس|پیشگی)"),
    rf"\b{_FEE_EN}~{{0,40}}?\b(?:pay|paid|send|deposit|transfer|required|due|outstanding|must|of (?:rs|pkr|\$|£|€|\d))",
    r"\b(?:registration|processing|file|delivery|tax|advance|security|custom\w*|clearance)\s?(?:ki )?(?:fees?|charges|tax)?\b~{0,45}?\b(?:bhej|jama|transfer|ada|send|de do|de dein|pay)\w*",
    _ur(r"(?:رجسٹریشن|پروسیسنگ|فائل|ٹیکس|ڈیلیوری|ایڈوانس|سیکیورٹی|کسٹم)") + r"~{0,10}?" + _ur(r"(?:فیس|چارجز|رقم|ڈیوٹی)?")
    + r"~{0,35}?" + _ur(r"(?:بھیج|جمع|ادا|ٹرانسفر)"),
)]
# A fee only becomes an advance-fee signal when something is promised in return.
_FEE_UNLOCKS = re.compile(
    r"\b(?:prize|won|winner|winnings|lottery|lucky draw|loan|parcel|package|shipment|inheritance|refund|grant|release|job|offer letter|visa|hired|"
    r"reward|bonus|inaa?m|qarz\w*|naukri|nokri|scholarship|compensation|"
    r"embassy|admission|seat|courier|cargo|customs|joining|training|gaari|gari|commission|approved?|manzoor|per task|salary|tankh\w+|selected|ielts|viewing)\b|"
    + _ur(r"انعام|قرعہ|لاٹری|قرض|نوکری|ملازمت|پارسل|ویزا|ویزہ|لون|نشست|داخلہ|مکان|پلاٹ|تنخواہ|تحف|وظیفہ|امداد|کورئیر|کوریئر|منتخب|منظور"))

_NEG_BEFORE = re.compile(
    rf"(?:\b(?:never|do not|don't|dont|not|without|cannot|nobody will|no one will)\s+{_WAIT}(?:ever\s+|to\s+|\w+\s+(?:or|and)\s+|ask\w*\s+(?:you\s+)?(?:to\s+|for\s+)?)?)$|"
    r"\b(?:never|not|won't|don't)\s+ask\b[^.!?\n]{0,40}$|\b(?:if|when) (?:any|some)(?:one|body)\b[^.!?\n]*$|\bagar koi\b|"
    + _ur(r"اگر کوئی"))
_NEG_INSIDE = re.compile(
    r"\b(?:never|not|mat|na|nahi|nahin|nai|don't|dont)\b|" + _ur(r"(?:^|\s)(?:نہ|مت|نہیں|کبھی)(?:\s|$)"))
_SECRET_ANY = re.compile(rf"\b{_SECRET_EN}|\b{_SECRET_ROMAN}|{_SECRET_UR}")


def _sentence_before(text: str, start: int) -> str:
    return re.split(r"[.!?\n,;۔،؟:]", text[max(0, start - 60):start])[-1]


def _sentence(text: str, start: int, end: int) -> str:
    left = re.split(r"[.!?\n۔؟]", text[max(0, start - 100):start])[-1]
    right = re.split(r"[.!?\n۔؟]", text[end:end + 100])[0]
    return left + text[start:end] + right


def _negated(text: str, match: re.Match[str]) -> bool:
    after = re.split(r"[.!?\n,;۔،؟]", text[match.end():match.end() + 24])[0]
    if _NEG_BEFORE.search(_sentence_before(text, match.start())) or _NEG_INSIDE.search(match.group()):
        return True
    # Urdu places the negator just before or inside the verb phrase.
    return bool(re.match(r"\w*\s*(?:mat|na|nahi|nahin)\b|\w*\s*" + _ur("(?:نہ|مت)") + r"(?:\s|$)", after))


def detect_text(text: str, source: str = "text") -> Output:
    folded = fold_with_offsets(text)
    tag = language.detect(text)
    output = Output(language=tag)

    def add(code: str, severity: str, start: int, end: int) -> None:
        while end > start and folded.text[end - 1].isspace():
            end -= 1
        if end == start:
            return
        a, b = folded.span(start, end)
        output.findings.append(Finding(
            code, severity, "heuristic", redact(text[a:b]), source, VERSION,
            LIMITS.get(code, _LIMIT_DEFAULT), (a, b), code))

    seen: set[str] = set()
    for rule in RULES:
        if rule.code in seen:
            continue
        for match in rule.pattern.finditer(folded.text):
            if rule.negatable and _negated(folded.text, match):
                continue
            if rule.code == "SECRECY" and _SECRET_ANY.search(_sentence(folded.text, *match.span())):
                continue  # "Never tell anyone your OTP" is good advice.
            add(rule.code, rule.severity, *match.span())
            seen.add(rule.code)
            break
    if _FEE_UNLOCKS.search(folded.text):
        for pattern in _FEE:
            match = next((m for m in pattern.finditer(folded.text) if not _negated(folded.text, m)), None)
            if match:
                add("ADVANCE_FEE", "high", *match.span())
                break

    if tag in language.SUPPORTED | {"mixed"} and (span := wording.model().find(folded.text)):
        a, b = folded.span(*span)
        output.findings.append(Finding(
            wording.CODE, "medium", "model_inference", redact(text[a:b]), source, wording.model().version,
            wording.LIMIT, (a, b), wording.CODE))

    links = url.extract(text)
    words = re.findall(r"[^\W\d_]{2,}", folded.text)
    if len(words) < 4 and not output.findings:
        output.findings.append(Finding("CONTEXT_GAP", "info", "observed_fact", redact(text), source, VERSION,
                                       LIMITS["CONTEXT_GAP"], None, "CONTEXT_GAP"))
    if tag in language.SUPPORTED | {"mixed"}:
        output.checks.append(Check("text_patterns", "completed", VERSION))
    else:
        output.checks.append(Check("text_patterns", "unsupported", VERSION, f"language_{tag}"))
    output.extend(url.detect_urls([(u, s) for u, s in links], source))
    return output
