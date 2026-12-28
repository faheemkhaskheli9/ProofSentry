"""Coverage-oriented language detection: which rule sets can be trusted on this text."""

import re
import unicodedata

from .normalize import fold

VERSION = "language-1"
SUPPORTED = {"en", "ur", "ur-Latn"}

_EN = set("""the a an is are was be to of and in on for you your we our i my me it this that with from have has will
can please not do if at by as or so been now here account call send click new hello hi dear today get no yes
what when where who how all any need want am they he she him her us but out up just let know see there would could
should money number phone message pay payment thanks thank love meeting tomorrow""".split())
_ROMAN = set("""hai hain ho ka ki ke ko se mein main mai aap ap apka apki apke aapka aapki aapke mera meri mere hum
tum kya kyun nahi nahin na mat kar karo karein karen kare karna raha rahi rahe gaya gayi gaye bhej bhejo bhejein
wala wali wale par per pe aur ya jo woh wo yeh ye is us hoga hogi honge tha thi the abhi jaldi foran paise paisay
liye lye sath saath bhai baji ammi abbu shukriya sahab jee ji koi kisi sab bata batao bataein dein dain lein
inaam naya raqam ghar baithe rozana kamaein mubarak""".split())
_OTHER = set("""el la los las que por para con una su es está como más pero le les des est vous nous pour dans avec
une votre und der die das ist nicht sie mit ein eine für auf ihr o os não uma você com seu yang dan untuk anda ini
dengan akan bir ve bu için sizin il di che non per sono della het een van niet je""".split())
_OTHER_ONLY = _OTHER - _EN - _ROMAN
_UR = set(map(fold, "ہے ہیں کے کی کا میں سے کو آپ اور نے پر یہ وہ کر کریں نہیں ہو گا گی اپنا اپنی اپنے کیا جائے لیے ہم رہا رہی کسی ابھی".split()))


def detect(text: str) -> str:
    """Return a supported tag, 'mixed' (only supported languages), 'unsupported' or 'uncertain'."""
    text = re.sub(r"(?i)\b(?:https?|hxxps?)://\S+", " ", text)
    arabic = latin = other = 0
    for char in text:
        if char.isalpha():
            name = unicodedata.name(char, "")
            arabic += name.startswith("ARABIC")
            latin += name.startswith(("LATIN", "FULLWIDTH LATIN", "MATHEMATICAL"))
            other += not name.startswith(("ARABIC", "LATIN", "FULLWIDTH LATIN", "MATHEMATICAL"))
    letters = arabic + latin + other
    if letters < 3:
        return "uncertain"
    words = re.findall(r"[^\W\d_]+", fold(text))
    # A few foreign letters inside Latin words are obfuscation, not another language.
    if other > 0.3 * letters:
        return "unsupported"
    found = []
    if arabic > 0.15 * letters:
        script = [w for w in words if "\u0600" <= w[0] <= "\u06ff"]
        hits = sum(w in _UR for w in script)
        urdu_letters = any(c in "ٹڈڑںے" for c in text)
        if hits < max(1, 0.1 * len(script)) and not urdu_letters:
            return "unsupported"
        found.append("ur")
    if latin > 0.15 * letters:
        script = [w for w in words if w.isascii()]
        english, roman = sum(w in _EN for w in script), sum(w in _ROMAN - _EN for w in script)
        foreign = sum(w in _OTHER_ONLY for w in script)
        need = max(1, 0.12 * len(script))
        if foreign >= max(2, 0.12 * len(script)) and foreign > max(english, roman):
            return "unsupported"
        if english >= need:
            found.append("en")
        if roman >= max(2 if english else 1, 0.12 * len(script)):
            found.append("ur-Latn")
        if english < need and roman < need and not found:
            return "uncertain" if len(script) < 6 else "unsupported"
    if not found:
        return "uncertain"
    return found[0] if len(found) == 1 else "mixed"
