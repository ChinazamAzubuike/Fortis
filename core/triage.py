"""
Alert triage: works out a suggested verdict for a security alert.

How it works:
1. Read the alert and pull out the clues with plain code (no AI).
2. Look up each clue's real MITRE ATT&CK technique (no AI, so none are made up).
3. Weigh the clues with the analyst's rules and suggest a verdict and priority.
4. The AI model only explains the result. It never picks the verdict.
5. A person approves or changes the verdict. Fortis never acts on an account.

The clue strengths and rules are based on my experience on placement (see
evaluation/scoring-rules.md). The code was written with help from Claude
(Anthropic).
"""
import json
import os
import re
from ipaddress import ip_address, ip_network
from typing import Dict, List, Optional

COMPROMISED = "Compromised"
NEEDS_CHECKING = "Needs checking"
FINE = "Fine"
VERDICTS = [COMPROMISED, NEEDS_CHECKING, FINE]
MAX_ALERT_CHARS = 20_000

# ---- Clues -----------------------------------------------------------------
# Decisive   = the attacker is already doing damage, so one is enough
# Strong     = very suspicious, but needs a second clue to be sure
# Medium     = suspicious, with believable harmless explanations
# Weak       = often harmless on its own
# Reassuring = points towards a normal explanation
CLUES = {
    "scam_email": ("Decisive", "Scam email sent from the account",
                   "The account is already being used to trick other people.", "T1534"),
    "hiding_rule": ("Decisive", "Inbox rule that hides money emails",
                    "It could be an attempt to conceal fraudulent transactions.", "T1564.008"),
    "many_accounts": ("Decisive", "Same suspicious activity on several accounts",
                      "Attackers often try a list of stolen passwords on lots of accounts at once.", "T1110"),
    "many_resets": ("Decisive", "Password reset several times recently",
                    "The user may have malware on their device that keeps giving the new password away.", "T1078"),
    "repeat_compromise": ("Strong", "Account was compromised before",
                          "The user may have malware, or went back to an old password.", "T1078"),
    "old_windows": ("Strong", "Very old Windows version",
                    "It is unusual for a user to downgrade, and old versions are usually unpatched.", "T1078"),
    "mass_download": ("Strong", "Mass file download",
                      "Someone may be stealing files.", "T1530"),
    "phishing_or_malware": ("Strong", "Recent phishing click or malware alert",
                            "The user's login details could have been harvested.", "T1566"),
    "app_permission": ("Strong", "Unapproved app was given access",
                       "The app may be able to read the user's data.", "T1528"),
    "external_forwarding": ("Strong", "Inbox rule that sends emails outside",
                            "Someone outside may be reading the user's emails.", "T1114.003"),
    "scam_payment": ("Strong", "Possible scam payment",
                     "The user may have been tricked into paying a scammer.", "T1566"),
    "risky_sharing": ("Strong", "Sensitive details were sent by email",
                      "Email is not a safe way to send card or bank details.", None),
    "two_countries": ("Strong", "Two countries within minutes",
                      "Nobody can travel that fast.", "T1078"),
    "urgent_link_backed": ("Strong", "Email that rushes people to open a link, plus another warning sign",
                           "With something else unusual, this looks more like phishing than a normal reminder.", "T1566"),
    "trip_far_off": ("Strong", "Trip dates are a week or more out",
                     "The trip can't explain where the user signed in from.", "T1078"),
    "urgent_link": ("Medium", "Email that rushes people to open a link",
                    "It could be staff helping people do things on time, but phishing emails do this too.", "T1566"),
    "trip_days_off": ("Medium", "Trip dates don't match",
                      "The user may have travelled a few days early or stayed longer.", "T1078"),
    "two_countries_vpn": ("Medium", "Two countries within minutes, using a VPN",
                          "A VPN could explain this, but it still needs checking.", "T1078"),
    "different_device": ("Medium", "Different device from usual",
                         "It could be a new or borrowed device.", "T1078"),
    "sensitive_app": ("Medium", "Sensitive app",
                      "An attacker could do more damage from here.", None),
    "mfa_many": ("Medium", "MFA failed many times",
                 "The user may be struggling, or someone may be spamming them (MFA fatigue).", "T1621"),
    "old_browser": ("Medium", "Older browser version than usual",
                    "Sometimes a Microsoft service causes this, but it can also be an attacker.", "T1078"),
    "new_country": ("Weak", "New country",
                    "The user could be travelling or using a VPN.", "T1078"),
    "vpn": ("Weak", "VPN",
            "Many people use VPNs, but attackers use them to hide too.", None),
    "mfa_few": ("Weak", "MFA failed at least once",
                "The user may have made a mistake.", None),
    "password_many": ("Weak", "Several wrong passwords, then the right one",
                      "The user may have forgotten their password, or someone guessed it.", "T1110"),
    "unfamiliar_app": ("Weak", "Unfamiliar app",
                       "It may be harmless, but ask the user about it.", None),
    "many_accounts_normal": ("Weak", "Same activity on several accounts",
                             "This is only a big warning sign if the activity itself is suspicious.", None),
    "usual_sign_in": ("Reassuring", "Usual device and location",
                      "Only slightly reassuring, as an attacker could match both.", None),
    "approved_trip": ("Reassuring", "Approved trip",
                      "This explains the new location, but not a new device.", None),
    "confirmed_before": ("Reassuring", "User has confirmed this before",
                         "This explains the location and VPN, but not a new device or anything more serious.", None),
    "approved_leave": ("Reassuring", "Cover during leave",
                       "Forwarding emails to a colleague during leave is normal.", None),
}

# ATT&CK techniques that Fortis's own list doesn't include yet.
# Names checked on attack.mitre.org.
_EXTRA_TECHNIQUES = {
    "T1114.003": "Email Collection: Email Forwarding Rule",
    "T1528": "Steal Application Access Token",
    "T1530": "Data from Cloud Storage",
    "T1534": "Internal Spearphishing",
    "T1564.008": "Hide Artifacts: Email Hiding Rules",
    "T1621": "Multi-Factor Authentication Request Generation",
}


def _load_techniques() -> Dict[str, str]:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frameworks", "mitre_attack.json")
    with open(path, encoding="utf-8") as f:
        names = {item["id"]: item["title"] for item in json.load(f)}
    return {**_EXTRA_TECHNIQUES, **names}


TECHNIQUES = _load_techniques()

_COUNTRIES = """afghanistan albania algeria andorra angola argentina armenia australia austria azerbaijan
bahamas bahrain bangladesh barbados belarus belgium belize benin bhutan bolivia bosnia botswana brazil brunei
bulgaria burundi cambodia cameroon canada chad chile china colombia congo croatia cuba cyprus czechia denmark
ecuador egypt estonia eswatini ethiopia fiji finland france gabon gambia georgia germany ghana greece guatemala
guinea guyana haiti honduras hungary iceland india indonesia iran iraq ireland israel italy jamaica japan jordan
kazakhstan kenya kosovo kuwait kyrgyzstan laos latvia lebanon liberia libya liechtenstein lithuania luxembourg
madagascar malawi malaysia maldives mali malta mauritania mauritius mexico moldova monaco mongolia montenegro
morocco mozambique myanmar namibia nepal netherlands nicaragua niger nigeria norway oman pakistan palestine panama
paraguay peru philippines poland portugal qatar romania russia rwanda senegal serbia singapore slovakia slovenia
somalia spain sudan suriname sweden switzerland syria taiwan tajikistan tanzania thailand togo tunisia turkey
turkmenistan uganda ukraine uruguay uzbekistan venezuela vietnam yemen zambia zimbabwe""".split() + [
    "united kingdom", "united states", "new zealand", "south africa", "south korea", "north korea", "sri lanka",
    "saudi arabia", "united arab emirates", "costa rica", "el salvador", "dominican republic", "czech republic",
    "sierra leone", "burkina faso", "ivory coast", "hong kong", "northern ireland", "papua new guinea",
]
_COUNTRY_ALIASES = {
    "uk": "united kingdom", "u.k.": "united kingdom", "england": "united kingdom", "scotland": "united kingdom",
    "wales": "united kingdom", "great britain": "united kingdom", "northern ireland": "united kingdom",
    "usa": "united states", "u.s.": "united states", "u.s.a.": "united states", "us": "united states",
    "uae": "united arab emirates", "holland": "netherlands", "the netherlands": "netherlands",
    "czech republic": "czechia", "türkiye": "turkey",
}
_COUNTRY_RE = re.compile(
    r"(?<!\w)(" + "|".join(sorted((re.escape(c) for c in {*_COUNTRIES, *_COUNTRY_ALIASES} - {"us"}), key=len, reverse=True))
    + r"|(?-i:US))(?!\w)", re.I)

_NUMBER_WORDS = {"once": 1, "one": 1, "twice": 2, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
                 "seven": 7, "eight": 8, "nine": 9, "ten": 10, "several": 5, "many": 10, "multiple": 5,
                 "repeatedly": 10, "dozens": 24, "hundreds": 200, "thousands": 2000}


# ---- Reading the alert -----------------------------------------------------

def parse_alert(text: str) -> Dict[str, str]:
    """Turn lines like "- MFA: Passed" into {"mfa": "Passed"}."""
    fields: Dict[str, str] = {}
    last = None
    for line in text.splitlines():
        line = re.sub(r"^[\s\-*•]+", "", line).strip()
        match = re.match(r"([A-Za-z][A-Za-z /]{1,24}?)\s*:\s*(.*)$", line)
        if match:
            last = match.group(1).lower()
            fields[last] = (fields[last] + ". " if last in fields else "") + match.group(2).strip()
        elif line and last and not line.startswith("#"):
            fields[last] += " " + line
    return fields


_NEGATION = re.compile(r"\b(no|not|never|without|none|isn't|wasn't|hasn't|haven't|didn't|doesn't|don't|cannot|can't)\b", re.I)


def _said(pattern: str, text: str) -> Optional[re.Match]:
    """Find a phrase, but skip it if the same part of the sentence says "not".

    Stops "IP is not a VPN" from counting as a VPN."""
    for match in re.finditer(pattern, text, re.I | re.S):
        before = re.split(r"[.;,:]|\bbut\b|\bhowever\b|\band\b", text[:match.start()], flags=re.I)[-1]
        if not _NEGATION.search(" ".join(before.split()[-6:])) and not _NEGATION.search(match.group()):
            return match
    return None


def _count(text: str) -> int:
    """First number in the text, written as digits or a word (0 if none)."""
    match = re.search(r"\b(\d[\d,]*|" + "|".join(_NUMBER_WORDS) + r")\b", text, re.I)
    if not match:
        return 0
    word = match.group(1).lower()
    return _NUMBER_WORDS.get(word) or int(word.replace(",", "") or 0)


def _countries(text: str) -> List[str]:
    found = []
    for match in _COUNTRY_RE.finditer(text):
        name = match.group(1).lower()
        name = _COUNTRY_ALIASES.get(name, name)
        if name not in found:
            found.append(name)
    return found


def _device(text: str) -> Dict:
    """Pull the operating system and browser out of a device description."""
    low = text.lower()
    system, version = None, None
    match = re.search(r"windows\s*(server\s*\d{4}|xp|vista|\d+(?:\.\d)?)?", low)
    if match:
        system, version = "windows", (match.group(1) or None)
    else:
        for name, pattern in (("iphone or ipad", r"iphone|ipad|\bios\b"), ("mac", r"mac\s?os|macbook|\bmac\b|imac|os x"),
                              ("android", r"android|samsung|pixel"), ("chromebook", r"chromebook|chrome\s?os"),
                              ("linux", r"linux|ubuntu|debian|fedora|kali")):
            if re.search(pattern, low):
                system = name
                break
    browser = re.search(r"\b(chrome|edge|firefox|safari|opera|brave)\b(?!\s?os)\s*(?:version\s*)?v?(\d+)?", low)
    return {
        "system": system, "version": version,
        "browser": browser.group(1) if browser else None,
        "browser_version": int(browser.group(2)) if browser and browser.group(2) else None,
        "latest": "latest" in low,
    }


_OLD_WINDOWS = {"xp", "vista", "7", "8", "8.1", "server 2003", "server 2008", "server 2012"}
_DOCUMENTATION_IPS = [ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def find_indicators(text: str) -> List[Dict[str, str]]:
    """Pull out the IP addresses, links and email addresses to investigate."""
    found = []
    text = text.replace("[.]", ".").replace("hxxp", "http")

    def add(kind, value, note=""):
        if not any(i["value"] == value for i in found):
            found.append({"type": kind, "value": value, "note": note})

    for value in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)", text):
        try:
            ip = ip_address(value)
        except ValueError:
            continue
        if any(ip in net for net in _DOCUMENTATION_IPS):
            add("IP address", value, "Example address used for testing")
        elif ip.is_private:
            add("IP address", value, "Private address, so it can't be looked up online")
        else:
            add("IP address", value)
    for value in re.findall(r"https?://[^\s<>\"')]+", text, re.I):
        add("Link", value.rstrip(".,"), "Don't open this outside a sandbox")
    for value in re.findall(r"\b[\w.+-]+@[\w-]+\.[\w.-]*\w", text):
        add("Email address", value)
    return found


# ---- Finding the clues -----------------------------------------------------

_PEOPLE = r"(?:students?|staff|users?|accounts?|people|members?|colleagues|employees|mailboxes)"
_SAME = r"(?:same|identical)\s+(?:\w+\s+){0,2}?(?:ip|activity|activities|sign-?ins?|log-?ins?|device|behaviou?r|location|address|alerts?|pattern|vpn|minute|thing)"
_AMOUNT = r"(?:\d[\d,]*\+?|" + "|".join(_NUMBER_WORDS) + ")"


def _many_accounts(text: str) -> bool:
    """Three or more other accounts did the same thing."""
    match = _said(r"\b(?:" + _AMOUNT + r"\s+(?:of\s+)?(?:\w+\s+){0,2}|other\s+(?:\w+\s+)?)" + _PEOPLE + r"\b[^.;]{0,60}\b" + _SAME + r"\b"
                  r"|\b" + _SAME + r"\b[^.;]{0,60}\b(?:on|across|by|for|from|with|against|into|in to)\s+(?:over\s+|more than\s+|at least\s+)?"
                  + _AMOUNT + r"\s+(?:\w+\s+){0,2}" + _PEOPLE + r"\b", text)
    if not match:
        return False
    amount = re.search(r"\b(" + _AMOUNT + r")\s+(?:of\s+)?(?:\w+\s+){0,2}" + _PEOPLE, match.group(), re.I)
    return _count(amount.group(1)) >= 3 if amount else True


def _reset_often(text: str) -> bool:
    """Three or more recent password resets that weren't just forgotten passwords."""
    for sentence in re.split(r"[.;\n]", text):
        if not re.search(r"\bpasswords?\b", sentence, re.I) or re.search(r"\bforg[eo]t|\byears?\b", sentence, re.I):
            continue
        times = re.search(r"\b(?:reset|resets|changed)\b[^,]{0,30}?\b(" + _AMOUNT + r")\s+times\b"
                          r"|\b(" + _AMOUNT + r")\s+(?:\w+\s+){0,2}(?:password\s+)?resets\b|\b(repeatedly)\s+reset\b", sentence, re.I)
        if times and _count(next(g for g in times.groups() if g)) >= 3 and not _NEGATION.search(sentence[:times.start()][-30:]):
            return True
    return False


def _confirmed_before(text: str) -> bool:
    """The user has already explained this activity in an earlier alert."""
    confirmed = _said(r"\b(?:users?|students?|staff(?: member)?|they|he|she)\s+(?:(?:has|had|have|also|already|always|previously|repeatedly)\s+){0,3}"
                      r"(?:confirmed|explained|verified|told us|said)\b[^.;]{0,80}", text)
    earlier = _said(r"\b(?:previous(?:ly)?|before|in the past|past alerts?|earlier alerts?|(?:each|every) (?:occasion|time)|last time|repeatedly|already)\b", text)
    return bool(confirmed and earlier)


def _trip_dates_wrong(text: str) -> Optional[str]:
    """Spot a trip that doesn't line up with the sign-in. A week or more is Strong."""
    trip = r"(?:trip|travel|visit|conference|placement|holiday)"
    for sentence in re.split(r"[.;\n]", text):
        if not re.search(r"\b" + trip + r"\b", sentence, re.I):
            continue
        gap = re.search(r"\b(\d+|an?|few|couple of|" + "|".join(_NUMBER_WORDS) + r")\s+(day|week|month)s?\s+(?:\w+\s+)?"
                        r"(after|before|later|earlier|early|ago|away|from now)\b", sentence, re.I)
        ahead = re.search(r"\b(?:in|another|for)\s+(\d+|an?|few|couple of|" + "|".join(_NUMBER_WORDS) + r")\s+(day|week|month)s?\b", sentence, re.I)
        mismatch = re.search(r"\b(supposed to|not (?:start|begin|due|until)|(?:doesn't|does not|didn't|did not|don't|do not) (?:start|begin|match)|"
                             r"only starts?|starts?|begins?|(?:already )?(?:ended|finished|over)|next (?:week|month|year)|last (?:week|month|year))\b",
                             sentence, re.I)
        if not mismatch:
            continue
        if not gap and not ahead and not re.search(r"\bnot\b|n't\b|supposed to|ended|finished|over\b|next (?:week|month|year)", sentence, re.I):
            continue
        if re.search(r"\bnext (?:month|year)\b|\blast (?:month|year)\b", sentence, re.I):
            return "trip_far_off"
        if gap or ahead:
            number, unit = (gap or ahead).group(1).lower(), (gap or ahead).group(2).lower()
            amount = {"a": 1, "an": 1, "few": 3, "couple of": 2}.get(number) or _count(number)
            days = amount * {"day": 1, "week": 7, "month": 30}[unit]
            return "trip_far_off" if days >= 7 else "trip_days_off" if days else None
        return "trip_days_off"
    return None


def find_clues(text: str) -> List[Dict[str, str]]:
    f = parse_alert(text)
    keys: List[str] = []

    def add(key):
        if key not in keys:
            keys.append(key)

    location = f.get("location", "")
    app = f.get("app", "") or f.get("application", "")
    mfa, password = f.get("mfa", ""), f.get("password", "")
    device_text = f.get("device", "")
    usual_text = f.get("usual device", "")
    usual_match = re.search(
        r"(?:usually|normally|usual(?:ly)?)\s+(?:signs?|signing|logs?|logging)[\s-]*(?:in|on|into)?\s+(?:from\s+)?([^.;]{2,60})", text, re.I)
    usual_place = f.get("usual location", "") or (usual_match.group(1) if usual_match else "")

    # Where the sign-in came from
    trip = _said(r"\b(approved|authorised|authorized|confirmed|booked)\b[^.;]{0,30}\b(trip|travel|visit|conference|placement|holiday)"
                 r"|\b(trip|travel|visit|conference|holiday)\b[^.;]{0,30}\b(approved|authorised|authorized|confirmed)\b", text)
    # "Dublin, UK, then Paris, France": read every country in the location line
    here, home = _countries(location), _countries(usual_place)[:1]
    vpn_field = f.get("vpn", "")
    vpn = bool(_said(r"\b(vpn|tor exit|tor network|anonymous proxy)\b", text)) if not vpn_field else bool(
        re.match(r"\s*(yes|true|on|connected|used|using)\b", vpn_field, re.I))
    new_country = False
    if len(here) > 1:
        add("two_countries_vpn" if vpn else "two_countries")
    if here and home:
        new_country = any(c != home[0] for c in here)
    elif location and usual_place and not here:
        # The country isn't written down, so compare the place names instead
        city = re.split(r"[,(]", location)[0].strip().lower()
        new_country = bool(home) and bool(city) and city not in usual_place.lower() \
            and not re.search(r"\b(no|not|unknown|n/a)\b", location, re.I)
    if re.search(r"never\s+(?:been\s+)?(?:logged|signed)[\s-]*(?:in|on)?(?:to)?\s+from", text, re.I) and here != home[:1]:
        new_country = True
    wrong_dates = _trip_dates_wrong(text)
    if wrong_dates:
        add(wrong_dates)
    if new_country:
        add("approved_trip" if trip and not wrong_dates else "new_country")
    if vpn:
        add("vpn")

    # Which device was used
    now, usual = _device(device_text), _device(usual_text)
    different = False
    if now["system"] == "windows" and now["version"] in _OLD_WINDOWS and usual["version"] != now["version"]:
        add("old_windows")
    if now["system"] and usual["system"]:
        different = now["system"] != usual["system"] or (
            bool(now["version"]) and bool(usual["version"]) and now["version"] != usual["version"])
    if _said(r"\b(new|unknown|unrecognised|unrecognized|unregistered|unfamiliar)\s+(device|laptop|phone|computer)\b", text):
        different = True
    if different:
        add("different_device")
    if now["browser"] and now["browser"] == usual["browser"] and now["browser_version"]:
        if usual["latest"] or (usual["browser_version"] or 0) > now["browser_version"]:
            add("old_browser")
    if re.search(r"\bdowngraded\b[^.;]{0,30}\b(browser|chrome|edge|firefox|version)\b", text, re.I):
        add("old_browser")

    # Password and MFA
    if re.search(r"\bfail", mfa, re.I):
        fails = _count(re.sub(r"\bpassed.*", "", mfa, flags=re.I))
        add("mfa_many" if fails >= 3 else "mfa_few")
    elif re.search(r"\bmfa\s+fatigue\b|\brepeated\s+mfa\b", text, re.I):
        add("mfa_many")
    if re.search(r"\bfail", password, re.I) and re.search(r"\b(correct|then|success|passed)", password, re.I) \
            and _count(password) >= 5:
        add("password_many")

    # What happened on the account
    downloads = _said(r"\b(\d[\d,]*|hundreds|thousands|dozens|many|mass|bulk)\s+(?:of\s+)?(?:\w+\s+){0,2}(?:files?|documents?|folders?|records?)\b"
                      r"[^.;]{0,40}\bdownload|\bdownload(?:ed|s|ing)?\s+(?:over\s+|more than\s+|around\s+|about\s+)?"
                      r"(\d[\d,]*|hundreds|thousands|dozens|many)\s+(?:of\s+)?(?:\w+\s+){0,2}(?:files?|documents?|folders?|records?)"
                      r"|\b(?:mass|bulk)\s+(?:file\s+)?download|\bdownloaded\s+\d+\s*(?:gb|tb)\b", text)
    if downloads and (re.search(r"mass|bulk|\d\s*(gb|tb)", downloads.group(), re.I) or _count(downloads.group()) >= 20):
        add("mass_download")
    phishing = _said(r"\bclick(?:ed|ing|s)?\b[^.;]{0,50}\b(malicious|phishing|suspicious|fake|scam)\b"
                     r"|\b(malicious|phishing|suspicious|fake|scam)\s+(?:url|link|website|page)\b[^.;]{0,40}\bclick"
                     r"|\b(malware|ransomware|trojan|infostealer|keylogger|virus)\b|\bmalicious\s+(software|file|attachment|download)"
                     r"|\binfected\b|\b(entered|submitted|typed|gave)\b[^.;]{0,40}\b(credentials|password|login details)\b", text)
    if phishing:
        add("phishing_or_malware")
    if _said(r"\b(compromised|hacked)\s+(again|before|previously|recently|twice|last)\b|\b(previously|recently|already|repeatedly)\s+(been\s+)?(compromised|hacked)\b"
             r"|\b(second|third|fourth)\s+(time|compromise)\b[^.;]{0,30}\b(compromised|month|week|year)\b|\bprevious\s+compromise\b", text):
        add("repeat_compromise")

    if _reset_often(text):
        add("many_resets")
    if _confirmed_before(text):
        add("confirmed_before")

    # Inbox rules
    if re.search(r"\b(inbox|mailbox|outlook|email|mail|forwarding)\s+(?:\w+\s+)?rule", text, re.I):
        hides = _said(r"\b(deleted?\s+items|deletes?|deleting|junk|archive[sd]?|hid(?:e|es|den|ing)|rss|mark(?:s|ed|ing)?\s+(?:\w+\s+){0,3}as\s+read)\b", text)
        money = re.search(r"\b(invoices?|payments?|bank|payroll|salary|transfers?|refunds?|finance|financial)\b", text, re.I)
        outside = _said(r"\b(external|personal|unfamiliar|unknown|outside|gmail|hotmail|yahoo|proton\w*)\b[^.;]{0,40}\b(address|email|account|mailbox|recipient)", text)
        leave = _said(r"\b(on|during|while)\b[^.;]{0,30}\bleave\b|\bannual leave\b|\bcover(ing)?\s+for\b", text)
        if hides and money:
            add("hiding_rule")
        elif outside and re.search(r"\bforward", text, re.I):
            add("external_forwarding")
        elif leave:
            add("approved_leave")

    # Emails and messages
    sent = _said(r"\b(sent|sends|sending|emailed)\b", text)
    received = re.search(r"\breceived\s+(?:an?\s+|the\s+|\w+\s+){0,3}(email|message|invoice|call|request)\b", text, re.I)
    secrets = r"(card (?:number|details)|cvc|cvv|bank details|account number|sort code|passport|passwords?|phone numbers?|" \
              r"login details|credentials|gift cards?|shipping (?:fee|cost)s?|personal (?:information|details)|national insurance)"
    asks = _said(r"\b(ask(?:s|ed|ing)?|instruct\w*|request\w*|should|must|need(?:s|ed)? to|willing to|urg\w+|tell\w*|told|invit\w+|enter|confirm|update|provide)\b"
                 r"[^.;]{0,90}\b" + secrets, text)
    if sent and not received and asks:
        add("scam_email")
    elif sent and not received and _said(r"\b(phishing|scam|malicious|spam)\s+(emails?|messages?|links?)\b", text) and not phishing:
        add("scam_email")
    elif sent and not received and _said(secrets, text):
        add("risky_sharing")
    if received and re.search(r"\b(paid|payment|transferred|bank account|gift cards?|invoice)\b", text, re.I) and _said(
            r"\b(differs?|different|look-?alike|spoofed|impersonat\w+|misspel\w+|one (?:character|letter)|recently changed|has changed|new bank)\b", text):
        add("scam_payment")

    rushed = _said(r"\b(immediately|urgent(?:ly)?|asap|as soon as possible|right away|straight away|act (?:now|fast)|"
                   r"within (?:the next )?\w+ (?:minutes?|hours?)|before it(?:'s| is) too late|"
                   r"(?:will|to avoid)\b[^.;]{0,40}\b(?:lose|losing|locked|suspended|deleted|expire|missing))\b", text)
    link = _said(r"\b(links?|urls?|qr codes?)\b|https?://", text)
    if (sent or received) and link and rushed:
        add("urgent_link_backed" if decide(_describe(keys))["verdict"] != FINE else "urgent_link")

    # Apps
    grant = _said(r"\b(granted|gave|given|accepted|approved|authorised|authorized|consented|allowed|installed)\b[^.;]{0,90}\b(app|application|add-?in|extension|plugin)\b", text)
    trusted_app = _said(r"\bapproved by (?:the )?(?:university|it|company|organisation)\b", text)
    if grant and not trusted_app and re.search(r"\b(permissions?|access|consent\w*|read|mailbox)\b", text, re.I) and re.search(
            r"\b(unfamiliar|unapproved|unknown|third[\s-]party|suspicious|unverified|not (?:been )?approved)\b", text, re.I):
        add("app_permission")
    elif re.search(r"\b(unfamiliar|unknown|unrecognised|unrecognized)\b", app, re.I):
        add("unfamiliar_app")

    # A sensitive app only matters if something else is unusual. Otherwise every
    # normal sign-in to Office Home would be flagged.
    unusual = [k for k in keys if CLUES[k][0] != "Reassuring"]
    if unusual and re.search(r"\b(azure|entra|office\s*home|admin(?:istrat\w+)?|payroll|hr system|finance system|powershell)\b", app, re.I):
        add("sensitive_app")
    # The town and browser have to match too, not just the country and Windows version
    town, usual_town = (re.split(r"[,(]", place)[0].strip().lower() for place in (location, usual_place))
    same_town = bool(town) and bool(usual_town) and (town in usual_town or usual_town in town)
    same_browser = not (now["browser"] and usual["browser"]) or now["browser"] == usual["browser"]
    if now["system"] and usual["system"] and not different and same_browser and same_town and not new_country and len(here) <= 1:
        add("usual_sign_in")

    # Lots of accounts doing the same normal thing (like a class signing in) is
    # fine, so this is only Decisive if the rest of the alert is already suspicious
    if _many_accounts(text):
        suspicious = decide(_describe(keys))["verdict"] != FINE
        add("many_accounts" if suspicious else "many_accounts_normal")
    return _describe(keys)


def _describe(keys: List[str]) -> List[Dict[str, str]]:
    """Turn clue ids into full clues, strongest first."""
    order = ["Decisive", "Strong", "Medium", "Weak", "Reassuring"]
    clues = []
    for key in sorted(keys, key=lambda k: order.index(CLUES[k][0])):
        strength, name, why, technique = CLUES[key]
        clues.append({
            "id": key, "name": name, "strength": strength, "why": why,
            "attack_id": technique or "", "attack_name": TECHNIQUES[technique] if technique else "",
        })
    return clues


# ---- Weighing the clues ----------------------------------------------------

def decide(clues: List[Dict[str, str]]) -> Dict[str, str]:
    """Apply the scoring rules. Returns the verdict and the rule that decided it."""
    ids = {c["id"] for c in clues}
    count = {s: sum(c["strength"] == s for c in clues) for s in ("Decisive", "Strong", "Medium", "Weak")}
    if "confirmed_before" in ids:
        # The user has already explained these two, so don't count them again
        count["Weak"] -= len(ids & {"new_country", "vpn"})
    odd_sign_in = ids & {"new_country", "different_device", "two_countries", "two_countries_vpn", "old_windows"}

    if count["Decisive"]:
        return {"verdict": COMPROMISED, "rule": "One Decisive clue is enough."}
    if count["Strong"] >= 2:
        return {"verdict": COMPROMISED, "rule": "Two or more Strong clues."}
    if "phishing_or_malware" in ids and odd_sign_in:
        return {"verdict": COMPROMISED, "rule": "An unusual sign-in after a phishing click or malware alert."}
    if count["Strong"] and count["Medium"]:
        return {"verdict": COMPROMISED, "rule": "A Strong clue backed up by a Medium clue."}
    if count["Strong"]:
        return {"verdict": NEEDS_CHECKING, "rule": "One Strong clue with nothing to back it up."}
    if count["Medium"]:
        return {"verdict": NEEDS_CHECKING, "rule": "Medium clues, but nothing Strong."}
    if count["Weak"] >= 2:
        return {"verdict": NEEDS_CHECKING, "rule": "Two or more Weak clues."}
    if count["Weak"]:
        return {"verdict": FINE, "rule": "Only one Weak clue."}
    return {"verdict": FINE, "rule": "No suspicious clues found."}


def priority(verdict: str, clues: List[Dict[str, str]]) -> str:
    """How urgent it is. Separate from the verdict, because an account can be
    safe while the situation is still an emergency (like a scam payment)."""
    ids = {c["id"] for c in clues}
    strengths = {c["strength"] for c in clues}
    if "scam_payment" in ids or (verdict == COMPROMISED and ("Decisive" in strengths or "mass_download" in ids)):
        return "Critical"
    if verdict == COMPROMISED or "Strong" in strengths:
        return "High"
    return "Medium" if verdict == NEEDS_CHECKING else "Low"


def next_steps(verdict: str, clues: List[Dict[str, str]]) -> List[str]:
    ids = {c["id"] for c in clues}
    steps = []
    if "scam_payment" in ids:
        steps += ["Contact the finance department and the bank's fraud team immediately.",
                  "Call the supplier on a phone number you already had, not one from the email."]
    if verdict == COMPROMISED:
        steps += ["Disable the account to log the attacker out.", "Force a password change and reset the password."]
    if "scam_email" in ids:
        steps += ["Delete the email from everyone's inbox.", "Check that nobody fell for it."]
    if "hiding_rule" in ids or "external_forwarding" in ids:
        steps.append("Remove the inbox rule and check which emails it affected.")
    if "mass_download" in ids:
        steps.append("Check which files were downloaded.")
    if "phishing_or_malware" in ids:
        steps += ["Look up the link or file in a sandbox.", "Ask the user if they entered any details, and check the device for malware."]
    if "repeat_compromise" in ids:
        steps.append("Check the device for malware, and make sure the old password isn't being reused.")
    if "many_accounts" in ids:
        steps.append("Secure the other accounts too, and block the IP address if it isn't one the university uses.")
    if "many_resets" in ids:
        steps.append("Check the device for malware before the user picks another password.")
    if ids & {"urgent_link", "urgent_link_backed"}:
        steps += ["Check the link in a sandbox.", "If it is malicious, find out who clicked it."]
    if ids & {"trip_days_off", "trip_far_off"}:
        steps.append("Ask the user when they travelled. Don't suggest the answer.")
    if "app_permission" in ids:
        steps.append("Ask what the app is for, and remove its access if it isn't needed.")
    if "risky_sharing" in ids:
        steps.append("Let the user know that email is not a safe way to send these details.")
    if "mfa_many" in ids:
        steps.append("Check the user's registered MFA methods and ask if they are having trouble.")
    if "different_device" in ids and verdict == NEEDS_CHECKING:
        steps.append("Ask the user which device they are using. Don't suggest the answer.")
    if verdict == COMPROMISED:
        steps.append("Tell the user what was seen, what was done and what they need to do next.")
    elif verdict == NEEDS_CHECKING:
        steps.append("Contact the user to confirm the activity. If they don't reply in time, force a password change.")
    else:
        steps.append("Dismiss the alert if you agree.")
    return steps


def triage(text: str) -> Dict:
    """Run the whole triage. Nothing here uses the AI model."""
    clues = find_clues(text)
    result = decide(clues)
    readable = set(parse_alert(text)) & {
        "user", "location", "device", "mfa", "password", "app", "application", "what happened", "other info", "ip"}
    note = ""
    if not readable:
        # Never call an alert Fine just because we couldn't read it.
        result = {"verdict": NEEDS_CHECKING, "rule": "Fortis couldn't read this alert, so a person needs to."}
        note = "Use one detail per line, like \"MFA: Passed\"."
    elif result["verdict"] == FINE:
        note = "Fortis only knows the clues on its list, so check for anything unusual it could have missed."
    techniques = []
    for clue in clues:
        if clue["attack_id"] and not any(t["id"] == clue["attack_id"] for t in techniques):
            techniques.append({"id": clue["attack_id"], "name": clue["attack_name"]})
    return {
        **result,
        "priority": priority(result["verdict"], clues),
        "clues": clues,
        "techniques": techniques,
        "indicators": find_indicators(text),
        "next_steps": next_steps(result["verdict"], clues),
        "note": note,
    }


# ---- Explaining the result -------------------------------------------------

def plain_explanation(result: Dict) -> str:
    """Explanation written by code. Used if the AI's one isn't safe to show."""
    clues = [c for c in result["clues"] if c["strength"] != "Reassuring"]
    if not clues:
        return f"{result['verdict']}: {result['rule']}"
    return f"{result['verdict']}: {result['rule']} " + " ".join(f"{c['name']}: {c['why']}" for c in clues)


def explanation_messages(result: Dict) -> List[Dict[str, str]]:
    """The AI only sees the clue list, never the alert itself. That way, a
    hidden instruction inside an alert or email can't reach it."""
    clues = "\n".join(f"- {c['name']} ({c['strength']}): {c['why']}" for c in result["clues"]) or "- No suspicious clues were found."
    return [
        {"role": "system", "content": "You explain security decisions to a junior analyst in plain English. "
                                      "The decision is already made. Do not change it or add new facts."},
        {"role": "user", "content": f"Verdict: {result['verdict']}\nReason: {result['rule']}\nClues:\n{clues}\n\n"
                                    "In 2 to 4 short sentences, explain why these clues led to this verdict. "
                                    "Only use the clues above. Do not mention frameworks, codes or next steps."},
    ]


def check_explanation(text: str, result: Dict) -> Optional[str]:
    """Return the AI's explanation if it is safe to show, otherwise None."""
    text = (text or "").strip()
    if not text or len(text) > 1500:
        return None
    if re.search(r"\bT[A]?\d{4}\b|\b(CWE|CVE)-\d+", text):
        return None  # it was told not to give codes, and it often makes them up
    others = [v for v in VERDICTS if v != result["verdict"]]
    if re.search(r"\b(verdict|account|alert)\b[^.]{0,30}\b(is|was|should be)\s+(" + "|".join(others) + r")\b", text, re.I):
        return None  # it disagrees with the verdict
    return text
