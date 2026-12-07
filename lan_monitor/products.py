"""Product vocabulary used to derive safe metadata from LAN advertisements."""

import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Hint:
    maker: str
    name: str = ""
    model: str = ""
    kind: str = ""


# Each model group is restricted to a vendor-specific identifier or a known
# variant. Returned names and kinds are constants, even for friendly names.
RULES = (
    ("Amazon", "Fire TV Stick", "ストリーミング端末",
     r"(?:amazon[ -]+)?fire[ -]*tv[ -]*stick(?:[ -]*(?P<model>4k(?:[ -]*max)?|lite))?|(?:アマゾン[ -]*)?ファイ[アヤ]ー?[ -]*tv[ -]*スティック"),
    ("Amazon", "Fire TV", "ストリーミング端末", r"(?:amazon[ -]+)?fire[ -]*tv"),
    ("Amazon", "Fire TV", "ストリーミング端末", r"(?P<model>AFT[A-Z0-9]{1,6})"),
    ("Amazon", "Echo Show", "スマートディスプレイ",
     r"(?:amazon[ -]+)?(?:echo[ -]*show(?:[ -]*(?P<model>5|8|10|11|15|21))?|エコー[ -]*ショー)"),
    ("Amazon", "Echo", "スマートスピーカー", r"(?:amazon[ -]+)?(?:echo(?:[ -]*(?P<model>dot|pop|studio))?|エコー)"),
    ("Amazon", "Fireタブレット", "タブレット",
     r"(?:amazon[ -]+)?(?:fire[ -]*(?P<model>hd[ -]*(?:7|8|10)(?:[ -]*plus)?|max[ -]*11|7)|fire[ -]*(?:tablet|タブレット))"),
    ("Amazon", "Amazon Fire", "", r"amazon[ -]+fire"),
    ("Apple", "iPad", "タブレット", r"ipad(?P<model>\d{1,2},\d{1,2})|ipad(?:[ -]*(?:pro|air|mini))?(?=\d|[^a-z0-9]|$)"),
    ("Apple", "iPhone", "スマートフォン", r"iphone(?P<model>\d{1,2},\d{1,2})|iphone(?=\d|[^a-z0-9]|$)"),
    ("Apple", "Mac", "コンピューター",
     r"(?P<model>mac(?:book(?:air|pro)?|mini|pro|studio)?\d{1,2},\d{1,2}|imac\d{1,2},\d{1,2})"
     r"|macbook(?:[ -]*(?:air|pro))?|imac|mac[ -]+(?:mini|studio|pro)"),
    ("Sony", "SONY BRAVIA", "テレビ",
     r"(?:(?:sony[ -]*)?bravia[ -]*)?(?P<model>(?:kj|kd|xr|xbr|kdl|ke)-\d{2}[a-z][a-z0-9]{2,8})|(?:sony[ -]*)?bravia"),
    ("Sony", "SONY Blu-ray", "Blu-ray機器",
     r"(?:sony[ -]*)?(?:(?:blu[ -]?ray[ -]+)?(?P<model>(?:bdp|ubp|bdz)-[a-z]{0,2}\d{2,5}[a-z]{0,2})|blu[ -]?ray)"),
    ("Raspberry Pi", "Raspberry Pi", "シングルボードコンピューター",
     r"raspberry[ -]*pi[ -]+(?P<model>[1-5][ -]+model[ -]+[ab]\+?)|(?:raspberry[ -]*pi|raspi)(?=\d|[^a-z0-9]|$)"),
    ("BUFFALO", "BUFFALO LT-V200", "メディアプレーヤー", r"(?:buffalo[ -]+)?(?P<model>lt-v200)(?:-[0-9a-f]{6})?"),
    ("BUFFALO", "BUFFALO LinkStation", "NAS", r"(?:buffalo[ -]+)?link[ -]*station(?:[ -]+(?P<model>ls-?[a-z0-9]{3,12}))?"),
    ("BUFFALO", "BUFFALO TeraStation", "NAS", r"(?:buffalo[ -]+)?tera[ -]*station(?:[ -]+(?P<model>ts-?[a-z0-9]{3,12}))?"),
    ("BUFFALO", "BUFFALO ルーター", "ルーター", r"(?:buffalo[ -]+)?(?P<model>(?:wsr|wxr|wtr|whr)-[a-z0-9]{3,14})|buffalo[ -]+router"),
    ("BUFFALO", "BUFFALO アクセスポイント", "アクセスポイント",
     r"(?:buffalo[ -]+)?(?P<model>(?:wapm|waps)-[a-z0-9]{3,14})|buffalo[ -]+(?:access[ -]+point|ap)"),
    ("BUFFALO", "BUFFALO AirStation", "ネットワーク機器", r"(?:buffalo[ -]+)?air[ -]*station"),
    ("BUFFALO", "BUFFALO NAS", "NAS", r"buffalo[ -]+(?:nas|(?P<model>(?:ls|ts)-[a-z0-9]{3,12}))"),
    ("NETGEAR", "ReadyNAS", "NAS", r"(?:netgear[ -]+)?ready[ -]*nas(?:[ -]+(?P<model>rn\d{3,5}[a-z]?))?"),
    ("TP-Link", "Tapoカメラ", "カメラ", r"(?:tp[ -]*link[ -]+)?tapo[ -]+(?:camera|カメラ|(?P<model>c\d{3}[a-z]?))"),
    ("TP-Link", "Tapoスマートプラグ", "スマートプラグ",
     r"(?:tp[ -]*link[ -]+)?tapo[ -]+(?:smart[ -]+plug|スマートプラグ|(?P<model>p\d{3}[a-z]?))"),
    ("SwitchBot", "SwitchBot Hub", "スマートホームハブ",
     r"switch[ -]*bot[ -]+hub(?:[ -]*(?P<model>mini|2|3))?"),
    ("SwitchBot", "SwitchBot Plug Mini", "スマートプラグ", r"switch[ -]*bot[ -]+plug[ -]*mini"),
    ("iRobot", "Roomba", "ロボット掃除機",
     r"(?:i[ -]*robot[ -]+)?roomba(?:[ -]+(?P<model>[ijse]\d{1,2}\+?|\d{3,4}))?"),
    ("Tuya", "Tuyaスマートホーム機器", "スマートホーム機器",
     r"tuya[ -]*(?:smart[ -]*home|smart[ -]*device|スマートホーム機器)"),
)
PRODUCT_RULES = tuple(
    (maker, name, kind,
     re.compile(pattern, re.IGNORECASE | re.ASCII),
     re.compile(r"(?<![a-z0-9])(?:" + pattern + (
         r")(?![a-z])" if name in {"iPad", "iPhone", "Raspberry Pi"} else r")(?![a-z0-9])"
     ), re.IGNORECASE | re.ASCII))
    for maker, name, kind, pattern in RULES
)
PRODUCT_PARENTS = {"Fire TV Stick": "Fire TV", "Fire TV": "Amazon Fire", "Fireタブレット": "Amazon Fire",
                   "Echo Show": "Echo", "BUFFALO ルーター": "BUFFALO AirStation",
                   "BUFFALO アクセスポイント": "BUFFALO AirStation"}
AMAZON_FRIENDLY_PRODUCTS = {"Fire TV Stick", "Echo", "Echo Show", "Fireタブレット"}
# Reject URL, email and key/value-like labels before looking for a token.
UNSAFE_FRIENDLY_NAME = re.compile(r"[@:/\\?#=%<>&]|\b(?:[a-z0-9-]+\.)+[a-z]{2,63}\b", re.I | re.ASCII)
MAKERS = {
    "apple": "Apple", "apple inc": "Apple", "apple inc.": "Apple",
    "sony": "Sony", "sony corporation": "Sony", "sony group corporation": "Sony",
    "amazon": "Amazon", "amazon technologies inc.": "Amazon", "amazon technologies inc": "Amazon",
    "raspberry pi": "Raspberry Pi", "raspberry pi trading ltd": "Raspberry Pi",
    "raspberry pi foundation": "Raspberry Pi", "raspberry pi ltd": "Raspberry Pi",
    "netgear": "NETGEAR", "netgear inc.": "NETGEAR", "netgear inc": "NETGEAR",
    "buffalo": "BUFFALO", "buffalo inc.": "BUFFALO", "buffalo inc": "BUFFALO",
    "buffalo technology": "BUFFALO", "buffalo technology inc.": "BUFFALO",
    "buffalo technology (usa) inc.": "BUFFALO", "melco inc.": "BUFFALO",
    "tp-link": "TP-Link", "tp-link technologies co. ltd.": "TP-Link",
    "tp-link corporation limited": "TP-Link", "switchbot": "SwitchBot", "irobot": "iRobot",
    "irobot corporation": "iRobot", "tuya": "Tuya", "tuya smart": "Tuya",
}


def manufacturer(text):
    return MAKERS.get(text.strip().casefold().replace(",", ""))


def specific_names(names):
    parents = set()
    for name in names:
        while name in PRODUCT_PARENTS:
            name = PRODUCT_PARENTS[name]
            parents.add(name)
    return names - parents


def _model(name, value):
    if name in {"iPad", "iPhone"}:
        return name + value
    if name == "Fire TV Stick":
        variant = {"4k": "4K", "4kmax": "4K Max", "lite": "Lite"}[re.sub(r"[ -]+", "", value).lower()]
        return f"{name} {variant}"
    if name == "Fireタブレット":
        compact = re.sub(r"[ -]+", "", value).lower()
        series, size, plus = re.fullmatch(r"(hd|max)?(\d+)(plus)?", compact).groups()
        return " ".join(part for part in ("Fire", {"hd": "HD", "max": "Max"}.get(series), size, "Plus" if plus else None) if part)
    if name in {"Echo", "Echo Show", "SwitchBot Hub"}:
        return f"{name} {value.title()}"
    if name == "Raspberry Pi":
        return f"{name} {value.replace('-', ' ').title()}"
    if name == "Mac":
        series, revision = re.fullmatch(r"([a-z]+)(\d{1,2},\d{1,2})", value.lower()).groups()
        names = {
            "mac": "Mac", "macbook": "MacBook", "macbookair": "MacBookAir", "macbookpro": "MacBookPro",
            "macmini": "Macmini", "macpro": "MacPro", "macstudio": "MacStudio", "imac": "iMac",
        }
        return names[series] + revision
    return value.upper()


def _normalize_product_text(text):
    if len(text) > 160 or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} and char != "\t" for char in text):
        return ""
    return " ".join(unicodedata.normalize("NFKC", text).split())


def _hint_from_match(maker, name, kind, match):
    value = match.groupdict().get("model")
    return Hint(maker, name, _model(name, value) if value else "", kind)


def product_hints(text, *, exact=False, amazon_context=False):
    normalized = _normalize_product_text(text)
    if not normalized:
        return ()
    if exact:
        # Common factory numbering is not a product variant.
        normalized = re.sub(r" *\(\d{1,3}\)$", "", normalized, flags=re.ASCII)
        if normalized.casefold() == "mac":
            return (Hint("Apple", "Mac", kind="コンピューター"),)
    candidates = []
    for maker, name, kind, full, search in PRODUCT_RULES:
        matches = (full.fullmatch(normalized),) if exact else search.finditer(normalized)
        for match in matches:
            if not match:
                continue
            if name == "Echo" and not amazon_context and not match[0].lower().startswith("amazon"):
                continue
            if name == "SONY Blu-ray" and match[0].lower() in {"blu-ray", "bluray"}:
                continue
            if (name == "Fire TV" and match[0].lower().startswith("aft")
                    and (not amazon_context or match[0] != match[0].upper())):
                continue
            candidates.append(_hint_from_match(maker, name, kind, match))
    return tuple(dict.fromkeys(candidates))


def amazon_friendly_hints(text):
    """Extract only bounded catalog tokens from an Amazon TXT friendly name."""
    normalized = _normalize_product_text(text)
    if not normalized or UNSAFE_FRIENDLY_NAME.search(normalized):
        return ()
    matches = []
    for maker, name, kind, _, search in PRODUCT_RULES:
        if maker != "Amazon" or name not in AMAZON_FRIENDLY_PRODUCTS:
            continue
        for match in search.finditer(normalized):
            start, end = match.span()
            if normalized[start - 1:start] == "_" or normalized[end:end + 1] == "_":
                continue
            matches.append((start, end, _hint_from_match(maker, name, kind, match)))
    # Echo is also a prefix of Echo Show. Count independent mentions only.
    matches.sort(key=lambda item: (item[0], -item[1]))
    result = []
    previous_end = 0
    for start, end, hint in matches:
        if start >= previous_end:
            result.append(hint)
            previous_end = end
    return tuple(dict.fromkeys(result))
