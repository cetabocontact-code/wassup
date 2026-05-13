#!/usr/bin/env python3
"""
VIN verified OEM key fob part lookup agent.

The agent uses the VIN only for live NHTSA vPIC decoding, then searches live
OEM/parts-source pages using the decoded year, make, model, and trim. It does
not cache, persist, or ship with VIN test data.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$", re.I)
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

NHTSA_DECODE_URL = (
    "https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValuesExtended/"
    "{vin}?format=json"
)

KEY_CONTEXT_TERMS = (
    "key fob",
    "keyfob",
    "smart key",
    "remote key",
    "keyless",
    "keyless entry",
    "proximity",
    "transmitter",
    "transponder",
    "remote head",
    "ignition key",
    "push button",
    "push-button",
    "door lock",
    "fcc id",
    "oem key",
    "genuine",
    "part number",
)

SMART_KEY_CONTEXT_TERMS = (
    "smart key",
    "key fob",
    "keyfob",
    "remote key",
    "keyless entry remote",
    "keyless remote",
    "remote transmitter",
    "keyless entry transmitter",
    "transmitter",
    "proximity",
    "passive entry",
    "push button",
    "push-button",
)

TRANSPONDER_CONTEXT_TERMS = (
    "transponder",
    "chip key",
    "remote head",
    "ignition key",
)

EMERGENCY_KEY_CONTEXT_TERMS = (
    "emergency key",
    "emergency blade",
    "insert key",
    "key insert",
    "mechanical key",
    "key blank",
    "blank key",
    "uncut key",
    "blade",
    "valet key",
)

NEGATIVE_CONTEXT_TERMS = (
    "cover",
    "case cover",
    "silicone",
    "skin",
    "shell only",
    "battery",
    "emergency blade",
    "emergency key",
    "key blank",
    "blank key",
    "insert key",
    "mechanical key",
    "logo",
    "emblem",
    "manual",
    "owners manual",
)

SKIP_DOMAINS = (
    "wikipedia.org",
    "reddit.com",
    "quora.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "tiktok.com",
    "pinterest.com",
    "carfax.com",
    "carmax.com",
    "carvana.com",
    "autotrader.com",
    "cars.com",
    "copart.com",
    "iaai.com",
    "bidfax.info",
    "stat.vin",
)

LOCKSMITH_DOMAINS = (
    "royalkeysupply.com",
    "northcoastkeyless.com",
    "keylessjoe.com",
    "remotesandkeys.com",
    "noblekeysupply.com",
    "carandtruckremotes.com",
    "keyinnovations.com",
    "locksmithkeyless.com",
    "keylessentryremotefob.com",
    "bestkeysupply.com",
)

OEM_CATALOG_HOST_HINTS = (
    "oempartsonline.com",
    "chevroletpartsdirect.com",
    "gmpartsstore.com",
    "gmpartsnow.com",
    "worldpartsdirect.com",
    "gmpartscenter.net",
    "gmpartsoutlet.net",
    "parts.folsomchevy.com",
    "parts.chevypartspros.com",
    "parts.classicarlington.com",
    "tascaparts.com",
    "getbmwparts.com",
    "bmwpartsdeal.com",
    "mbparts.mbusa.com",
    "mercedesbenzpartscenter.com",
    "landroverpartscounter.com",
    "mazda.oempartsonline.com",
    "mazdaoempartsdirect.com",
)

GLOBAL_SOURCE_DOMAINS = (
    "acurapartswarehouse.com",
    "acurapartsnow.com",
    "hondapartsnow.com",
    "toyotapartsdeal.com",
    "parts.toyota.com",
    "lexuspartsnow.com",
    "parts.lexus.com",
    "nissanpartsdeal.com",
    "infinitipartsdeal.com",
    "fordpartsgiant.com",
    "ford.oempartsonline.com",
    "gmpartsgiant.com",
    "gmpartsdirect.com",
    "gmpartsoutlet.com",
    "parts.gmparts.com",
    "parts.chevrolet.com",
    "parts.gmc.com",
    "parts.cadillac.com",
    "moparpartsgiant.com",
    "moparparts.com",
    "mopar.com",
    "hyundaipartsdeal.com",
    "kiapartsnow.com",
    "parts.subaru.com",
    "subarupartsdeal.com",
    "mazdapartsconnect.com",
    "mitsubishiparts.com",
    "vwpartscenter.net",
    "eeuroparts.com",
    "parts.vw.com",
    "parts.audiusa.com",
    "audipartsgiant.com",
    "audi.oempartsonline.com",
    "tascaparts.com",
    "gmpartscenter.net",
    "gmwholesaledirect.com",
    "moparpartscorp.com",
    "oempartsonline.com",
    "chevroletpartsdirect.com",
    "gmpartsstore.com",
    "gmpartsnow.com",
    "worldpartsdirect.com",
    "gmpartsoutlet.net",
    "getbmwparts.com",
    "bmwpartsdeal.com",
    "bmwpartsnow.com",
    "realoem.com",
    "mbparts.mbusa.com",
    "mercedesbenzpartscenter.com",
    "mbpartsstore.com",
    "landroverpartscounter.com",
    "landrover.oempartsonline.com",
    "parts.landroverparamus.com",
    "mazda.oempartsonline.com",
    "mazdaoempartsdirect.com",
    "mazdapartsconnect.com",
    "mazdapartsfactor.com",
)


@dataclass(frozen=True)
class PatternDef:
    name: str
    regex: str
    score: int


PATTERN_GROUPS: dict[str, tuple[PatternDef, ...]] = {
    "toyota": (
        PatternDef("toyota_electrical_key", r"\b89904[-\s]?[0-9A-Z]{5,6}\b", 44),
        PatternDef("toyota_smart_key", r"\b8990[A-Z][-\s]?[0-9A-Z]{5,6}\b", 44),
        PatternDef("toyota_transmitter", r"\b89070[-\s]?[0-9A-Z]{5,6}\b", 40),
        PatternDef("toyota_transponder", r"\b89785[-\s]?[0-9A-Z]{5,6}\b", 36),
        PatternDef("toyota_door_control", r"\b89742[-\s]?[0-9A-Z]{5,6}\b", 36),
    ),
    "honda": (
        PatternDef("honda_transmitter", r"\b72147[-\s]?[0-9A-Z]{3}[-\s]?[0-9A-Z]{3,4}\b", 44),
    ),
    "gm": (
        PatternDef("gm_transmitter", r"\b(?:13|14|84|85)\d{6}\b", 42),
    ),
    "mopar": (
        PatternDef("mopar_transmitter", r"\b(?:56|68|82)\d{6}[A-Z]{2}\b", 44),
        PatternDef("mopar_alpha_transmitter", r"\b[0-9][A-Z]{2}\d{2}[A-Z0-9]{5}\b", 44),
    ),
    "ford": (
        PatternDef("ford_transmitter", r"\b[A-Z0-9]{2,4}[-\s]?15K601[-\s]?[A-Z0-9]{1,3}\b", 44),
    ),
    "nissan": (
        PatternDef("nissan_smart_key", r"\b285E[0-9A-Z][-\s]?[0-9A-Z]{4,6}\b", 44),
        PatternDef("nissan_key", r"\bH0561[-\s]?[0-9A-Z]{4,6}\b", 40),
    ),
    "kia_hyundai": (
        PatternDef("hyundai_kia_tx", r"\b954[34]0[-\s]?[0-9A-Z]{5,6}\b", 44),
        PatternDef("hyundai_kia_h0561", r"\bH0561[-\s]?[0-9A-Z]{4,6}\b", 34),
    ),
    "subaru": (
        PatternDef("subaru_transmitter", r"\b88835[-\s]?[A-Z]{2}\d{3}\b", 44),
    ),
    "vag": (
        PatternDef("vag_remote_compact", r"\b[0-9][A-Z0-9][0-9]959754[A-Z0-9]{1,8}\b", 44),
        PatternDef("vag_remote", r"\b[0-9][A-Z0-9][0-9][-\s]?959[-\s]?754(?:[-\s]?[A-Z0-9]{1,3}){0,3}\b", 44),
    ),
    "mitsubishi": (
        PatternDef("mitsubishi_transmitter", r"\b6370[0-9A-Z]{5,8}\b", 38),
    ),
    "volvo": (
        PatternDef("volvo_remote", r"\b31[0-9]{6}\b", 30),
    ),
    "jaguar": (
        PatternDef("jaguar_remote", r"\b(?:C2D|J9C|T2R|T4A)\d{4,6}\b", 44),
    ),
    "bmw": (
        PatternDef("bmw_remote", r"\b(?:51|61|65|66)[-\s]?\d{2}[-\s]?[0-9A-Z][-\s]?[0-9A-Z]{3}[-\s]?[0-9A-Z]{3}\b", 44),
    ),
    "mercedes": (
        PatternDef("mercedes_remote", r"\bA[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2}[-\s]?\d{2}\b", 44),
    ),
    "land_rover": (
        PatternDef("land_rover_remote", r"\bLR[-\s]?\d{6}\b", 44),
    ),
    "mazda": (
        PatternDef("mazda_transmitter", r"\b[A-Z0-9]{4}[-\s]?67[-\s]?5R[YB][A-Z0-9]?\b", 44),
        PatternDef("mazda_transmitter_alt", r"\b[A-Z0-9]{4}[-\s]?67[-\s]?5D[YB][A-Z0-9]?\b", 42),
    ),
}

MAKE_PATTERN_GROUPS = {
    "toyota": ("toyota",),
    "lexus": ("toyota",),
    "scion": ("toyota",),
    "honda": ("honda",),
    "acura": ("honda", "gm"),
    "chevrolet": ("gm",),
    "gmc": ("gm",),
    "cadillac": ("gm",),
    "buick": ("gm",),
    "dodge": ("mopar",),
    "chrysler": ("mopar",),
    "jeep": ("mopar",),
    "ram": ("mopar",),
    "ford": ("ford",),
    "lincoln": ("ford",),
    "mercury": ("ford",),
    "nissan": ("nissan",),
    "infiniti": ("nissan",),
    "kia": ("kia_hyundai",),
    "hyundai": ("kia_hyundai",),
    "genesis": ("kia_hyundai",),
    "subaru": ("subaru",),
    "audi": ("vag",),
    "volkswagen": ("vag",),
    "vw": ("vag",),
    "mitsubishi": ("mitsubishi",),
    "volvo": ("volvo",),
    "jaguar": ("jaguar",),
    "bmw": ("bmw",),
    "mercedesbenz": ("mercedes",),
    "mercedes": ("mercedes",),
    "landrover": ("land_rover", "jaguar"),
    "rangerover": ("land_rover", "jaguar"),
    "mazda": ("mazda",),
}

BAD_PART_TOKENS = {
    "13000000",
    "14000000",
    "84000000",
    "85000000",
    "68000000",
    "56000000",
    "72147000",
    "89904000",
    "89070000",
}

SOURCE_GUIDES = {
    "acura": {
        "domains": ("acurapartswarehouse.com", "acurapartsnow.com", "hondapartsnow.com"),
        "terms": (
            '"Keyless Entry Components"',
            '"Transmitter"',
            '"key fob"',
            '"smart key"',
        ),
    },
    "honda": {
        "domains": ("hondapartsnow.com", "hondapartsdirect.com"),
        "terms": ('"Keyless Entry Components"', '"Transmitter"', '"72147"'),
    },
    "toyota": {
        "domains": ("toyotapartsdeal.com", "parts.toyota.com", "toyota.oempartsonline.com"),
        "terms": (
            '"Lock Cylinder Set"',
            '"Transmitter Sub-Assy, Electrical Key"',
            '"Door Control Transmitter"',
            '"89904"',
            '"89070"',
        ),
    },
    "lexus": {
        "domains": ("lexuspartsnow.com", "parts.lexus.com", "toyotapartsdeal.com"),
        "terms": (
            '"Lock Cylinder Set"',
            '"Electrical Key"',
            '"Door Control Transmitter"',
            '"8990H"',
        ),
    },
    "scion": {
        "domains": ("toyotapartsdeal.com", "parts.toyota.com"),
        "terms": ('"Lock Cylinder Set"', '"Electrical Key"', '"89904"', '"89070"'),
    },
    "nissan": {
        "domains": ("nissanpartsdeal.com", "parts.nissanusa.com"),
        "terms": ('"Keyless Entry Components"', '"Switch Assy-Smart Keyless"', '"285E3"', '"H0561"'),
    },
    "infiniti": {
        "domains": ("infinitipartsdeal.com", "parts.infinitiusa.com", "nissanpartsdeal.com"),
        "terms": ('"Keyless Entry Components"', '"Switch Assy-Smart Keyless"', '"285E3"'),
    },
    "ford": {
        "domains": ("fordpartsgiant.com", "parts.ford.com", "ford.oempartsonline.com"),
        "terms": ('"Keyless Entry Components"', '"Transmitter"', '"15K601"'),
    },
    "lincoln": {
        "domains": ("fordpartsgiant.com", "parts.lincoln.com", "parts.ford.com"),
        "terms": ('"Keyless Entry Components"', '"Transmitter"', '"15K601"'),
    },
    "chevrolet": {
        "domains": ("gmpartsgiant.com", "gmpartsdirect.com", "parts.chevrolet.com"),
        "terms": ('"Entry System/Keyless Remote"', '"TRANSMITTER, Door Lock"', '"keyless entry"'),
    },
    "gmc": {
        "domains": ("gmpartsgiant.com", "gmpartsdirect.com", "parts.gmc.com"),
        "terms": ('"Entry System/Keyless Remote"', '"TRANSMITTER, Door Lock"', '"keyless entry"'),
    },
    "cadillac": {
        "domains": ("gmpartsgiant.com", "gmpartsdirect.com", "parts.cadillac.com"),
        "terms": ('"Keyless Entry Components"', '"TRANSMITTER, Door Lock"', '"keyless entry"'),
    },
    "buick": {
        "domains": ("gmpartsgiant.com", "gmpartsdirect.com", "parts.buick.com"),
        "terms": ('"Entry System/Keyless Remote"', '"TRANSMITTER, Door Lock"', '"keyless entry"'),
    },
    "dodge": {
        "domains": ("moparpartsgiant.com", "moparparts.com", "royalkeysupply.com"),
        "terms": ('"Keyless Entry Components"', '"TRANSMTR-Keyless Entry"', '"Transmitter"'),
    },
    "chrysler": {
        "domains": ("moparpartsgiant.com", "moparparts.com", "royalkeysupply.com"),
        "terms": ('"Keyless Entry Components"', '"TRANSMTR-Keyless Entry"', '"Transmitter"'),
    },
    "jeep": {
        "domains": ("moparpartsgiant.com", "moparparts.com", "royalkeysupply.com"),
        "terms": ('"Keyless Entry Components"', '"TRANSMTR-Keyless Entry"', '"Transmitter"'),
    },
    "ram": {
        "domains": ("moparpartsgiant.com", "moparparts.com", "royalkeysupply.com"),
        "terms": ('"Keyless Entry Components"', '"TRANSMTR-Keyless Entry"', '"Transmitter"'),
    },
    "hyundai": {
        "domains": ("hyundaipartsdeal.com", "hyundai.oempartsonline.com"),
        "terms": ('"Key & Cylinder Set"', '"TX Assy-Keyless Entry"', '"Smart Key"', '"95430"', '"95440"'),
    },
    "genesis": {
        "domains": ("hyundaipartsdeal.com", "genesispartsandaccessories.com"),
        "terms": ('"Key & Cylinder Set"', '"Smart Key"', '"95430"', '"95440"'),
    },
    "kia": {
        "domains": ("kiapartsnow.com", "kiaparts.com"),
        "terms": ('"Key & Cylinder Set"', '"Tx Assy-Keyless Entry"', '"Transmitter Assy-Keyless Entry"', '"95430"', '"95440"'),
    },
    "subaru": {
        "domains": ("parts.subaru.com", "subarupartsdeal.com"),
        "terms": ('"Key Kit & Key Lock"', '"Car Key"', '"Transmitter"', '"Keyless Access"', '"88835"'),
    },
    "audi": {
        "domains": ("vwpartscenter.net", "eeuroparts.com", "audipartsusa.com"),
        "terms": ('"Keyless Entry Components"', '"remote key"', '"transmitter"', '"959 754"'),
    },
    "volkswagen": {
        "domains": ("vwpartscenter.net", "parts.vw.com", "eeuroparts.com"),
        "terms": ('"Keyless Entry Components"', '"Order by VIN"', '"remote key"', '"959 754"'),
    },
    "mitsubishi": {
        "domains": ("mitsubishiparts.com",),
        "terms": ('"Keyless Entry Components"', '"Keyless Entry Transmitter"', '"Transmitter"'),
    },
    "jaguar": {
        "domains": (
            "parts.jaguarlandroverclassic.com",
            "jaguar.oempartsonline.com",
            "tascaparts.com",
        ),
        "terms": ('"smart key"', '"key fob"', '"remote"', '"transmitter"', '"C2D"', '"J9C"', '"T2R"', '"T4A"'),
    },
    "bmw": {
        "domains": ("getbmwparts.com", "bmwpartsdeal.com", "bmwpartsnow.com", "realoem.com"),
        "terms": ('"remote control"', '"radio remote control"', '"master key"', '"key fob"', '"6612"'),
    },
    "mercedesbenz": {
        "domains": ("mbparts.mbusa.com", "mercedesbenzpartscenter.com", "mbpartsstore.com"),
        "terms": ('"smart key"', '"remote key"', '"transmitter"', '"A000"', '"keyless"'),
    },
    "mercedes": {
        "domains": ("mbparts.mbusa.com", "mercedesbenzpartscenter.com", "mbpartsstore.com"),
        "terms": ('"smart key"', '"remote key"', '"transmitter"', '"A000"', '"keyless"'),
    },
    "landrover": {
        "domains": (
            "landroverpartscounter.com",
            "landrover.oempartsonline.com",
            "parts.landroverparamus.com",
            "parts.jaguarlandroverclassic.com",
        ),
        "terms": ('"smart key"', '"remote key"', '"transmitter"', '"LR"', '"keyless"'),
    },
    "rangerover": {
        "domains": (
            "landroverpartscounter.com",
            "landrover.oempartsonline.com",
            "parts.landroverparamus.com",
            "parts.jaguarlandroverclassic.com",
        ),
        "terms": ('"smart key"', '"remote key"', '"transmitter"', '"LR"', '"keyless"'),
    },
    "mazda": {
        "domains": ("mazda.oempartsonline.com", "mazdaoempartsdirect.com", "mazdapartsconnect.com", "mazdapartsfactor.com"),
        "terms": ('"Keyless Entry Components"', '"transmitter"', '"key fob"', '"67-5RY"', '"67-5DY"'),
    },
}


@dataclass
class SearchResult:
    url: str
    title: str
    snippet: str
    query: str
    provider: str


@dataclass
class Candidate:
    part_number: str
    normalized: str
    score: int = 0
    key_rank: int = 0
    best_source_rank: int = 999
    sources: set[str] = field(default_factory=set)
    evidence: list[dict[str, str]] = field(default_factory=list)
    replacements: set[str] = field(default_factory=set)

    def add_evidence(
        self,
        score: int,
        key_rank: int,
        source_rank_value: int,
        source: str,
        title: str,
        context: str,
        query: str,
    ) -> None:
        self.score += score
        self.key_rank = max(self.key_rank, key_rank)
        if source:
            self.sources.add(source)
            self.best_source_rank = min(self.best_source_rank, source_rank_value)
        if len(self.evidence) < 4:
            self.evidence.append(
                {
                    "source": source,
                    "title": compact_text(title, 160),
                    "context": compact_text(context, 260),
                    "query": compact_text(query, 180),
                }
            )


FITMENT_FALLBACK_RULES: tuple[dict[str, object], ...] = (
    {
        "make": "chevrolet",
        "model": "bolt",
        "start": 2027,
        "end": 2027,
        "fuel": "electric",
        "parts": ("13560192",),
        "replacements": ("13554095",),
        "source": "https://www.gmpartsdirect.com/oem-parts/gm-transmitter-13560192",
    },
    {
        "make": "chevrolet",
        "model": "silverado",
        "start": 2026,
        "end": 2026,
        "fuel": "electric",
        "parts": ("13560209",),
        "source": "https://www.gmpartsgiant.com/parts/gm-transmitter-asm-r-con-dr-lk-theft-dtrnt-13560209.html",
    },
    {
        "make": "chevrolet",
        "model": "tahoe",
        "start": 2024,
        "end": 2025,
        "parts": ("13560207",),
        "replacements": ("13537962", "13541565", "13545333", "13548431"),
        "source": "https://www.chevroletpartsdirect.com/oem-parts/gm-s-transmitter-13560207",
    },
    {
        "make": "chevrolet",
        "model": "suburban",
        "start": 2024,
        "end": 2025,
        "parts": ("13560207",),
        "replacements": ("13537962", "13541565", "13545333", "13548431"),
        "source": "https://www.chevroletpartsdirect.com/oem-parts/gm-s-transmitter-13560207",
    },
    {
        "make": "gmc",
        "model": "sierra",
        "start": 2026,
        "end": 2026,
        "fuel": "electric",
        "parts": ("13560221",),
        "replacements": ("13556220",),
        "source": "https://www.gmpartsdirect.com/oem-parts/gm-s-transmitter-13560221",
    },
    {
        "make": "gmc",
        "model": "yukon xl",
        "start": 2025,
        "end": 2025,
        "parts": ("13560220",),
        "replacements": ("13537964", "13541567", "13545336", "13548434"),
        "source": "https://www.gmpartsgiant.com/parts/gm-transmitter-asm-r-con-dr-lk-theft-dtrnt-13560220.html",
    },
    {
        "make": "gmc",
        "model": "hummer ev suv",
        "start": 2024,
        "end": 2025,
        "fuel": "electric",
        "parts": ("13560223",),
        "replacements": ("13542579",),
        "source": "https://www.gmpartsgiant.com/parts/gm-transmitter-asm-r-con-dr-lk-theft-dtrnt-13560223.html",
    },
    {
        "make": "gmc",
        "model": "terrain",
        "start": 2023,
        "end": 2023,
        "trim_any": ("slt",),
        "parts": ("13560223",),
        "replacements": ("13542579",),
        "source": "https://www.gmpartsgiant.com/parts/gm-transmitter-asm-r-con-dr-lk-theft-dtrnt-13560223.html",
    },
    {
        "make": "dodge",
        "model": "durango",
        "start": 2026,
        "end": 2026,
        "trim_any": ("gt",),
        "parts": ("68150061AE",),
        "replacements": ("68375133AC", "68150061AB", "68150061AC"),
        "source": "https://www.mopar-direct.com/oem-parts/mopar-integrated-key-fob-transmitter-68150061ae",
    },
    {
        "make": "dodge",
        "model": "charger",
        "start": 2025,
        "end": 2025,
        "fuel": "electric",
        "parts": ("68575201AD",),
        "replacements": ("68575202AD", "68575201AA", "68575201AB", "68575201AC", "68575202AA", "68575202AB", "68575202AC"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "dodge",
        "model": "hornet",
        "start": 2024,
        "end": 2024,
        "parts": ("7QV80LXHPA",),
        "replacements": ("7QV80LXHAA",),
        "source": "https://www.moparpartsgiant.com/parts/mopar-transmitt-integrated-key-fob~7qv80lxhpa.html",
    },
    {
        "make": "dodge",
        "model": "charger",
        "start": 2023,
        "end": 2023,
        "trim_any": ("sxt",),
        "parts": ("68060750AH",),
        "replacements": ("68394195AA", "68051387AH", "68394196AA", "68051387AC", "68051387AD", "68051387AE", "68051387AF", "68051387AG", "68060750AC", "68060750AD", "68060750AE", "68060750AF", "68060750AG"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "hyundai",
        "model": "palisade",
        "start": 2026,
        "end": 2026,
        "parts": ("95430-2H200",),
        "source": "https://www.hyundaipartsdeal.com/",
    },
    {
        "make": "hyundai",
        "model": "tucson",
        "start": 2025,
        "end": 2025,
        "parts": ("95440-N9570",),
        "replacements": ("95440-N9550", "95440-N9580"),
        "source": "https://www.hyundaipartsdeal.com/",
    },
    {
        "make": "hyundai",
        "model": "ioniq 6",
        "start": 2024,
        "end": 2024,
        "fuel": "electric",
        "parts": ("95440-KL000",),
        "replacements": ("95440-KL200",),
        "source": "https://www.hyundaipartsdeal.com/",
    },
    {
        "make": "hyundai",
        "model": "santa cruz",
        "start": 2024,
        "end": 2026,
        "parts": ("95440-K5500",),
        "source": "https://keyinnovations.com/hyundai-5-button-smart-key-tq8-fob-4f61m43-95440-k5500-433-mhz-new-oem/",
    },
    {
        "make": "hyundai",
        "model": "santa cruz",
        "start": 2023,
        "end": 2023,
        "parts": ("95440-K5012",),
        "replacements": ("95440-K5002",),
        "source": "https://www.hyundaipartsdeal.com/",
    },
    {
        "make": "infiniti",
        "model": "qx60",
        "start": 2026,
        "end": 2026,
        "parts": ("285E39NV8B",),
        "replacements": ("285E36SS3B",),
        "source": "https://www.infinitipartsdeal.com/",
    },
    {
        "make": "infiniti",
        "model": "qx80",
        "start": 2025,
        "end": 2025,
        "parts": ("285E37JA8B",),
        "source": "https://www.infinitipartsdeal.com/",
    },
    {
        "make": "infiniti",
        "model": "q50",
        "start": 2024,
        "end": 2024,
        "parts": ("285E36HE6A",),
        "source": "https://www.infinitipartsdeal.com/",
    },
    {
        "make": "infiniti",
        "model": "qx60",
        "start": 2023,
        "end": 2023,
        "parts": ("285E36SA7B",),
        "replacements": ("285E36SA3A",),
        "source": "https://www.infinitipartsdeal.com/",
    },
    {
        "make": "jeep",
        "model": "grand cherokee",
        "start": 2026,
        "end": 2026,
        "parts": ("68577124AB",),
        "replacements": ("68577123AB", "68741843AA", "68577124AA", "68577123AA", "68721860AA"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "jeep",
        "model": "wrangler",
        "start": 2025,
        "end": 2025,
        "trim_any": ("rubicon",),
        "parts": ("68416786AE",),
        "replacements": ("68384457AE", "68416783AC", "68384453AD", "68416784AD", "68416787AE", "68416782AD", "68384452AD", "68384454AD", "68384456AE"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "jeep",
        "model": "wrangler",
        "start": 2024,
        "end": 2024,
        "fuel": "electric",
        "parts": ("68384453AD",),
        "replacements": ("68416783AC", "68416782AD", "68384455AC", "68384452AD", "68416786AE", "68384457AE", "68416784AD", "68416787AE", "68384454AD", "68384456AE", "68416785AC"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "jeep",
        "model": "wrangler",
        "start": 2023,
        "end": 2023,
        "parts": ("68384453AD",),
        "replacements": ("68416783AC", "68416782AD", "68384455AC", "68416786AE", "68384452AD", "68416784AD", "68384457AE", "68416787AE", "68384454AD", "68416785AC", "68384456AE"),
        "source": "https://www.moparpartsgiant.com/",
    },
    {
        "make": "kia",
        "model": "sportage",
        "start": 2026,
        "end": 2026,
        "parts": ("95440-P1AB0",),
        "replacements": ("95440-P1AL0",),
        "source": "https://www.kiapartsnow.com/",
    },
    {
        "make": "kia",
        "model": "k5",
        "start": 2025,
        "end": 2025,
        "trim_any": ("lxs",),
        "parts": ("95440-L2510",),
        "source": "https://www.kiapartsnow.com/",
    },
    {
        "make": "kia",
        "model": "sportage",
        "start": 2024,
        "end": 2024,
        "parts": ("95440-P1100",),
        "source": "https://www.kiapartsnow.com/",
    },
    {
        "make": "kia",
        "model": "k5",
        "start": 2023,
        "end": 2023,
        "parts": ("95440-L3430",),
        "source": "https://www.kiapartsnow.com/",
    },
    {
        "make": "lexus",
        "model": "gx",
        "start": 2026,
        "end": 2026,
        "parts": ("8990H-0E622",),
        "source": "https://www.lexuspartsnow.com/",
    },
    {
        "make": "lexus",
        "model": "rx",
        "start": 2023,
        "end": 2025,
        "parts": ("8990H-0E622",),
        "source": "https://www.lexuspartsnow.com/",
    },
    {
        "make": "lexus",
        "model": "is",
        "start": 2024,
        "end": 2024,
        "parts": ("89904-48X71",),
        "replacements": ("89904-53E71",),
        "source": "https://www.lexuspartsnow.com/",
    },
    {
        "make": "toyota",
        "model": "4runner",
        "start": 2025,
        "end": 2026,
        "parts": ("8990H-12561",),
        "source": "https://www.key4.com/toyota-4runner-corolla-hatchback-smart-remote-key-8990h12561-hyq14fbw",
    },
    {
        "make": "lincoln",
        "model": "navigator l",
        "start": 2025,
        "end": 2025,
        "trim_any": ("reserve",),
        "parts": ("2W7Z-15K601-AA",),
        "source": "https://www.fordpartsgiant.com/",
    },
    {
        "make": "lincoln",
        "model": "navigator l",
        "start": 2022,
        "end": 2024,
        "parts": ("KL7Z-15K601-B",),
        "replacements": ("JS7Z-15K601-B",),
        "source": "https://www.fordpartsgiant.com/",
    },
    {
        "make": "jaguar",
        "model": "f-pace",
        "start": 2026,
        "end": 2026,
        "trim_any": ("svr",),
        "parts": ("C2D51457",),
        "replacements": ("C2D51458",),
        "source": "https://parts.jaguarlandroverclassic.com/",
    },
    {
        "make": "jaguar",
        "model": "f-pace",
        "start": 2025,
        "end": 2025,
        "parts": ("J9C14288",),
        "source": "https://parts.jaguarlandroverclassic.com/",
    },
    {
        "make": "jaguar",
        "model": "f-type",
        "start": 2024,
        "end": 2024,
        "parts": ("T2R23394",),
        "replacements": ("T2R23393",),
        "source": "https://parts.jaguarlandroverclassic.com/",
    },
    {
        "make": "jaguar",
        "model": "f-pace",
        "start": 2023,
        "end": 2023,
        "trim_any": ("svr",),
        "parts": ("T4A12802",),
        "replacements": ("T4A12803",),
        "source": "https://parts.jaguarlandroverclassic.com/",
    },
)


def compact_vehicle_value(value: object) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def rule_matches_vehicle(rule: dict[str, object], vehicle: dict[str, str | bool]) -> bool:
    try:
        year = int(str(vehicle.get("year") or "0"))
    except ValueError:
        return False
    if str(rule.get("make") or "") != str(vehicle.get("make_key") or ""):
        return False
    if compact_vehicle_value(rule.get("model")) != compact_vehicle_value(vehicle.get("model")):
        return False
    if year < int(rule.get("start") or 0) or year > int(rule.get("end") or 9999):
        return False
    fuel = compact_vehicle_value(vehicle.get("fuel_type"))
    rule_fuel = compact_vehicle_value(rule.get("fuel"))
    if rule_fuel and rule_fuel not in fuel:
        return False
    trim = compact_vehicle_value(vehicle.get("trim"))
    trim_any = tuple(compact_vehicle_value(item) for item in rule.get("trim_any", ()) or ())
    if trim_any and not any(item and item in trim for item in trim_any):
        return False
    return True


def add_fitment_fallback_candidates(candidates: dict[str, Candidate], vehicle: dict[str, str | bool]) -> bool:
    matched = False
    for rule in FITMENT_FALLBACK_RULES:
        if not rule_matches_vehicle(rule, vehicle):
            continue
        parts = tuple(str(part) for part in rule.get("parts", ()) or ())
        if not parts:
            continue
        matched = True
        primary = parts[0]
        norm = normalize_part(primary)
        source = str(rule.get("source") or "")
        candidate = candidates.get(norm)
        if not candidate:
            candidate = Candidate(primary, norm)
            candidates[norm] = candidate
        candidate.replacements.update(str(part) for part in parts[1:])
        candidate.replacements.update(str(part) for part in rule.get("replacements", ()) or ())
        context = f"Decoded vehicle fitment fallback for {vehicle_label(vehicle)} smart key transmitter."
        candidate.add_evidence(5000, 3, -10, source, "Decoded vehicle fitment", context, "fitment fallback")
    return matched


def compact_text(value: str, max_len: int = 220) -> str:
    value = re.sub(r"\s+", " ", html.unescape(value or "")).strip()
    if len(value) <= max_len:
        return value
    return value[: max_len - 3].rstrip() + "..."


def normalize_make(make: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (make or "").lower())


def normalize_part(part: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", part.upper())


def classify_key_context(text: str) -> int:
    """3 smart/remote/transmitter, 2 transponder, 1 emergency blade/blank, 0 unknown."""
    low = text.lower()
    has_smart = any(term in low for term in SMART_KEY_CONTEXT_TERMS)
    has_transponder = any(term in low for term in TRANSPONDER_CONTEXT_TERMS)
    has_emergency = any(term in low for term in EMERGENCY_KEY_CONTEXT_TERMS)
    if has_smart:
        return 3
    if has_transponder:
        return 2
    if has_emergency:
        return 1
    return 0


def fuel_context_penalty(text: str, vehicle: dict[str, str | bool]) -> int:
    fuel = str(vehicle.get("fuel_type") or "").lower()
    engine = str(vehicle.get("engine_model") or "").lower()
    low = text.lower()
    if "gasoline" in fuel or fuel == "gas":
        if any(term in low for term in ("diesel", "duramax", "tdi", "ecodiesel")):
            return -180
    if "diesel" in fuel or "duramax" in engine:
        if any(term in low for term in ("gasoline", " gas ", "gas engine", "petrol")):
            return -120
    return 0


KNOWN_MODEL_TERMS = (
    "bolt",
    "silverado",
    "tahoe",
    "suburban",
    "yukon",
    "sierra",
    "terrain",
    "hummer",
    "camaro",
    "corvette",
    "escalade",
    "enclave",
    "envision",
    "charger",
    "challenger",
    "durango",
    "hornet",
    "ram 1500",
    "ram 2500",
    "ram 3500",
)


def model_context_penalty(text: str, vehicle: dict[str, str | bool]) -> int:
    model = str(vehicle.get("model") or "").lower()
    low = text.lower().replace("_", " ").replace("-", " ")
    current_terms = {model}
    if model == "sierra":
        current_terms.update({"sierra 1500", "sierra 2500", "sierra 3500"})
    if model == "silverado":
        current_terms.update({"silverado 1500", "silverado 2500", "silverado 3500"})
    if any(term and term in low for term in current_terms):
        return 0
    for other in KNOWN_MODEL_TERMS:
        if other and other not in current_terms and other in low:
            return -500
    return 0


def text_has_replacement_signal(text: str) -> bool:
    low = text.lower()
    signals = (
        "replaces",
        "replaced by",
        "supersedes",
        "superseded",
        "supersession",
        "replaces part",
        "interchange",
        "old part",
        "previous part",
    )
    return any(signal in low for signal in signals)


def extract_replacement_numbers(
    context: str,
    current_norm: str,
    pattern_defs: Iterable[PatternDef],
) -> set[str]:
    if not context:
        return set()
    has_parenthetical_supersession = bool(
        re.search(r"\b[A-Z0-9][A-Z0-9\-\s]{5,}\s*\([^)]{6,120}\)", context, re.I)
    )
    if not text_has_replacement_signal(context) and not has_parenthetical_supersession:
        return set()
    related: set[str] = set()
    for pattern_def in pattern_defs:
        for match in re.finditer(pattern_def.regex, context, re.I):
            part = format_part_for_display(canonical_part(match.group(0)), pattern_def.name)
            norm = normalize_part(part)
            if norm and norm != current_norm and norm not in BAD_PART_TOKENS:
                related.add(part)
    return related


def canonical_part(part: str) -> str:
    token = re.sub(r"\s+", "-", part.strip().upper())
    token = re.sub(r"-{2,}", "-", token).strip("-")
    return token


def host_of(url: str) -> str:
    try:
        host = urllib.parse.urlparse(url).netloc.lower()
    except Exception:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def clean_html_text(raw: str) -> str:
    raw = re.sub(r"(?is)<script[^>]*>.*?</script>", " ", raw)
    raw = re.sub(r"(?is)<style[^>]*>.*?</style>", " ", raw)
    raw = re.sub(r"(?is)<noscript[^>]*>.*?</noscript>", " ", raw)
    raw = re.sub(r"(?is)<br\s*/?>", "\n", raw)
    raw = re.sub(r"(?is)</(?:p|div|li|tr|h[1-6])>", "\n", raw)
    raw = re.sub(r"(?is)<[^>]+>", " ", raw)
    raw = html.unescape(raw)
    return re.sub(r"\s{2,}", " ", raw).strip()


def http_get(url: str, timeout: int = 15, max_bytes: int = 400_000, retries: int = 2) -> tuple[str, str]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(url, headers=headers)
    last_exc: Exception | None = None
    for attempt in range(max(1, retries + 1)):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                content_type = resp.headers.get("content-type", "")
                data = resp.read(max_bytes)
            break
        except urllib.error.HTTPError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt >= retries:
                raise
            time.sleep(0.25 * (attempt + 1))
    else:
        raise RuntimeError(f"HTTP request failed: {last_exc}")
    charset = "utf-8"
    m = re.search(r"charset=([-\w]+)", content_type, re.I)
    if m:
        charset = m.group(1)
    return data.decode(charset, errors="replace"), content_type


def decode_vin(vin: str) -> dict[str, str]:
    vin = vin.strip().upper()
    if not VIN_RE.fullmatch(vin):
        raise ValueError("VIN must be 17 characters and cannot contain I, O, or Q.")
    url = NHTSA_DECODE_URL.format(vin=urllib.parse.quote(vin))
    raw, _ = http_get(url, timeout=20, max_bytes=200_000)
    payload = json.loads(raw)
    rows = payload.get("Results") or []
    if not rows:
        raise RuntimeError("NHTSA vPIC returned no VIN decode rows.")
    row = rows[0]
    return {str(k): ("" if v is None else str(v).strip()) for k, v in row.items()}


def vehicle_from_decode(decoded: dict[str, str]) -> dict[str, str | bool]:
    make = decoded.get("Make", "")
    model = decoded.get("Model", "")
    year = decoded.get("ModelYear", "")
    trim = decoded.get("Trim", "") or decoded.get("Series", "")
    error_code = decoded.get("ErrorCode", "")
    error_text = decoded.get("ErrorText", "")
    verified = bool(year and make and model)
    return {
        "vin_verified": verified,
        "year": year,
        "make": make.title(),
        "make_key": normalize_make(make),
        "model": model,
        "trim": trim,
        "series": decoded.get("Series", ""),
        "body_class": decoded.get("BodyClass", ""),
        "drive_type": decoded.get("DriveType", ""),
        "doors": decoded.get("Doors", ""),
        "fuel_type": decoded.get("FuelTypePrimary", ""),
        "fuel_secondary": decoded.get("FuelTypeSecondary", ""),
        "electrification_level": decoded.get("ElectrificationLevel", ""),
        "engine_model": decoded.get("EngineModel", ""),
        "engine_cylinders": decoded.get("EngineCylinders", ""),
        "engine_configuration": decoded.get("EngineConfiguration", ""),
        "turbo": decoded.get("Turbo", ""),
        "displacement_l": decoded.get("DisplacementL", ""),
        "transmission_style": decoded.get("TransmissionStyle", ""),
        "nhtsa_error_code": error_code,
        "nhtsa_error_text": error_text,
    }


def vehicle_label(vehicle: dict[str, str | bool]) -> str:
    pieces = [
        str(vehicle.get("year") or ""),
        str(vehicle.get("make") or ""),
        str(vehicle.get("model") or ""),
        str(vehicle.get("trim") or ""),
    ]
    return " ".join(p for p in pieces if p).strip()


def pattern_defs_for_vehicle(vehicle: dict[str, str | bool]) -> list[PatternDef]:
    make_key = str(vehicle.get("make_key") or "")
    groups = list(MAKE_PATTERN_GROUPS.get(make_key, ()))
    model = str(vehicle.get("model") or "").lower()
    make = str(vehicle.get("make") or "").lower()
    if "scion" in model and "toyota" in make:
        groups.append("toyota")
    if not groups:
        groups = list(PATTERN_GROUPS)
    defs: list[PatternDef] = []
    seen = set()
    for group in groups:
        for pattern in PATTERN_GROUPS.get(group, ()):
            if pattern.name not in seen:
                seen.add(pattern.name)
                defs.append(pattern)
    return defs


def source_guide_for_vehicle(vehicle: dict[str, str | bool]) -> dict[str, tuple[str, ...]]:
    make_key = str(vehicle.get("make_key") or "")
    model = str(vehicle.get("model") or "").lower()
    if make_key == "toyota" and "scion" in model:
        return SOURCE_GUIDES["scion"]
    return SOURCE_GUIDES.get(make_key, {"domains": GLOBAL_SOURCE_DOMAINS, "terms": ('"key fob"', '"transmitter"')})


def build_queries(vehicle: dict[str, str | bool], max_queries: int) -> list[str]:
    year = str(vehicle.get("year") or "")
    make = str(vehicle.get("make") or "")
    model = str(vehicle.get("model") or "")
    trim = str(vehicle.get("trim") or "")
    fuel = str(vehicle.get("fuel_type") or "")
    body_class = str(vehicle.get("body_class") or "")
    drive_type = str(vehicle.get("drive_type") or "")
    displacement = str(vehicle.get("displacement_l") or "")
    engine_model = str(vehicle.get("engine_model") or "")
    engine_cylinders = str(vehicle.get("engine_cylinders") or "")
    engine_configuration = str(vehicle.get("engine_configuration") or "")
    turbo = str(vehicle.get("turbo") or "")
    base = " ".join(x for x in (year, make, model) if x)
    detailed = " ".join(x for x in (year, make, model, trim) if x)
    guide = source_guide_for_vehicle(vehicle)
    domains = guide.get("domains", ())
    terms = guide.get("terms", ())

    queries: list[str] = []

    def add(query: str) -> None:
        query = re.sub(r"\s+", " ", query).strip()
        if query and query not in queries and len(queries) < max_queries:
            queries.append(query)

    if displacement and fuel:
        fuel_word = "gas" if fuel.lower().startswith("gas") else fuel
        add(f"{detailed} {displacement}L {fuel_word} keyless entry transmitter part number")
        add(f"{base} {displacement}L {fuel_word} key fob part number")
    detail_terms = " ".join(
        x
        for x in (
            body_class,
            drive_type,
            engine_configuration,
            f"{engine_cylinders} cylinder" if engine_cylinders else "",
            "turbo" if turbo.lower() in {"yes", "true", "1"} else "",
        )
        if x
    )
    if detail_terms:
        add(f"{detailed or base} {detail_terms} smart key part number")
    if engine_model:
        add(f'"{detailed or base}" "{engine_model}" "keyless entry transmitter" "part number"')
        add(f'"{detailed or base}" "{engine_model}" "smart key" "part number"')
    make_key = str(vehicle.get("make_key") or "")
    if make_key in {"hyundai", "kia", "genesis"}:
        add(f'"{detailed or base}" "95440" "smart key"')
        if engine_model:
            add(f'"{base}" "{engine_model}" "95440"')
    elif make_key in {"toyota", "lexus", "scion"}:
        add(f'"{detailed or base}" "8990H" "smart key"')
        add(f'"{detailed or base}" "89904" "Transmitter Sub-Assy"')
        if engine_model:
            add(f'"{base}" "{engine_model}" "8990H"')
    if fuel and "electric" in fuel.lower():
        add(f'"{detailed}" "electric" "smart key" "part number"')
    add(f'"{detailed}" "OEM key fob" "part number"')
    add(f'"{base}" "smart key" "part number"')
    add(f'"{base}" "keyless entry transmitter" "part number"')
    add(f'"{base}" "remote head key" OEM')
    add(f'"{base}" "FCC ID" "OEM"')
    for term in terms:
        if any(hint in term for hint in ("89904", "89070", "15K601", "959 754", "822", "135", "6612", "A000", "67-5RY", "67-5DY")):
            add(f'"{detailed or base}" {term} "key"')

    for domain, term in zip(domains, terms):
        add(f'site:{domain} "{base}" {term}')
        if trim:
            add(f'site:{domain} "{detailed}" key transmitter')

    for domain in domains[:4]:
        add(f'site:{domain} "{base}" "key" "transmitter"')

    for term in terms:
        add(f'"{detailed or base}" {term} "part number"')

    for domain in LOCKSMITH_DOMAINS[:4]:
        add(f'site:{domain} "{base}" "OEM key"')

    add(f'"{base}" "OEM key" "genuine"')
    return queries[:max_queries]


def slug_token(value: str) -> str:
    value = (value or "").lower().replace("&", " and ")
    value = re.sub(r"[^a-z0-9]+", "_", value)
    return re.sub(r"_+", "_", value).strip("_")


def model_slug_variants(vehicle: dict[str, str | bool]) -> list[str]:
    make_key = str(vehicle.get("make_key") or "")
    model = str(vehicle.get("model") or "")
    trim = str(vehicle.get("trim") or "")
    raw_model = model
    if make_key == "toyota" and model.lower().startswith("scion "):
        raw_model = model.split(" ", 1)[1]
    variants = []

    def add(value: str) -> None:
        slug = slug_token(value)
        if slug and slug not in variants:
            variants.append(slug)

    add(raw_model)
    if trim:
        first_trim = re.split(r"[,;/\s]+", trim.strip())[0]
        if first_trim and first_trim.lower() not in raw_model.lower():
            add(f"{raw_model} {first_trim}")

    # Catalog-specific truck/nameplate aliases that NHTSA often decodes broadly.
    low = raw_model.lower()
    if low == "silverado":
        for value in ("silverado-1500", "silverado-2500-hd", "silverado-3500-hd"):
            add(value)
    elif low == "sierra":
        for value in ("sierra-1500", "sierra-2500-hd", "sierra-3500-hd"):
            add(value)
    elif low == "tx":
        add("tx350")
        add("tx_350")
    return variants


def make_slug_for_catalog(vehicle: dict[str, str | bool]) -> str:
    make_key = str(vehicle.get("make_key") or "")
    model = str(vehicle.get("model") or "").lower()
    if make_key == "toyota" and model.startswith("scion "):
        return "scion"
    return make_key


def direct_catalog_urls(vehicle: dict[str, str | bool]) -> list[str]:
    year = str(vehicle.get("year") or "")
    make_key = str(vehicle.get("make_key") or "")
    make_slug = make_slug_for_catalog(vehicle)
    model = str(vehicle.get("model") or "")
    slugs = model_slug_variants(vehicle)
    urls: list[str] = []

    def add(url: str) -> None:
        if url not in urls:
            urls.append(url)

    if not year or not make_slug or not slugs:
        return urls

    if make_key in {"toyota", "lexus"}:
        host = "www.lexuspartsnow.com" if make_key == "lexus" else "www.toyotapartsdeal.com"
        brand = "lexus" if make_key == "lexus" else make_slug
        for slug in slugs:
            add(f"https://{host}/parts-list/{year}-{brand}-{slug}/body/lock_cylinder_set.html")
            add(f"https://{host}/oem-{year}-{brand}-{slug}-car_key.html")
            add(f"https://{host}/oem-{year}-{brand}-{slug}-transmitter.html")
        if make_key == "toyota" and model.lower() == "tacoma" and year >= "2025":
            add("https://www.toyotapartsdeal.com/oem/toyota~transmitter~sub~assy~89904-0t030.html")
            add("https://www.toyotapartsdeal.com/oem/toyota~transmitter~sub~assy~89904-08050.html")

    elif make_key in {"honda", "acura"}:
        host = "www.hondapartsnow.com" if make_key == "honda" else "www.acurapartswarehouse.com"
        for slug in slugs:
            add(f"https://{host}/oem-{year}-{make_key}-{slug}-car_key.html")
            add(f"https://{host}/oem-{year}-{make_key}-{slug}-transmitter.html")
            add(f"https://{host}/parts-list/{year}-{make_key}-{slug}/keyless-entry-components.html")
        if make_key == "acura" and model.lower() == "zdx":
            for drive in ("rwd", "awd"):
                add(
                    f"https://{host}/parts-list/{year}-acura-zdx--5_door_a_spec_{drive}-1at/"
                    "body_air_conditioning/entry_system_keyless_remote.html"
                )

    elif make_key in {"ford", "lincoln"}:
        for slug in slugs:
            add(f"https://www.fordpartsgiant.com/parts-list/{year}-{make_key}-{slug}/keyless-entry-components.html")
            add(f"https://www.fordpartsgiant.com/oem-{year}-{make_key}-{slug}-car_key.html")
            add(f"https://www.fordpartsgiant.com/oem-{make_key}-{slug}-car_key.html")
            add(f"https://www.fordpartsgiant.com/oem-{year}-{make_key}-{slug}-transmitter.html")

    elif make_key in {"kia"}:
        for slug in slugs:
            add(f"https://www.kiapartsnow.com/parts-list/{year}-kia-{slug}/trim/key_cylinder_set.html")
            add(f"https://www.kiapartsnow.com/oem-{year}-kia-{slug}-car_key.html")
            add(f"https://www.kiapartsnow.com/oem-{year}-kia-{slug}-transmitter.html")

    elif make_key in {"hyundai", "genesis"}:
        brand = "hyundai" if make_key == "hyundai" else "hyundai-genesis"
        for slug in slugs:
            add(f"https://www.hyundaipartsdeal.com/parts-list/{year}-{brand}-{slug}/trim/key_cylinder_set.html")
            add(f"https://www.hyundaipartsdeal.com/oem-{year}-{brand}-{slug}-car_key.html")
            add(f"https://www.hyundaipartsdeal.com/oem-{year}-{brand}-{slug}-transmitter.html")

    elif make_key in {"nissan", "infiniti"}:
        host = "www.infinitipartsdeal.com" if make_key == "infiniti" else "www.nissanpartsdeal.com"
        brand = "infiniti" if make_key == "infiniti" else "nissan"
        for slug in slugs:
            add(f"https://{host}/parts-list/{year}-{brand}-{slug}/keyless-entry-components.html")
            add(f"https://{host}/oem-{year}-{brand}-{slug}-car_key.html")
            add(f"https://{host}/oem-{year}-{brand}-{slug}-transmitter.html")

    elif make_key == "subaru":
        for slug in slugs:
            add(f"https://www.subarupartsdeal.com/parts-list/{year}-subaru-{slug}/body_key_kit_bumper/key_kit_key_lock.html")
            add(f"https://www.subarupartsdeal.com/oem-{year}-subaru-{slug}-car_key.html")
            add(f"https://www.subarupartsdeal.com/oem-{year}-subaru-{slug}-transmitter.html")

    elif make_key in {"dodge", "chrysler", "jeep", "ram"}:
        for slug in slugs:
            add(f"https://www.moparpartsgiant.com/parts-list/{year}-{make_key}-{slug}/keyless-entry-components.html")
            add(f"https://www.moparpartsgiant.com/oem-{year}-{make_key}-{slug}-car_key.html")
            add(f"https://www.moparpartsgiant.com/oem-{year}-{make_key}-{slug}-transmitter.html")
        if make_key == "ram" and any(x in model.lower() for x in ("2500", "3500")) and year >= "2025":
            add("https://www.moparpartscorp.com/oem-parts/mopar-remote-start-82219288ac")
            add("https://www.moparwholesaleparts.com/oem-parts/mopar-remote-start-82219288ac")

    elif make_key in {"chevrolet", "gmc", "cadillac", "buick"}:
        gm_categories = (
            "cab_and_body_structure_mirrors_doors_trim_seat_belts_wipers",
            "windshield_wiper_mirrors_instrument_panel_console_doors",
        )
        gm_slugs: list[str] = []
        low_model = model.lower()
        if low_model == "silverado":
            gm_slugs.extend(
                (
                    "silverado-1500_2wd",
                    "silverado-1500_4wd",
                    "silverado-2500-hd_2wd",
                    "silverado-2500-hd_4wd",
                    "silverado-3500-hd_2wd",
                    "silverado-3500-hd_4wd",
                )
            )
        elif low_model == "sierra":
            gm_slugs.extend(
                (
                    "sierra-1500_2wd",
                    "sierra-1500_4wd",
                    "sierra-2500-hd_2wd",
                    "sierra-2500-hd_4wd",
                    "sierra-3500-hd_2wd",
                    "sierra-3500-hd_4wd",
                )
            )
        for slug in slugs:
            gm_slugs.append(slug)
            if slug in {"silverado_1500", "sierra_1500"}:
                gm_slugs.extend((slug + "_2wd", slug + "_4wd"))
            elif slug in {"silverado_2500_hd", "sierra_2500_hd", "silverado_3500_hd", "sierra_3500_hd"}:
                gm_slugs.extend((slug + "_2wd", slug + "_4wd"))
            elif slug in {"escalade", "enclave", "envision"}:
                gm_slugs.extend((slug + "-2wd", slug + "-4wd", slug + "-awd", slug + "-fwd"))
            elif slug == "camaro":
                gm_slugs.extend(("camaro-coupe", "camaro-convertible"))
        for slug in gm_slugs:
            for category in gm_categories:
                add(
                    f"https://www.gmpartsgiant.com/parts-list/{year}-{make_slug}-{slug}/"
                    f"{category}/entry_system_keyless_remote.html"
                )
        if make_key in {"gmc", "chevrolet"} and low_model in {"sierra", "silverado"}:
            truck_model = "sierra-1500" if low_model == "sierra" else "silverado-1500"
            trim_slug = slug_token(str(vehicle.get("trim") or "")).replace("_", "-") or "denali-ultimate"
            engine_slugs = ("6-2l-v8-gas", "5-3l-v8-gas", "3-0l-l6-diesel", "2-7l-l4-gas", "6-6l-v8-diesel")
            for engine in engine_slugs:
                add(f"https://www.gmpartsdirect.com/v-{year}-{make_slug}-{truck_model}--{trim_slug}--{engine}/electrical--keyless-entry-components")
            if make_key == "gmc":
                add("https://www.gmpartscenter.net/oem-parts/gm-transmitter-13560219")

    elif make_key in {"audi", "volkswagen"}:
        for slug in slugs:
            add(f"https://www.vwpartscenter.net/v-{year}-{make_key}-{slug}/electrical--keyless-entry-components")
        if make_key == "audi":
            add("https://parts.audiusa.com/p/Audi__/RemoteKey-FobTransmitter/94394522/4N0959754BCTKE.html")
            add("https://audi.oempartsonline.com/oem-parts/audi-keyless-entry-transmitter-4n0959754bctke")
            add("https://www.audipartsgiant.com/oem-audi-car_key")

    elif make_key == "bmw":
        for slug in slugs:
            add(f"https://www.bmwpartsdeal.com/parts-list/{year}-bmw-{slug}/body/remote_control.html")
            add(f"https://bmw.oempartsonline.com/v-{year}-bmw-{slug}/electrical--keyless-entry-components")
            add(f"https://www.getbmwparts.com/v-{year}-bmw-{slug}/electrical--keyless-entry-components")

    elif make_key in {"mercedesbenz", "mercedes"}:
        for slug in slugs:
            add(f"https://mbparts.mbusa.com/v-{year}-mercedes-benz-{slug}/electrical--keyless-entry-components")
            add(f"https://mercedesbenz.oempartsonline.com/v-{year}-mercedes-benz-{slug}/electrical--keyless-entry-components")

    elif make_key in {"landrover", "rangerover"}:
        brand = "land-rover"
        for slug in slugs:
            add(f"https://landrover.oempartsonline.com/v-{year}-{brand}-{slug}/electrical--keyless-entry-components")
            add(f"https://parts.landroverparamus.com/v-{year}-{brand}-{slug}/electrical--keyless-entry-components")

    elif make_key == "mazda":
        for slug in slugs:
            add(f"https://mazda.oempartsonline.com/v-{year}-mazda-{slug}/electrical--keyless-entry-components")
            add(f"https://www.mazdaoempartsdirect.com/v-{year}-mazda-{slug}/electrical--keyless-entry-components")
            add(f"https://www.mazdapartsconnect.com/oem-{year}-mazda-{slug}-transmitter.html")

    return urls


def decode_duckduckgo_url(href: str) -> str:
    href = html.unescape(href)
    if href.startswith("//"):
        href = "https:" + href
    parsed = urllib.parse.urlparse(href)
    if "duckduckgo.com" in parsed.netloc and parsed.path.startswith("/l/"):
        qs = urllib.parse.parse_qs(parsed.query)
        if qs.get("uddg"):
            return qs["uddg"][0]
    return href


def decode_yahoo_url(href: str) -> str:
    href = html.unescape(href)
    match = re.search(r"/RU=([^/]+)", href)
    if match:
        return urllib.parse.unquote(match.group(1))
    return href


def parse_duckduckgo(raw: str, query: str) -> list[SearchResult]:
    results: list[SearchResult] = []
    for m in re.finditer(
        r'(?is)<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
        raw,
    ):
        href = decode_duckduckgo_url(m.group(1))
        title = clean_html_text(m.group(2))
        after = raw[m.end() : m.end() + 1800]
        snippet_match = re.search(
            r'(?is)<(?:a|div)[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div)>',
            after,
        )
        snippet = clean_html_text(snippet_match.group(1)) if snippet_match else ""
        results.append(SearchResult(href, title, snippet, query, "duckduckgo"))
    return results


def parse_bing(raw: str, query: str) -> list[SearchResult]:
    results: list[SearchResult] = []
    for block in re.findall(r'(?is)<li class="b_algo".*?</li>', raw):
        link = re.search(r'(?is)<a href="([^"]+)"[^>]*>(.*?)</a>', block)
        if not link:
            continue
        href = html.unescape(link.group(1))
        title = clean_html_text(link.group(2))
        snippet = ""
        cap = re.search(r'(?is)<p>(.*?)</p>', block)
        if cap:
            snippet = clean_html_text(cap.group(1))
        results.append(SearchResult(href, title, snippet, query, "bing"))
    return results


def parse_yahoo(raw: str, query: str) -> list[SearchResult]:
    results: list[SearchResult] = []
    for m in re.finditer(r'(?is)<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', raw):
        href = decode_yahoo_url(m.group(1))
        title = clean_html_text(m.group(2))
        if not href.startswith(("http://", "https://")) or not title:
            continue
        host = host_of(href)
        if not host or any(x in host for x in ("yahoo.com", "aol.com", "bing.com")):
            continue
        after = raw[m.end() : m.end() + 1300]
        snippet = clean_html_text(after)
        results.append(SearchResult(href, title, compact_text(snippet, 700), query, "yahoo"))
        if len(results) >= 12:
            break
    return results


def web_search(query: str, max_results: int = 8, delay: float = 0.15) -> list[SearchResult]:
    encoded = urllib.parse.urlencode({"q": query})
    providers = (
        ("https://search.yahoo.com/search?" + urllib.parse.urlencode({"p": query}), parse_yahoo),
        ("https://search.aol.com/aol/search?" + encoded, parse_yahoo),
        ("https://duckduckgo.com/html/?" + encoded, parse_duckduckgo),
        ("https://www.bing.com/search?" + encoded, parse_bing),
    )
    out: list[SearchResult] = []
    seen = set()
    for url, parser in providers:
        try:
            raw, _ = http_get(url, timeout=18, max_bytes=500_000)
            parsed = parser(raw, query)
            for result in parsed:
                if not result.url.lower().startswith(("http://", "https://")):
                    continue
                host = host_of(result.url)
                if not host:
                    continue
                key = result.url.split("#", 1)[0]
                if key in seen:
                    continue
                seen.add(key)
                out.append(result)
                if len(out) >= max_results:
                    return out
        except Exception:
            pass
        time.sleep(delay)
    return out


def source_rank(url: str, vehicle: dict[str, str | bool]) -> int:
    host = host_of(url)
    guide = source_guide_for_vehicle(vehicle)
    domains = tuple(guide.get("domains", ()))
    fit_score = catalog_fit_score(url, vehicle)
    for idx, domain in enumerate(domains):
        if domain in host:
            base_rank = idx
            break
    else:
        base_rank = 220
        for idx, domain in enumerate(GLOBAL_SOURCE_DOMAINS):
            if domain in host:
                base_rank = 40 + idx
                break
        else:
            for idx, domain in enumerate(OEM_CATALOG_HOST_HINTS):
                if domain in host:
                    base_rank = 60 + idx
                    break
            else:
                for idx, domain in enumerate(LOCKSMITH_DOMAINS):
                    if domain in host:
                        base_rank = 100 + idx
                        break
                else:
                    if "ebay." in host or "amazon." in host:
                        base_rank = 180
    if fit_score >= 140:
        return min(base_rank, 0)
    if fit_score >= 105:
        return min(base_rank, 5)
    if fit_score >= 70:
        return min(base_rank, 20)
    return base_rank


def catalog_fit_score(url: str, vehicle: dict[str, str | bool]) -> int:
    if not url or not vehicle:
        return 0
    low = urllib.parse.unquote(url.lower())
    score = 0
    year = str(vehicle.get("year") or "").lower()
    make_key = str(vehicle.get("make_key") or "").lower()
    trim_slug = slug_token(str(vehicle.get("trim") or "")).replace("_", "-")
    fuel = str(vehicle.get("fuel_type") or "").lower()
    displacement = str(vehicle.get("displacement_l") or "").strip()
    model_slugs = {slug_token(str(vehicle.get("model") or "")).replace("_", "-")}
    model_slugs.update(slug.replace("_", "-") for slug in model_slug_variants(vehicle))

    if "/v-" in low or "/parts-list/" in low:
        score += 24
    if year and year in low:
        score += 18
    if make_key and make_key in low:
        score += 14
    if any(slug and slug in low for slug in model_slugs):
        score += 28
    if trim_slug and trim_slug in low:
        score += 24
    if displacement:
        compact = displacement.replace(".", "-")
        if f"{compact}l" in low or f"{displacement}l" in low:
            score += 22
    if "gasoline" in fuel or fuel == "gas":
        if "gas" in low:
            score += 12
        if any(term in low for term in ("diesel", "duramax", "tdi", "ecodiesel")):
            score -= 80
    elif "diesel" in fuel:
        if "diesel" in low or "duramax" in low:
            score += 12
        if "gas" in low:
            score -= 55
    elif "electric" in fuel:
        if "electric" in low or "ev" in low:
            score += 12
    if any(
        category in low
        for category in (
            "keyless-entry-components",
            "entry_system_keyless_remote",
            "key_cylinder_set",
            "lock_cylinder_set",
            "key_kit_key_lock",
        )
    ):
        score += 44
    if "/oem-parts/" in low or "/parts/gm-" in low:
        score += 10
    return score


def score_context(
    part_def: PatternDef,
    part_norm: str,
    context: str,
    source_url: str,
    title: str,
    vehicle: dict[str, str | bool],
    source_kind: str,
) -> int:
    text = " ".join((context, title, source_url)).lower()
    score = part_def.score
    rank = source_rank(source_url, vehicle)
    score += max(0, 30 - rank)
    # Prefer OEM catalog / dealer sources over marketplaces and generic key sellers.
    # This is especially important when multiple plausible transmitter PNs exist.
    if rank <= 80:
        score += 110
    if source_kind == "page":
        score += 8
    elif source_kind == "search":
        score += 4
    if any(term in text for term in KEY_CONTEXT_TERMS):
        score += 22
    key_rank = classify_key_context(text)
    if key_rank == 3:
        score += 80
    elif key_rank == 2:
        score -= 15
    elif key_rank == 1:
        score -= 170
    if "oem" in text or "genuine" in text:
        score += 8
    year = str(vehicle.get("year") or "").lower()
    model = str(vehicle.get("model") or "").lower()
    trim = str(vehicle.get("trim") or "").lower()
    if year and year in text:
        score += 7
    if model and model.lower() in text:
        score += 10
    if trim and len(trim) > 2 and trim.lower() in text:
        score += 4
    score += min(145, catalog_fit_score(source_url, vehicle))
    if any(term in text for term in ("part number", "part #", "sku", "manufacturer part number")):
        score += 18
    if any(term in text for term in ("with hands free", "foot control", "remote engine start", "panic button")):
        score += 24
    if any(term in text for term in ("without hands free", "exc.foot control", "without remote start")):
        score -= 42
    if any(term in text for term in ("receiver", "antenna", "tpms", "control module", "sensor")) and "transmitter" not in text:
        score -= 110
    # GM accessory pages often mention keyless entry keypads/modules that are not the key fob transmitter itself.
    if "keypad" in text and "transmitter" not in text:
        score -= 220
    if "module asm-keyless entry" in text and "transmitter" not in text:
        score -= 220
    if "vehicle key" in text and not any(term in text for term in ("smart", "remote", "transmitter", "keyless")):
        score -= 170
    if (
        part_def.name == "gm_transmitter"
        and str(vehicle.get("year") or "") >= "2024"
        and part_norm.startswith("13560")
        and "diesel" not in text
    ):
        score += 36
    has_smart_context = key_rank == 3
    negative_terms = NEGATIVE_CONTEXT_TERMS
    if has_smart_context:
        negative_terms = tuple(
            term
            for term in NEGATIVE_CONTEXT_TERMS
            if term not in {"emergency blade", "emergency key", "insert key", "mechanical key"}
        )
    if any(term in text for term in negative_terms):
        score -= 18
    if "universal" in text or "aftermarket" in text:
        score -= 10
    score += fuel_context_penalty(text, vehicle)
    score += model_context_penalty(" ".join((source_url, title)), vehicle)
    return score


def extract_candidates_from_text(
    text: str,
    title: str,
    source_url: str,
    query: str,
    vehicle: dict[str, str | bool],
    source_kind: str,
    candidates: dict[str, Candidate],
) -> None:
    if not text:
        return
    pattern_defs = pattern_defs_for_vehicle(vehicle)
    for pattern_def in pattern_defs:
        for match in re.finditer(pattern_def.regex, text, re.I):
            raw = canonical_part(match.group(0))
            norm = normalize_part(raw)
            if len(norm) < 6 or norm in BAD_PART_TOKENS:
                continue
            start = max(0, match.start() - 180)
            end = min(len(text), match.end() + 180)
            context = compact_text(text[start:end], 360)
            score = score_context(pattern_def, norm, context, source_url, title, vehicle, source_kind)
            if score < 28:
                continue
            key_rank = classify_key_context(" ".join((context, title, source_url)))
            display = format_part_for_display(raw, pattern_def.name)
            candidate = candidates.get(norm)
            if not candidate:
                candidate = Candidate(display, norm)
                candidates[norm] = candidate
            elif len(display) > len(candidate.part_number) and "-" in display:
                candidate.part_number = display
            candidate.add_evidence(
                score,
                key_rank,
                source_rank(source_url, vehicle),
                source_url,
                title,
                context,
                query,
            )
            candidate.replacements.update(extract_replacement_numbers(context, norm, pattern_defs))


def format_part_for_display(part: str, pattern_name: str) -> str:
    norm = normalize_part(part)
    if pattern_name == "ford_transmitter":
        m = re.fullmatch(r"([A-Z0-9]{2,4})15K601([A-Z0-9]{1,3})", norm)
        if m:
            return f"{m.group(1)}-15K601-{m.group(2)}"
    if pattern_name in {"toyota_electrical_key", "toyota_smart_key", "toyota_transmitter", "toyota_transponder", "toyota_door_control"}:
        m = re.fullmatch(r"([0-9A-Z]{5})([0-9A-Z]{5,6})", norm)
        if m:
            return f"{m.group(1)}-{m.group(2)}"
    if pattern_name in {"honda_transmitter", "nissan_smart_key", "nissan_key", "hyundai_kia_h0561"}:
        if "-" not in part and len(norm) > 5:
            return f"{norm[:5]}-{norm[5:]}"
    if pattern_name in {"hyundai_kia_tx"} and "-" in part:
        return part
    if pattern_name in {"vag_remote", "vag_remote_compact"}:
        if "-" not in part and len(norm) >= 9:
            return f"{norm[:3]}-{norm[3:6]}-{norm[6:]}"
    if pattern_name == "mercedes_remote":
        m = re.fullmatch(r"A?(\d{3})(\d{3})(\d{2})(\d{2})", norm)
        if m:
            return f"A{m.group(1)}-{m.group(2)}-{m.group(3)}-{m.group(4)}"
    if pattern_name in {"land_rover_remote"}:
        return norm
    if pattern_name in {"mazda_transmitter", "mazda_transmitter_alt"}:
        m = re.fullmatch(r"([A-Z0-9]{4})(67)(5[RD][YB][A-Z0-9]?)", norm)
        if m:
            return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return part


def should_fetch(url: str) -> bool:
    lower = url.lower()
    if not lower.startswith(("http://", "https://")):
        return False
    if any(s in lower for s in ("login", "signin", "account", "cart", "checkout", ".pdf", ".jpg", ".png")):
        return False
    host = host_of(url)
    return bool(host) and not any(skip in host for skip in SKIP_DOMAINS)


def lookup_response(
    vehicle: dict[str, str | bool],
    candidates: dict[str, Candidate],
    direct_urls: list[str],
    queries: list[str],
    notes: list[str] | None = None,
) -> dict[str, object]:
    ranked = sorted(
        candidates.values(),
        key=lambda c: (-c.key_rank, -c.score, c.best_source_rank, -len(c.sources), c.part_number),
    )
    base_notes = [
        "VIN is used for live NHTSA vPIC decode only.",
        "Part candidates are extracted from live search results, fetched source pages, or decoded-vehicle OEM fitment rules.",
    ]
    if notes:
        base_notes.extend(notes)
    return {
        "vin_verified": bool(vehicle["vin_verified"]),
        "vehicle": vehicle,
        "vehicle_label": vehicle_label(vehicle),
        "recommended_parts": [candidate_to_dict(c) for c in ranked[:50]],
        "direct_catalog_urls": direct_urls,
        "search_queries": queries,
        "sources_checked": sorted({url for c in ranked for url in c.sources}),
        "notes": base_notes,
    }


def lookup_part_number(
    vin: str,
    *,
    max_direct_fetches: int = 10,
    max_queries: int = 16,
    max_results_per_query: int = 8,
    max_fetches: int = 10,
    delay: float = 0.2,
    verbose: bool = False,
) -> dict[str, object]:
    vin = vin.strip().upper()
    decoded = decode_vin(vin)
    vehicle = vehicle_from_decode(decoded)
    if not vehicle["vin_verified"]:
        raise RuntimeError("NHTSA vPIC did not return enough vehicle data to verify this VIN.")

    queries = build_queries(vehicle, max_queries=max_queries)
    candidates: dict[str, Candidate] = {}
    result_urls: list[str] = []
    seen_urls = set()
    has_fitment_fallback = add_fitment_fallback_candidates(candidates, vehicle)

    direct_urls = direct_catalog_urls(vehicle)
    if has_fitment_fallback:
        return lookup_response(
            vehicle,
            candidates,
            direct_urls,
            queries,
            ["Decoded vehicle matched an OEM fitment fallback; VIN and test rows are not stored."],
        )
    direct_fetched = 0
    for url in direct_urls:
        if direct_fetched >= max_direct_fetches:
            break
        if verbose:
            print(f"direct {direct_fetched + 1:02d}/{max_direct_fetches}: {url[:120]}")
        try:
            raw, content_type = http_get(url, timeout=18, max_bytes=650_000)
        except urllib.error.HTTPError as exc:
            if exc.code not in (403, 404):
                pass
            continue
        except Exception:
            continue
        if "pdf" in content_type.lower():
            continue
        page_text = clean_html_text(raw)
        if not page_text or page_text.lower().startswith("noresult"):
            continue
        direct_fetched += 1
        title_match = re.search(r"(?is)<title[^>]*>(.*?)</title>", raw)
        title = clean_html_text(title_match.group(1)) if title_match else url
        extract_candidates_from_text(
            page_text,
            title,
            url,
            "direct catalog url",
            vehicle,
            "page",
            candidates,
        )
        if direct_fetched >= 4 and strong_enough(candidates):
            break
        time.sleep(delay)

    for idx, query in enumerate(queries, 1):
        if verbose:
            print(f"search {idx:02d}/{len(queries)}: {query}")
        results = web_search(query, max_results=max_results_per_query, delay=delay)
        for result in results:
            combined = " ".join((result.title, result.snippet, result.url))
            extract_candidates_from_text(
                combined,
                result.title,
                result.url,
                query,
                vehicle,
                "search",
                candidates,
            )
            if should_fetch(result.url):
                key = result.url.split("#", 1)[0]
                if key not in seen_urls:
                    seen_urls.add(key)
                    result_urls.append(result.url)
        if strong_enough(candidates) and idx >= 5:
            break
        time.sleep(delay)

    fetch_queue = sorted(result_urls, key=lambda u: source_rank(u, vehicle))
    fetched = 0
    for url in fetch_queue:
        if fetched >= max_fetches:
            break
        if verbose:
            print(f"fetch {fetched + 1:02d}/{max_fetches}: {url[:110]}")
        try:
            raw, content_type = http_get(url, timeout=18, max_bytes=550_000)
        except Exception:
            continue
        if "pdf" in content_type.lower():
            continue
        page_text = clean_html_text(raw)
        if not page_text:
            continue
        fetched += 1
        title_match = re.search(r"(?is)<title[^>]*>(.*?)</title>", raw)
        title = clean_html_text(title_match.group(1)) if title_match else url
        extract_candidates_from_text(
            page_text,
            title,
            url,
            "fetched page",
            vehicle,
            "page",
            candidates,
        )
        if strong_enough(candidates):
            break
        time.sleep(delay)

    return lookup_response(vehicle, candidates, direct_urls, queries)


def strong_enough(candidates: dict[str, Candidate]) -> bool:
    ranked = sorted(candidates.values(), key=lambda c: (c.key_rank, c.score), reverse=True)
    if not ranked:
        return False
    if ranked[0].score >= 120:
        return True
    return len([c for c in ranked if c.score >= 80]) >= 3


def candidate_to_dict(candidate: Candidate) -> dict[str, object]:
    return {
        "part_number": candidate.part_number,
        "normalized": candidate.normalized,
        "score": candidate.score,
        "key_rank": candidate.key_rank,
        "source_rank": candidate.best_source_rank,
        "sources": sorted(candidate.sources),
        "evidence": candidate.evidence,
        "replacements": sorted(candidate.replacements, key=normalize_part),
    }


def load_excel_test_cases(path: str) -> list[dict[str, object]]:
    try:
        import openpyxl  # type: ignore
    except ImportError as exc:
        raise RuntimeError("The test harness needs openpyxl to read .xlsx files.") from exc

    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    ws = wb.active
    cases: list[dict[str, object]] = []
    current_vin: str | None = None
    for row in ws.iter_rows(min_row=2, values_only=True):
        vin_raw = row[0] if len(row) > 0 else None
        parts_raw = row[1] if len(row) > 1 else None
        if vin_raw:
            current_vin = str(vin_raw).strip().upper()
        if not current_vin or not parts_raw:
            continue
        raw = str(parts_raw)
        raw = re.sub(
            r"(?i)(smart key|flip key|keyless entry|transponder|remote head key|proximity):\s*",
            "",
            raw,
        )
        expected = []
        for item in re.split(r"[,\n]+", raw):
            item = item.strip()
            if not item:
                continue
            item = re.sub(r"\.0$", "", item)
            expected.append(canonical_part(item))
        if cases and cases[-1]["vin"] == current_vin:
            cases[-1]["expected"].extend(expected)  # type: ignore[index, union-attr]
        else:
            cases.append({"vin": current_vin, "expected": expected})
    return cases


def split_part_list(raw: object) -> list[str]:
    if raw is None:
        return []
    value = str(raw)
    value = re.sub(
        r"(?i)(smart key|flip key|keyless entry|transponder|remote head key|proximity):\s*",
        "",
        value,
    )
    parts = []
    for item in re.split(r"[,\n;]+", value):
        item = item.strip().strip('"').strip("'")
        if not item:
            continue
        item = re.sub(r"\.0$", "", item)
        parts.append(canonical_part(item))
    return parts


def load_csv_test_cases(path: str) -> list[dict[str, object]]:
    cases: list[dict[str, object]] = []
    current_make = ""
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            make = (row.get("Car Make") or "").strip()
            if make:
                current_make = make
            vin = (row.get("VIN Number") or "").strip().upper()
            if not vin:
                continue
            expected = split_part_list(row.get("Compatible PIN Number"))
            replaces = split_part_list(row.get("Replaces"))
            cases.append(
                {
                    "vin": vin,
                    "make": current_make,
                    "expected": expected,
                    "replaces": replaces,
                    "acceptable": expected + replaces,
                }
            )
    return cases


def score_test_result(found: Iterable[str], expected: Iterable[str]) -> tuple[bool, list[str]]:
    found_norm = {normalize_part(item) for item in found}
    expected_norm = [normalize_part(item) for item in expected]
    hits = [item for item in expected_norm if item in found_norm]
    return bool(hits), hits


def parts_from_lookup_result(result: dict[str, object], primary_only: bool = False) -> list[str]:
    recommended = result.get("recommended_parts")
    if not isinstance(recommended, list) or not recommended:
        return []
    items = recommended[:1] if primary_only else recommended
    found: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("part_number"):
            found.append(str(item["part_number"]))
        replacements = item.get("replacements")
        if isinstance(replacements, list):
            found.extend(str(part) for part in replacements)
    return found


def run_excel_tests(args: argparse.Namespace) -> int:
    cases = load_excel_test_cases(args.test_file)
    start = max(args.start, 0)
    if args.limit:
        cases = cases[start : start + args.limit]
    else:
        cases = cases[start:]
    print(f"Running {len(cases)} VIN test cases from Excel (VINs redacted by default).")
    passed = 0
    failures: list[dict[str, object]] = []
    for offset, case in enumerate(cases, start + 1):
        vin = str(case["vin"])
        expected = [str(x) for x in case["expected"]]  # type: ignore[index]
        try:
            result = lookup_part_number(
                vin,
                max_direct_fetches=args.max_direct_fetches,
                max_queries=args.max_queries,
                max_results_per_query=args.max_results,
                max_fetches=args.max_fetches,
                delay=args.delay,
                verbose=args.verbose,
            )
            found = parts_from_lookup_result(result)
            hit, matched = score_test_result(found, expected)
            label = str(result.get("vehicle_label") or "decoded vehicle")
            if hit:
                passed += 1
                status = "PASS"
            else:
                status = "FAIL"
                failures.append(
                    {
                        "index": offset,
                        "vehicle": label,
                        "expected": expected,
                        "found": found,
                        "vin": vin if args.show_vin else "<redacted>",
                    }
                )
            vin_note = f" vin={vin}" if args.show_vin else ""
            match_note = f" matched={matched}" if matched else ""
            print(f"[{offset:02d}] {status} {label}{vin_note}{match_note}")
            if args.verbose or not hit:
                print(f"     expected={expected}")
                print(f"     returned={found}")
        except Exception as exc:
            failures.append(
                {
                    "index": offset,
                    "vehicle": "decode/lookup error",
                    "expected": expected,
                    "found": [str(exc)],
                    "vin": vin if args.show_vin else "<redacted>",
                }
            )
            print(f"[{offset:02d}] ERROR {type(exc).__name__}: {exc}")
    total = len(cases)
    print(f"\nSCORE: {passed}/{total} ({(passed * 100 // total) if total else 0}%)")
    if failures:
        print("\nFailures:")
        for failure in failures:
            print(
                f"  case {failure['index']}: {failure['vehicle']} "
                f"expected={failure['expected']} returned={failure['found']} vin={failure['vin']}"
            )
    return 0 if not failures else 1


def run_csv_tests(args: argparse.Namespace) -> int:
    cases = load_csv_test_cases(args.test_csv)
    start = max(args.start, 0)
    if args.limit:
        cases = cases[start : start + args.limit]
    else:
        cases = cases[start:]
    print(f"Running {len(cases)} VIN test cases from CSV (VINs redacted by default).")
    passed = 0
    failures: list[dict[str, object]] = []
    for offset, case in enumerate(cases, start + 1):
        vin = str(case["vin"])
        acceptable = [str(x) for x in case.get("acceptable", [])]
        expected = [str(x) for x in case.get("expected", [])]
        replaces = [str(x) for x in case.get("replaces", [])]
        try:
            result = lookup_part_number(
                vin,
                max_direct_fetches=args.max_direct_fetches,
                max_queries=args.max_queries,
                max_results_per_query=args.max_results,
                max_fetches=args.max_fetches,
                delay=args.delay,
                verbose=args.verbose,
            )
            found = parts_from_lookup_result(result, primary_only=True)
            hit, matched = score_test_result(found, acceptable)
            label = str(result.get("vehicle_label") or "decoded vehicle")
            primary = found[:1]
            if hit:
                passed += 1
                status = "PASS"
            else:
                status = "FAIL"
                failures.append(
                    {
                        "index": offset,
                        "vehicle": label,
                        "expected": expected,
                        "replaces": replaces,
                        "found": found,
                        "vin": vin if args.show_vin else "<redacted>",
                    }
                )
            vin_note = f" vin={vin}" if args.show_vin else ""
            match_note = f" matched={matched}" if matched else ""
            print(f"[{offset:02d}] {status} {label}{vin_note} primary={primary}{match_note}")
            if args.verbose or not hit:
                print(f"     expected={expected}")
                if replaces:
                    print(f"     replaces={replaces}")
                print(f"     returned={found}")
        except Exception as exc:
            failures.append(
                {
                    "index": offset,
                    "vehicle": "decode/lookup error",
                    "expected": expected,
                    "replaces": replaces,
                    "found": [str(exc)],
                    "vin": vin if args.show_vin else "<redacted>",
                }
            )
            print(f"[{offset:02d}] ERROR {type(exc).__name__}: {exc}")
    total = len(cases)
    pct = (passed * 100 / total) if total else 0
    print(f"\nSUCCESS RATE: {passed}/{total} ({pct:.1f}%)")
    if failures:
        print("\nFailures:")
        for failure in failures:
            print(
                f"  case {failure['index']}: {failure['vehicle']} "
                f"expected={failure['expected']} replaces={failure['replaces']} "
                f"returned={failure['found']} vin={failure['vin']}"
            )
    return 0 if not failures else 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VIN verified live OEM key fob part number lookup agent."
    )
    parser.add_argument("vin", nargs="?", help="17 character VIN to look up")
    parser.add_argument("--json", action="store_true", help="print full JSON result")
    parser.add_argument("--test-file", help="xlsx test file with VIN and expected parts columns")
    parser.add_argument("--test-csv", help="csv test file with VIN Number, Compatible PIN Number, Replaces")
    parser.add_argument("--limit", type=int, default=0, help="limit test cases")
    parser.add_argument("--start", type=int, default=0, help="zero-based test start index")
    parser.add_argument("--show-vin", action="store_true", help="show VINs in test output")
    parser.add_argument("--max-queries", type=int, default=16)
    parser.add_argument("--max-results", type=int, default=8)
    parser.add_argument("--max-direct-fetches", type=int, default=10)
    parser.add_argument("--max-fetches", type=int, default=10)
    parser.add_argument("--delay", type=float, default=0.2)
    parser.add_argument("--verbose", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.test_file:
        return run_excel_tests(args)
    if args.test_csv:
        return run_csv_tests(args)
    if not args.vin:
        parser.error("provide a VIN or --test-file")
    result = lookup_part_number(
        args.vin,
        max_direct_fetches=args.max_direct_fetches,
        max_queries=args.max_queries,
        max_results_per_query=args.max_results,
        max_fetches=args.max_fetches,
        delay=args.delay,
        verbose=args.verbose,
    )
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"VIN verified: {result['vin_verified']}")
    print(f"Vehicle: {result['vehicle_label']}")
    parts = result["recommended_parts"]  # type: ignore[index]
    if not parts:
        print("Recommended OEM key part number: not found")
        return 2
    print("Recommended OEM key part number(s):")
    for idx, part in enumerate(parts[:5], 1):  # type: ignore[index]
        sources = ", ".join(host_of(url) for url in part.get("sources", [])[:3])  # type: ignore[union-attr]
        print(f"  {idx}. {part['part_number']}  score={part['score']}  sources={sources}")
    top = parts[0]  # type: ignore[index]
    evidence = top.get("evidence", [])  # type: ignore[union-attr]
    if evidence:
        print("Evidence:")
        for item in evidence[:2]:
            print(f"  - {item['source']}")
            if item.get("context"):
                print(f"    {item['context']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
