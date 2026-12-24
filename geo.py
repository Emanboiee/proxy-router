"""ISO country metadata and WireGuard profile country parsing.

Leaf module: standard library only, so router.py, dashboard_profile_manager
and status code share one country vocabulary without import cycles.
"""
from __future__ import annotations

import re
from pathlib import Path

# ISO 3166-1 alpha-2 -> (common name, latitude, longitude)
COUNTRIES: dict[str, tuple[str, float, float]] = {
    "AD": ('Andorra', 42.5, 1.5),
    "AE": ('United Arab Emirates', 24.0, 54.0),
    "AF": ('Afghanistan', 33.0, 65.0),
    "AG": ('Antigua and Barbuda', 17.05, -61.8),
    "AI": ('Anguilla', 18.25, -63.16666666),
    "AL": ('Albania', 41.0, 20.0),
    "AM": ('Armenia', 40.0, 45.0),
    "AO": ('Angola', -12.5, 18.5),
    "AQ": ('Antarctica', -90.0, 0.0),
    "AR": ('Argentina', -34.0, -64.0),
    "AS": ('American Samoa', -14.33333333, -170.0),
    "AT": ('Austria', 47.33333333, 13.33333333),
    "AU": ('Australia', -27.0, 133.0),
    "AW": ('Aruba', 12.5, -69.96666666),
    "AX": ('Åland Islands', 60.116667, 19.9),
    "AZ": ('Azerbaijan', 40.5, 47.5),
    "BA": ('Bosnia and Herzegovina', 44.0, 18.0),
    "BB": ('Barbados', 13.16666666, -59.53333333),
    "BD": ('Bangladesh', 24.0, 90.0),
    "BE": ('Belgium', 50.83333333, 4.0),
    "BF": ('Burkina Faso', 13.0, -2.0),
    "BG": ('Bulgaria', 43.0, 25.0),
    "BH": ('Bahrain', 26.0, 50.55),
    "BI": ('Burundi', -3.5, 30.0),
    "BJ": ('Benin', 9.5, 2.25),
    "BL": ('Saint Barthélemy', 18.5, -63.41666666),
    "BM": ('Bermuda', 32.33333333, -64.75),
    "BN": ('Brunei', 4.5, 114.66666666),
    "BO": ('Bolivia', -17.0, -65.0),
    "BQ": ('Caribbean Netherlands', 12.18, -68.25),
    "BR": ('Brazil', -10.0, -55.0),
    "BS": ('Bahamas', 24.25, -76.0),
    "BT": ('Bhutan', 27.5, 90.5),
    "BV": ('Bouvet Island', -54.43333333, 3.4),
    "BW": ('Botswana', -22.0, 24.0),
    "BY": ('Belarus', 53.0, 28.0),
    "BZ": ('Belize', 17.25, -88.75),
    "CA": ('Canada', 60.0, -95.0),
    "CC": ('Cocos (Keeling) Islands', -12.5, 96.83333333),
    "CD": ('DR Congo', 0.0, 25.0),
    "CF": ('Central African Republic', 7.0, 21.0),
    "CG": ('Congo', -1.0, 15.0),
    "CH": ('Switzerland', 47.0, 8.0),
    "CI": ('Ivory Coast', 8.0, -5.0),
    "CK": ('Cook Islands', -21.23333333, -159.76666666),
    "CL": ('Chile', -30.0, -71.0),
    "CM": ('Cameroon', 6.0, 12.0),
    "CN": ('China', 35.0, 105.0),
    "CO": ('Colombia', 4.0, -72.0),
    "CR": ('Costa Rica', 10.0, -84.0),
    "CU": ('Cuba', 21.5, -80.0),
    "CV": ('Cape Verde', 16.0, -24.0),
    "CW": ('Curaçao', 12.116667, -68.933333),
    "CX": ('Christmas Island', -10.5, 105.66666666),
    "CY": ('Cyprus', 35.0, 33.0),
    "CZ": ('Czechia', 49.75, 15.5),
    "DE": ('Germany', 51.0, 9.0),
    "DJ": ('Djibouti', 11.5, 43.0),
    "DK": ('Denmark', 56.0, 10.0),
    "DM": ('Dominica', 15.41666666, -61.33333333),
    "DO": ('Dominican Republic', 19.0, -70.66666666),
    "DZ": ('Algeria', 28.0, 3.0),
    "EC": ('Ecuador', -2.0, -77.5),
    "EE": ('Estonia', 59.0, 26.0),
    "EG": ('Egypt', 27.0, 30.0),
    "EH": ('Western Sahara', 24.5, -13.0),
    "ER": ('Eritrea', 15.0, 39.0),
    "ES": ('Spain', 40.0, -4.0),
    "ET": ('Ethiopia', 8.0, 38.0),
    "FI": ('Finland', 64.0, 26.0),
    "FJ": ('Fiji', -18.0, 175.0),
    "FK": ('Falkland Islands', -51.75, -59.0),
    "FM": ('Micronesia', 6.91666666, 158.25),
    "FO": ('Faroe Islands', 62.0, -7.0),
    "FR": ('France', 46.0, 2.0),
    "GA": ('Gabon', -1.0, 11.75),
    "GB": ('United Kingdom', 54.0, -2.0),
    "GD": ('Grenada', 12.11666666, -61.66666666),
    "GE": ('Georgia', 42.0, 43.5),
    "GF": ('French Guiana', 4.0, -53.0),
    "GG": ('Guernsey', 49.46666666, -2.58333333),
    "GH": ('Ghana', 8.0, -2.0),
    "GI": ('Gibraltar', 36.13333333, -5.35),
    "GL": ('Greenland', 72.0, -40.0),
    "GM": ('Gambia', 13.46666666, -16.56666666),
    "GN": ('Guinea', 11.0, -10.0),
    "GP": ('Guadeloupe', 16.25, -61.583333),
    "GQ": ('Equatorial Guinea', 2.0, 10.0),
    "GR": ('Greece', 39.0, 22.0),
    "GS": ('South Georgia', -54.5, -37.0),
    "GT": ('Guatemala', 15.5, -90.25),
    "GU": ('Guam', 13.46666666, 144.78333333),
    "GW": ('Guinea-Bissau', 12.0, -15.0),
    "GY": ('Guyana', 5.0, -59.0),
    "HK": ('Hong Kong', 22.267, 114.188),
    "HM": ('Heard Island and McDonald Islands', -53.1, 72.51666666),
    "HN": ('Honduras', 15.0, -86.5),
    "HR": ('Croatia', 45.16666666, 15.5),
    "HT": ('Haiti', 19.0, -72.41666666),
    "HU": ('Hungary', 47.0, 20.0),
    "ID": ('Indonesia', -5.0, 120.0),
    "IE": ('Ireland', 53.0, -8.0),
    "IL": ('Israel', 31.47, 35.13),
    "IM": ('Isle of Man', 54.25, -4.5),
    "IN": ('India', 20.0, 77.0),
    "IO": ('British Indian Ocean Territory', -6.0, 71.5),
    "IQ": ('Iraq', 33.0, 44.0),
    "IR": ('Iran', 32.0, 53.0),
    "IS": ('Iceland', 65.0, -18.0),
    "IT": ('Italy', 42.83333333, 12.83333333),
    "JE": ('Jersey', 49.25, -2.16666666),
    "JM": ('Jamaica', 18.25, -77.5),
    "JO": ('Jordan', 31.0, 36.0),
    "JP": ('Japan', 36.0, 138.0),
    "KE": ('Kenya', 1.0, 38.0),
    "KG": ('Kyrgyzstan', 41.0, 75.0),
    "KH": ('Cambodia', 13.0, 105.0),
    "KI": ('Kiribati', 1.41666666, 173.0),
    "KM": ('Comoros', -12.16666666, 44.25),
    "KN": ('Saint Kitts and Nevis', 17.33333333, -62.75),
    "KP": ('North Korea', 40.0, 127.0),
    "KR": ('South Korea', 37.0, 127.5),
    "KW": ('Kuwait', 29.5, 45.75),
    "KY": ('Cayman Islands', 19.5, -80.5),
    "KZ": ('Kazakhstan', 48.0, 68.0),
    "LA": ('Laos', 18.0, 105.0),
    "LB": ('Lebanon', 33.83333333, 35.83333333),
    "LC": ('Saint Lucia', 13.88333333, -60.96666666),
    "LI": ('Liechtenstein', 47.26666666, 9.53333333),
    "LK": ('Sri Lanka', 7.0, 81.0),
    "LR": ('Liberia', 6.5, -9.5),
    "LS": ('Lesotho', -29.5, 28.5),
    "LT": ('Lithuania', 56.0, 24.0),
    "LU": ('Luxembourg', 49.75, 6.16666666),
    "LV": ('Latvia', 57.0, 25.0),
    "LY": ('Libya', 25.0, 17.0),
    "MA": ('Morocco', 32.0, -5.0),
    "MC": ('Monaco', 43.73333333, 7.4),
    "MD": ('Moldova', 47.0, 29.0),
    "ME": ('Montenegro', 42.5, 19.3),
    "MF": ('Saint Martin', 18.08333333, -63.95),
    "MG": ('Madagascar', -20.0, 47.0),
    "MH": ('Marshall Islands', 9.0, 168.0),
    "MK": ('North Macedonia', 41.83333333, 22.0),
    "ML": ('Mali', 17.0, -4.0),
    "MM": ('Myanmar', 22.0, 98.0),
    "MN": ('Mongolia', 46.0, 105.0),
    "MO": ('Macau', 22.16666666, 113.55),
    "MP": ('Northern Mariana Islands', 15.2, 145.75),
    "MQ": ('Martinique', 14.666667, -61.0),
    "MR": ('Mauritania', 20.0, -12.0),
    "MS": ('Montserrat', 16.75, -62.2),
    "MT": ('Malta', 35.83333333, 14.58333333),
    "MU": ('Mauritius', -20.28333333, 57.55),
    "MV": ('Maldives', 3.25, 73.0),
    "MW": ('Malawi', -13.5, 34.0),
    "MX": ('Mexico', 23.0, -102.0),
    "MY": ('Malaysia', 2.5, 112.5),
    "MZ": ('Mozambique', -18.25, 35.0),
    "NA": ('Namibia', -22.0, 17.0),
    "NC": ('New Caledonia', -21.5, 165.5),
    "NE": ('Niger', 16.0, 8.0),
    "NF": ('Norfolk Island', -29.03333333, 167.95),
    "NG": ('Nigeria', 10.0, 8.0),
    "NI": ('Nicaragua', 13.0, -85.0),
    "NL": ('Netherlands', 52.5, 5.75),
    "NO": ('Norway', 62.0, 10.0),
    "NP": ('Nepal', 28.0, 84.0),
    "NR": ('Nauru', -0.53333333, 166.91666666),
    "NU": ('Niue', -19.03333333, -169.86666666),
    "NZ": ('New Zealand', -41.0, 174.0),
    "OM": ('Oman', 21.0, 57.0),
    "PA": ('Panama', 9.0, -80.0),
    "PE": ('Peru', -10.0, -76.0),
    "PF": ('French Polynesia', -15.0, -140.0),
    "PG": ('Papua New Guinea', -6.0, 147.0),
    "PH": ('Philippines', 13.0, 122.0),
    "PK": ('Pakistan', 30.0, 70.0),
    "PL": ('Poland', 52.0, 20.0),
    "PM": ('Saint Pierre and Miquelon', 46.83333333, -56.33333333),
    "PN": ('Pitcairn Islands', -25.06666666, -130.1),
    "PR": ('Puerto Rico', 18.25, -66.5),
    "PS": ('Palestine', 31.9, 35.2),
    "PT": ('Portugal', 39.5, -8.0),
    "PW": ('Palau', 7.5, 134.5),
    "PY": ('Paraguay', -23.0, -58.0),
    "QA": ('Qatar', 25.5, 51.25),
    "RE": ('Réunion', -21.15, 55.5),
    "RO": ('Romania', 46.0, 25.0),
    "RS": ('Serbia', 44.0, 21.0),
    "RU": ('Russia', 60.0, 100.0),
    "RW": ('Rwanda', -2.0, 30.0),
    "SA": ('Saudi Arabia', 25.0, 45.0),
    "SB": ('Solomon Islands', -8.0, 159.0),
    "SC": ('Seychelles', -4.58333333, 55.66666666),
    "SD": ('Sudan', 15.0, 30.0),
    "SE": ('Sweden', 62.0, 15.0),
    "SG": ('Singapore', 1.36666666, 103.8),
    "SH": ('Saint Helena, Ascension and Tristan da Cunha', -15.95, -5.72),
    "SI": ('Slovenia', 46.11666666, 14.81666666),
    "SJ": ('Svalbard and Jan Mayen', 78.0, 20.0),
    "SK": ('Slovakia', 48.66666666, 19.5),
    "SL": ('Sierra Leone', 8.5, -11.5),
    "SM": ('San Marino', 43.76666666, 12.41666666),
    "SN": ('Senegal', 14.0, -14.0),
    "SO": ('Somalia', 10.0, 49.0),
    "SR": ('Suriname', 4.0, -56.0),
    "SS": ('South Sudan', 7.0, 30.0),
    "ST": ('São Tomé and Príncipe', 1.0, 7.0),
    "SV": ('El Salvador', 13.83333333, -88.91666666),
    "SX": ('Sint Maarten', 18.033333, -63.05),
    "SY": ('Syria', 35.0, 38.0),
    "SZ": ('Eswatini', -26.5, 31.5),
    "TC": ('Turks and Caicos Islands', 21.75, -71.58333333),
    "TD": ('Chad', 15.0, 19.0),
    "TF": ('French Southern and Antarctic Lands', -49.25, 69.167),
    "TG": ('Togo', 8.0, 1.16666666),
    "TH": ('Thailand', 15.0, 100.0),
    "TJ": ('Tajikistan', 39.0, 71.0),
    "TK": ('Tokelau', -9.0, -172.0),
    "TL": ('Timor-Leste', -8.83333333, 125.91666666),
    "TM": ('Turkmenistan', 40.0, 60.0),
    "TN": ('Tunisia', 34.0, 9.0),
    "TO": ('Tonga', -20.0, -175.0),
    "TR": ('Türkiye', 39.0, 35.0),
    "TT": ('Trinidad and Tobago', 11.0, -61.0),
    "TV": ('Tuvalu', -8.0, 178.0),
    "TW": ('Taiwan', 23.5, 121.0),
    "TZ": ('Tanzania', -6.0, 35.0),
    "UA": ('Ukraine', 49.0, 32.0),
    "UG": ('Uganda', 1.0, 32.0),
    "UM": ('United States Minor Outlying Islands', 19.3, 166.633333),
    "US": ('United States', 38.0, -97.0),
    "UY": ('Uruguay', -33.0, -56.0),
    "UZ": ('Uzbekistan', 41.0, 64.0),
    "VA": ('Vatican City', 41.9, 12.45),
    "VC": ('Saint Vincent and the Grenadines', 13.25, -61.2),
    "VE": ('Venezuela', 8.0, -66.0),
    "VG": ('British Virgin Islands', 18.431383, -64.62305),
    "VI": ('United States Virgin Islands', 18.35, -64.933333),
    "VN": ('Vietnam', 16.16666666, 107.83333333),
    "VU": ('Vanuatu', -16.0, 167.0),
    "WF": ('Wallis and Futuna', -13.3, -176.2),
    "WS": ('Samoa', -13.58333333, -172.33333333),
    "XK": ('Kosovo', 42.666667, 21.166667),
    "YE": ('Yemen', 15.0, 48.0),
    "YT": ('Mayotte', -12.83333333, 45.16666666),
    "ZA": ('South Africa', -29.0, 24.0),
    "ZM": ('Zambia', -15.0, 30.0),
    "ZW": ('Zimbabwe', -20.0, 30.0),
}

_CONF_COUNTRY = re.compile(r"(?im)^\s*#\s*(?:country|location)\s*[:=]\s*([A-Za-z]{2})\s*$")
# Proton's own labels inside [Peer] / [Interface]: ``# NO-FREE#7``, ``# JP#12``,
# ``# NL-PLUS#4``, ``# US-FREE#108 (1)``. Uppercase ISO + tier token so lowercase
# words like ``no`` in prose never count as Norway.
_PEER_LABEL_COUNTRY = re.compile(r"(?m)^\s*#\s*([A-Z]{2})-(?:FREE|PLUS|BASIC|TIER\d+)#\d+\b")
_LABEL_COUNTRY = re.compile(r"(?m)^\s*#\s*([A-Z]{2})#\d+\b")
_SPLIT = re.compile(r"[^A-Za-z0-9]+")


def normalize_pin(value: object) -> str | None:
    """Return the uppercase ISO code for an explicit country pin, else None."""
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    return code if code in COUNTRIES else None


def valid_country_pin(value: object) -> bool:
    """True for an ISO country code, "auto", or an empty value."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    return text == "" or text.lower() == "auto" or normalize_pin(text) is not None


def flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code) if code in COUNTRIES else ""


def country_info(code: object) -> dict[str, object] | None:
    number = normalize_pin(code)
    if number is None:
        return None
    name, lat, lon = COUNTRIES[number]
    return {"code": number, "name": name, "lat": lat, "lon": lon, "flag": flag(number)}


def profile_country(path: object, endpoint_cache: dict[str, str] | None = None) -> str | None:
    """Country of one WireGuard profile, most reliable signal first:

    1. explicit ``# Country: XX`` comment;
    2. Proton peer label comment (``# NO-FREE#7``) — catches ``wg-no-free-7.conf``;
    3. uppercase ISO token in the filename stem (``15-US-FREE-36``);
    4. cached endpoint IP -> country lookup (``endpoint_cache``) for configs whose
       filename and comments carry no country at all.
    """
    file = Path(path)
    try:
        with file.open("r", encoding="utf-8", errors="replace") as handle:
            head = handle.read(8192)
    except OSError:
        head = ""
    explicit = _CONF_COUNTRY.search(head)
    if explicit and explicit.group(1).upper() in COUNTRIES:
        return explicit.group(1).upper()
    for pattern in (_PEER_LABEL_COUNTRY, _LABEL_COUNTRY):
        label = pattern.search(head)
        if label and label.group(1) in COUNTRIES:
            return label.group(1)
    for token in _SPLIT.split(file.stem):
        if token in COUNTRIES:
            return token
    if endpoint_cache:
        host = profile_endpoint_host(head)
        return normalize_pin(endpoint_cache.get(host)) if host else None
    return None


def profile_endpoint_host(head: str) -> str | None:
    """Endpoint hostname/IP from raw WireGuard text (uncommented lines only)."""
    in_peer = False
    for raw_line in head.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_peer = line.lower() == "[peer]"
            continue
        if in_peer and "=" in line:
            key, value = line.split("=", 1)
            if key.strip().lower() == "endpoint":
                value = value.strip()
                if value.startswith("["):
                    end = value.find("]")
                    return value[1:end] if end > 0 else None
                return value.rsplit(":", 1)[0] if ":" in value else value
    return None


def filter_profiles(files, provider_spec):
    """Restrict a provider pool to its configured country pin.

    The pin never strands the engine: when no installed profile matches, the
    full pool is returned.
    """
    files = list(files)
    pin = normalize_pin(provider_spec.get("country")) if isinstance(provider_spec, dict) else None
    if pin is None:
        return files
    matching = [file for file in files if profile_country(file) == pin]
    return matching or files
