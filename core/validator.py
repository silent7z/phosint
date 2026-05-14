from __future__ import annotations

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberType, geocoder

from phosint.core.models import LineType, NumberMeta

_TYPE_MAP = {
    PhoneNumberType.MOBILE: LineType.MOBILE,
    PhoneNumberType.FIXED_LINE: LineType.FIXED,
    PhoneNumberType.FIXED_LINE_OR_MOBILE: LineType.MOBILE,
    PhoneNumberType.VOIP: LineType.VOIP,
    PhoneNumberType.TOLL_FREE: LineType.TOLL_FREE,
    PhoneNumberType.PREMIUM_RATE: LineType.PREMIUM,
    PhoneNumberType.SHARED_COST: LineType.SHARED_COST,
}


class InvalidNumberError(ValueError):
    pass


def parse(raw: str, default_region: str = "FR") -> NumberMeta:
    raw = raw.strip()
    if not raw:
        raise InvalidNumberError("empty input")

    try:
        parsed = phonenumbers.parse(raw, default_region)
    except NumberParseException as exc:
        raise InvalidNumberError(str(exc)) from exc

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    iso = phonenumbers.region_code_for_number(parsed) or default_region

    ntype = phonenumbers.number_type(parsed)
    line_type = _TYPE_MAP.get(ntype, LineType.UNKNOWN)

    region = geocoder.description_for_number(parsed, "fr") or None

    return NumberMeta(
        raw=raw,
        e164=e164,
        national=national,
        country_code=parsed.country_code,
        country_iso=iso,
        is_valid=is_valid,
        is_possible=is_possible,
        line_type=line_type,
        region=region,
    )
