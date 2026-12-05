from __future__ import annotations

from typing import Any, Dict, Iterable, List, NoReturn, Tuple

import calendar
import datetime
import json
import re
from .models import InputError


def parse_json_strict(text: str) -> Any:
    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result = {}
        for key, value in items:
            if key in result:
                raise InputError('duplicate key: ' + key)
            result[key] = value
        return result
    def constant(value: str) -> NoReturn:
        raise InputError('invalid JSON constant: ' + value)
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, TypeError) as exc:
        raise InputError(str(exc)) from exc


def load_file(path: str) -> Any:
    try:
        with open(path, encoding='utf-8') as stream:
            return parse_json_strict(stream.read())
    except (OSError, UnicodeError) as exc:
        raise InputError(str(exc)) from exc


_EPOCH_ORDINAL = datetime.date(1970, 1, 1).toordinal()


def _is_last_day_of_month(ordinal: int) -> bool:
    # Integer check, so the year 1 and year 9999 edges cannot overflow.
    # An offset can move a year-1 local time to ordinal 0, which is
    # 31 December of year 0 in the proleptic Gregorian calendar.
    if ordinal == 0:
        return True
    day = datetime.date.fromordinal(ordinal)
    return day.day == calendar.monthrange(day.year, day.month)[1]


def parse_rfc3339_ns(value: str) -> int:
    if not isinstance(value, str):
        raise InputError('timestamp must be a string')
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?([Zz]|[+-][0-9]{2}:[0-9]{2})', value)
    if not m:
        raise InputError('invalid RFC 3339 timestamp')
    year, month, day, hour, minute, second = map(int, m.group(1, 2, 3, 4, 5, 6))
    zone = m.group(8)
    # RFC 3339 section 5.7 allows second 60 for a leap second. Python's
    # datetime rejects it, so parse it as second 59 and add one second after.
    leap = second == 60
    try:
        dt = datetime.datetime(year, month, day, hour, minute, 59 if leap else second)
        offset = 0
        if zone not in ('Z', 'z'):
            oh, om = int(zone[1:3]), int(zone[4:6])
            if oh > 23 or om > 59:
                raise ValueError('invalid offset')
            offset = (oh * 60 + om) * 60 * (1 if zone[0] == '+' else -1)
        delta = dt - datetime.datetime(1970, 1, 1)
        seconds = (delta.days * 86400 + delta.seconds) - offset
        if leap:
            # A leap second is only valid as the last second of a UTC month
            # (23:59:60 UTC). Like POSIX time, it maps to the next second.
            days, second_of_day = divmod(seconds, 86400)
            if second_of_day != 86399 or not _is_last_day_of_month(_EPOCH_ORDINAL + days):
                raise ValueError('invalid leap second')
            seconds += 1
        return seconds * 1000000000 + int((m.group(7) or '').ljust(9, '0'))
    except (ValueError, OverflowError) as exc:
        raise InputError('invalid RFC 3339 timestamp') from exc


def detect_format(data: Any) -> str:
    if not isinstance(data, dict) or ('@context' in data) == ('document' in data):
        raise InputError('document must identify exactly one format')
    return 'openvex' if '@context' in data else 'csaf'


def nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def keys(obj: Any, allowed: Iterable[str], label: str) -> None:
    if not isinstance(obj, dict) or set(obj) - set(allowed):
        raise InputError('invalid ' + label)


def text_fields(obj: Dict[str, Any], fields: Iterable[str]) -> None:
    for field in fields:
        if field in obj and not isinstance(obj[field], str):
            raise InputError(field + ' must be a string')


def validate_product(product: Any) -> None:
    keys(product, ('@id', 'identifiers', 'hashes', 'subcomponents'), 'product')
    text_fields(product, ('@id',))
    if 'identifiers' in product:
        keys(product['identifiers'], ('purl', 'cpe22', 'cpe23'), 'identifiers')
        text_fields(product['identifiers'], ('purl', 'cpe22', 'cpe23'))
    if 'hashes' in product and (not isinstance(product['hashes'], dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in product['hashes'].items())):
        raise InputError('invalid hashes')
    if 'subcomponents' in product:
        if not isinstance(product['subcomponents'], list):
            raise InputError('invalid subcomponents')
        for child in product['subcomponents']:
            validate_product(child)


def product_key(product: Any) -> str:
    if isinstance(product, str):
        return product if nonempty(product) else ''
    for value in [product.get('@id', '')] + [product.get('identifiers', {}).get(k, '') for k in ('purl', 'cpe23', 'cpe22')]:
        if nonempty(value):
            return value
    return ''


def parse_products_data(data: Any) -> List[Any]:
    if isinstance(data, dict):
        keys(data, ('products',), 'products wrapper')
        data = data.get('products')
    if not isinstance(data, list) or not data:
        raise InputError('products must be a non-empty list')
    for product in data:
        if isinstance(product, dict):
            validate_product(product)
            if not product_key(product):
                raise InputError('product needs an identifier')
        elif not nonempty(product):
            raise InputError('invalid product')
    return data


def load_products_file(path: str) -> List[Any]:
    return parse_products_data(load_file(path))
