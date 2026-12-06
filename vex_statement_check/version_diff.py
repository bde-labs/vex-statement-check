from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from collections import defaultdict
from .loader import nonempty, parse_rfc3339_ns
from .openvex import effective, format_scope


def timestamp(stmt: Dict[str, Any], doc: Dict[str, Any]) -> Optional[int]:
    value = stmt.get('timestamp', '')
    try:
        return parse_rfc3339_ns(value if nonempty(value) else doc['timestamp'])
    except ValueError:
        return None


def _parse_ts_or_raw(value: Any) -> Any:
    if not nonempty(value):
        return None
    try:
        return parse_rfc3339_ns(value)
    except ValueError:
        return value


def _norm_value(value: Any) -> Any:
    if isinstance(value, str):
        return value if nonempty(value) else ''
    if isinstance(value, list):
        return [_norm_value(item) for item in value]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k in sorted(value):
            nv = _norm_value(value[k])
            if nv not in ('', None, [], {}):
                out[k] = nv
        return out
    return value


def snapshot(stmt: Dict[str, Any], doc: Dict[str, Any], products: Optional[List[Any]]) -> Tuple[Tuple[str, Any], ...]:
    normalized: Dict[str, Any] = {}
    for k, v in stmt.items():
        if k == 'timestamp':
            continue
        if k == 'last_updated':
            ts = _parse_ts_or_raw(v)
            if ts is not None:
                normalized[k] = ts
            continue
        nv = _norm_value(v)
        if nv not in ('', None, [], {}):
            normalized[k] = nv
    if 'products' not in normalized and products:
        normalized['products'] = _norm_value(products)
    normalized['timestamp'] = timestamp(stmt, doc)
    return tuple(sorted(normalized.items()))


def parts(stmt: Dict[str, Any], doc: Dict[str, Any], products: Optional[List[Any]]) -> Tuple[Any, ...]:
    def text(value: str) -> str:
        return value if nonempty(value) else ''
    return (text(stmt.get('@id', '')), text(stmt.get('vulnerability', {}).get('name', '')), tuple(effective(stmt, doc, products)), *(text(stmt.get(k, '')) for k in ('status', 'justification', 'impact_statement', 'action_statement', 'action_statement_timestamp', 'status_notes', 'supplier')), timestamp(stmt, doc))


def match_key(stmt: Dict[str, Any], doc: Dict[str, Any], products: Optional[List[Any]]) -> Tuple[Any, ...]:
    p = parts(stmt, doc, products)
    return ('id', p[0]) if nonempty(p[0]) else ('content', p[1], p[2], p[3], p[4], p[5], p[6], p[8])


def compare(current: Dict[str, Any], previous: Dict[str, Any], products: Optional[List[Any]], current_winners: Dict[Tuple[Tuple[str, ...], str], str], previous_winners: Dict[Tuple[Tuple[str, ...], str], str], add: Callable[[str, str, str, str], None]) -> None:
    if current['@id'] != previous['@id']:
        add('@id', 'document-id-changed', 'warn', 'document identifier changed')
    before = sorted((snapshot(s, previous, products) for s in previous['statements']), key=repr)
    after = sorted((snapshot(s, current, products) for s in current['statements']), key=repr)
    if current['version'] < previous['version'] or (before != after and current['version'] <= previous['version']):
        add('version', 'version-not-bumped', 'error', 'document version must increase when statements change')
    old = defaultdict(list)
    for stmt in previous['statements']:
        old[match_key(stmt, previous, products)].append(stmt)
    unmatched = []
    for i, stmt in enumerate(current['statements']):
        candidates = old[match_key(stmt, current, products)]
        if not nonempty(stmt.get('timestamp')):
            current_ts = timestamp(stmt, current)
            for j, prior in enumerate(candidates):
                if current_ts == timestamp(prior, previous):
                    candidates.pop(j)
                    break
            else:
                unmatched.append((i, stmt))
        else:
            unmatched.append((i, stmt))
    for i, stmt in unmatched:
        candidates = old[match_key(stmt, current, products)]
        if candidates:
            prior = candidates.pop(0)
            if not nonempty(stmt.get('timestamp')) and timestamp(stmt, current) != timestamp(prior, previous):
                add('statements[{}]'.format(i), 'inherited-timestamp-moved', 'error', 'inherited statement timestamp changed')
    for key in sorted(current_winners.keys() & previous_winners.keys()):
        if previous_winners[key] == 'fixed' and current_winners[key] == 'affected':
            add('statements', 'status-regression-fixed-to-affected', 'warn', 'status regressed from fixed to affected for {} and {}'.format(format_scope(key[0]), key[1]))
