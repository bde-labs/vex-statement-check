from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from .loader import keys, nonempty, parse_rfc3339_ns, product_key, text_fields, validate_product
from .models import InputError

STATUSES = {'not_affected', 'affected', 'fixed', 'under_investigation'}
JUSTIFICATIONS = {'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist'}
DOC_KEYS = {'@context', '@id', 'author', 'role', 'timestamp', 'last_updated', 'version', 'tooling', 'statements'}
STMT_KEYS = {'@id', 'version', 'vulnerability', 'timestamp', 'last_updated', 'products', 'status', 'supplier', 'status_notes', 'justification', 'impact_statement', 'action_statement', 'action_statement_timestamp'}


def validate(data: Dict[str, Any]) -> None:
    keys(data, DOC_KEYS, 'OpenVEX document')
    if not isinstance(data.get('@context'), str) or data.get('@context') not in ('https://openvex.dev/ns/v0.2.0', 'https://openvex.dev/ns', 'https://openvex.dev/ns/'):
        raise InputError('unsupported OpenVEX context')
    text_fields(data, ('@id', 'author', 'role', 'timestamp', 'last_updated', 'tooling'))
    if not all(nonempty(data.get(k)) for k in ('@id', 'author', 'timestamp')) or type(data.get('version')) is not int or data['version'] < 1 or not isinstance(data.get('statements'), list):
        raise InputError('invalid OpenVEX document fields')
    parse_rfc3339_ns(data['timestamp'])
    if 'last_updated' in data:
        parse_rfc3339_ns(data['last_updated'])
    for stmt in data['statements']:
        keys(stmt, STMT_KEYS, 'statement')
        text_fields(stmt, STMT_KEYS - {'version', 'vulnerability', 'products'})
        if 'version' in stmt and (type(stmt['version']) is not int or stmt['version'] < 1):
            raise InputError('invalid statement version')
        if 'vulnerability' in stmt:
            v = stmt['vulnerability']
            keys(v, ('@id', 'name', 'description', 'aliases'), 'vulnerability')
            text_fields(v, ('@id', 'name', 'description'))
            if 'aliases' in v and (not isinstance(v['aliases'], list) or any(not isinstance(x, str) for x in v['aliases'])):
                raise InputError('invalid aliases')
        if 'products' in stmt:
            if not isinstance(stmt['products'], list):
                raise InputError('invalid products')
            for product in stmt['products']:
                validate_product(product)


def product_scopes(product: Any) -> List[Tuple[str, ...]]:
    key = product_key(product)
    if not key:
        return []
    subs = product.get('subcomponents') if isinstance(product, dict) else None
    if not subs:
        return [(key,)]
    scopes: List[Tuple[str, ...]] = []
    for sub in subs:
        for child_scope in product_scopes(sub):
            scopes.append((key,) + child_scope)
    return scopes


def format_scope(scope: Tuple[str, ...]) -> str:
    return ' / '.join(scope)


def effective(stmt: Dict[str, Any], doc: Dict[str, Any], products: Optional[List[Any]]) -> List[Tuple[str, ...]]:
    values = stmt.get('products') or products or []
    scopes = set()
    for p in values:
        scopes.update(product_scopes(p))
    return sorted(scopes)


def analyze(data: Dict[str, Any], products: Optional[List[Any]], add: Callable[[str, str, str, str], None]) -> Dict[Tuple[Tuple[str, ...], str], str]:
    validate(data)
    if data['@context'] != 'https://openvex.dev/ns/v0.2.0':
        add('@context', 'context-missing-version', 'warn', 'context has no version; defaulting to v0.0.1')
    if not data['statements']:
        add('statements', 'empty-statements', 'error', 'document has no statements')
    doc_ts = parse_rfc3339_ns(data['timestamp'])
    updated = parse_rfc3339_ns(data['last_updated']) if 'last_updated' in data else None
    if updated is not None and doc_ts > updated:
        add('timestamp', 'timestamp-after-last-updated', 'warn', 'timestamp is after last_updated')
    groups = {}
    for i, stmt in enumerate(data['statements']):
        path = 'statements[{}]'.format(i)
        vuln = stmt.get('vulnerability', {}).get('name', '')
        if not nonempty(vuln):
            add(path, 'missing-vulnerability-name', 'error', 'vulnerability name is required')
        ts = doc_ts
        for field in ('timestamp', 'last_updated', 'action_statement_timestamp'):
            value = stmt.get(field, '')
            if nonempty(value):
                try:
                    parsed = parse_rfc3339_ns(value)
                    if field == 'timestamp':
                        ts = parsed
                        if updated is not None and parsed > updated:
                            add(path + '.timestamp', 'timestamp-after-last-updated', 'warn', 'timestamp is after last_updated')
                except InputError:
                    add(path + '.' + field, 'invalid-timestamp', 'error', 'invalid RFC 3339 timestamp')
                    if field == 'timestamp':
                        ts = None
        chosen = stmt.get('products') or products or []
        if not chosen:
            add(path, 'missing-products', 'error', 'statement has no products')
        def check_product_ids(product: Any, ppath: str) -> None:
            if not product_key(product):
                add(ppath, 'empty-product-id', 'error', 'product has no identifier')
            if isinstance(product, dict):
                for k, sub in enumerate(product.get('subcomponents', [])):
                    check_product_ids(sub, ppath + '.subcomponents[{}]'.format(k))
        for j, product in enumerate(chosen):
            check_product_ids(product, path + '.products[{}]'.format(j))
        status = stmt.get('status', '')
        justification = stmt.get('justification', '')
        if nonempty(justification) and justification not in JUSTIFICATIONS:
            add(path + '.justification', 'invalid-justification', 'error', 'unknown justification')
        if status not in STATUSES:
            add(path + '.status', 'invalid-status', 'error', 'unknown or missing status')
        if status == 'not_affected':
            if not nonempty(justification) and not nonempty(stmt.get('impact_statement')):
                add(path, 'not-affected-missing-reason', 'error', "status 'not_affected' requires justification or impact_statement")
            elif not nonempty(justification):
                add(path, 'impact-statement-only', 'info', 'impact_statement provided without justification')
            extra = ('action_statement', 'action_statement_timestamp')
        elif status == 'affected':
            if not nonempty(stmt.get('action_statement')):
                add(path, 'affected-missing-action', 'error', "status 'affected' requires non-empty action_statement")
            extra = ('justification', 'impact_statement')
        elif status in ('fixed', 'under_investigation'):
            extra = ('justification', 'impact_statement', 'action_statement', 'action_statement_timestamp')
        else:
            extra = ()
        for field in extra:
            if nonempty(stmt.get(field)):
                add(path + '.' + field, 'extraneous-status-field', 'extra', "{} does not belong to status '{}'".format(field, status))
        if nonempty(vuln) and status in STATUSES and ts is not None:
            for product in effective(stmt, data, products):
                groups.setdefault((product, vuln), []).append((ts, status))
    winners = {}
    for key in sorted(groups):
        entries = groups[key]
        latest = max(t for t, _ in entries)
        statuses = {s for t, s in entries if t == latest}
        if len(statuses) > 1:
            add('statements', 'status-tie-conflict', 'error', 'conflicting latest statuses for {} and {}'.format(format_scope(key[0]), key[1]))
        else:
            winners[key] = next(iter(statuses))
    return winners
