from __future__ import annotations

from typing import Any, Callable, Dict, List, Set

from collections import Counter
from .loader import keys, nonempty
from .models import InputError
from .openvex import JUSTIFICATIONS

STATUS_KEYS = ('first_affected', 'first_fixed', 'fixed', 'known_affected', 'known_not_affected', 'last_affected', 'recommended', 'under_investigation')


def array(value: Any, name: str) -> List[Any]:
    if not isinstance(value, list):
        raise InputError(name + ' must be an array')
    return value


def strings(value: Any, name: str) -> List[str]:
    result = array(value, name)
    if any(not nonempty(x) for x in result):
        raise InputError(name + ' must contain non-empty strings')
    return result


def objects(value: Any, name: str) -> List[Dict[str, Any]]:
    result = array(value, name)
    if any(not isinstance(x, dict) for x in result):
        raise InputError(name + ' must contain objects')
    return result


def collect_declared_products(tree: Dict[str, Any]) -> Set[str]:
    declared: Set[str] = set()
    for fpn in objects(tree.get('full_product_names', []), 'full_product_names'):
        pid = fpn.get('product_id')
        if not nonempty(pid):
            raise InputError('invalid product_id')
        declared.add(pid)
    stack = list(objects(tree.get('branches', []), 'branches'))
    while stack:
        branch = stack.pop()
        if 'product' in branch:
            prod = branch['product']
            if not isinstance(prod, dict) or not nonempty(prod.get('product_id')):
                raise InputError('invalid branch product')
            declared.add(prod['product_id'])
        if 'branches' in branch:
            stack.extend(objects(branch['branches'], 'branches'))
    for rel in objects(tree.get('relationships', []), 'relationships'):
        fpn = rel.get('full_product_name')
        if not isinstance(fpn, dict) or not nonempty(fpn.get('product_id')):
            raise InputError('invalid relationship full_product_name')
        declared.add(fpn['product_id'])
    return declared


def analyze(data: Dict[str, Any], add: Callable[[str, str, str, str], None]) -> None:
    keys(data, ('document', 'product_tree', 'vulnerabilities'), 'CSAF document')
    if set(data) != {'document', 'product_tree', 'vulnerabilities'} or not isinstance(data['document'], dict) or not isinstance(data['product_tree'], dict):
        raise InputError('missing CSAF document fields')
    doc = data['document']
    version = doc.get('csaf_version')
    if doc.get('category') != 'csaf_vex' or not isinstance(version, str) or version not in ('2.0', '2.1'):
        raise InputError('unsupported CSAF category or version')
    if version == '2.1':
        add('document.csaf_version', 'csaf-version-cs01', 'info', 'CSAF 2.1 is a Committee Specification')
    tree = data['product_tree']
    declared = collect_declared_products(tree)
    for r_idx, rel in enumerate(objects(tree.get('relationships', []), 'relationships')):
        for ref_key in ('product_reference', 'relates_to_product_reference'):
            if ref_key in rel:
                ref_val = rel[ref_key]
                if not nonempty(ref_val):
                    raise InputError('invalid ' + ref_key)
                if ref_val not in declared:
                    add('product_tree.relationships[{}].{}'.format(r_idx, ref_key), 'csaf-unknown-product-id', 'error', "unknown product '{}'".format(ref_val))
    groups = {}
    for g_idx, group in enumerate(objects(tree.get('product_groups', []), 'product_groups')):
        gid = group.get('group_id')
        if not nonempty(gid):
            raise InputError('invalid group_id')
        pids = tuple(strings(group.get('product_ids', []), 'product_ids'))
        groups[gid] = pids
        for pid in sorted(set(pids) - declared):
            add('product_tree.product_groups[{}]'.format(g_idx), 'csaf-unknown-product-id', 'error', "unknown product '{}'".format(pid))
    vulns = objects(data['vulnerabilities'], 'vulnerabilities')
    if not vulns:
        add('vulnerabilities', 'csaf-empty-vulnerabilities', 'error', 'document has no vulnerabilities')
    for i, vuln in enumerate(vulns):
        base = 'vulnerabilities[{}]'.format(i)
        ids = objects(vuln.get('ids', []), 'ids')
        notes = objects(vuln.get('notes', []), 'notes')
        if not nonempty(vuln.get('cve')) and not any(nonempty(x.get('system_name')) and nonempty(x.get('text')) for x in ids):
            add(base, 'csaf-missing-vuln-id', 'error', 'vulnerability needs an identifier')
        if not any(nonempty(x.get('category')) and nonempty(x.get('text')) for x in notes):
            add(base, 'csaf-missing-vuln-notes', 'error', 'vulnerability needs notes')
        status = vuln.get('product_status', {})
        if not isinstance(status, dict):
            raise InputError('invalid product_status')
        for k in STATUS_KEYS:
            if k in status:
                pids = strings(status[k], k)
                for pid in sorted(set(pids) - declared):
                    add('{}.product_status.{}'.format(base, k), 'csaf-unknown-product-id', 'error', "unknown product '{}'".format(pid))
        for field in ('scores', 'metrics'):
            for j, entry in enumerate(objects(vuln.get(field, []), field)):
                pids = strings(entry.get('products', []), 'products')
                for pid in sorted(set(pids) - declared):
                    add('{}.{}[{}].products'.format(base, field, j), 'csaf-unknown-product-id', 'error', "unknown product '{}'".format(pid))
        if not any(status.get(k) for k in ('fixed', 'known_affected', 'known_not_affected', 'under_investigation')):
            add(base + '.product_status', 'csaf-missing-vex-product-status', 'error', 'vulnerability needs VEX product status')
        sets = [set().union(*(set(status.get(k, [])) for k in group)) for group in (('first_affected', 'known_affected', 'last_affected'), ('known_not_affected',), ('first_fixed', 'fixed'), ('under_investigation',))]
        for product in sorted(set().union(*sets)):
            if sum(product in s for s in sets) >= 2:
                add(base + '.product_status', 'csaf-contradicting-status', 'error', "product '{}' has conflicting statuses".format(product))
        def expand(item: Dict[str, Any], path: str) -> Set[str]:
            pids = set(strings(item.get('product_ids', []), 'product_ids'))
            for pid in sorted(pids - declared):
                add(path, 'csaf-unknown-product-id', 'error', "unknown product '{}'".format(pid))
            result = set(pids)
            for gid in strings(item.get('group_ids', []), 'group_ids'):
                if gid not in groups:
                    add(path, 'csaf-unknown-group-id', 'error', "unknown group '{}'".format(gid))
                else:
                    result.update(groups[gid])
            return result
        impact, action = set(), set()
        counts = Counter()
        for field in ('flags', 'threats', 'remediations'):
            for j, item in enumerate(objects(vuln.get(field, []), field)):
                path = '{}.{}[{}]'.format(base, field, j)
                covered = expand(item, path)
                if field == 'flags':
                    label = item.get('label')
                    if isinstance(label, str) and label in JUSTIFICATIONS:
                        impact.update(covered)
                        counts.update(covered)
                    else:
                        add(path + '.label', 'csaf-invalid-flag-label', 'error', 'invalid flag label')
                elif field == 'threats' and item.get('category') == 'impact' and nonempty(item.get('details')):
                    impact.update(covered)
                elif field == 'remediations':
                    categories = {'mitigation', 'no_fix_planned', 'none_available', 'vendor_fix', 'workaround'}
                    if version == '2.1':
                        categories.update(('fix_planned', 'optional_patch'))
                    if isinstance(item.get('category'), str) and item.get('category') in categories and nonempty(item.get('details')):
                        action.update(covered)
        for product in sorted(set(status.get('known_not_affected', [])) - impact):
            add(base + '.product_status.known_not_affected', 'csaf-missing-impact', 'error', "known_not_affected product '{}' lacks a justification flag or impact threat".format(product))
        for product in sorted(set(status.get('known_affected', [])) - action):
            add(base + '.product_status.known_affected', 'csaf-missing-action', 'error', "known_affected product '{}' lacks a remediation".format(product))
        for product in sorted(counts):
            if counts[product] >= 2:
                add(base + '.flags', 'csaf-multiple-flags', 'error', "product '{}' has multiple justification flags".format(product))
