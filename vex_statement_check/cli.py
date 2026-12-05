from __future__ import annotations

from typing import Any, List, NoReturn, Optional, Sequence, TextIO

import argparse
from dataclasses import asdict
import json
import sys
from . import csaf, openvex, version_diff
from .loader import detect_format, load_file, load_products_file, parse_products_data
from .models import Finding, InputError


def check_document(data: Any, *, file_label: str = '<memory>', strictness: str = 'go-vex', previous: Any = None, products: Any = None) -> List[Finding]:
    if strictness not in ('schema', 'go-vex'):
        raise InputError('invalid strictness')
    if products is not None:
        products = parse_products_data(products)
    findings = []
    def add(path: str, check_id: str, severity: str, message: str) -> None:
        if severity == 'extra':
            severity = 'error' if strictness == 'go-vex' else 'warn'
        findings.append(Finding(file_label, path, check_id, severity, message))
    fmt = detect_format(data)
    if fmt == 'csaf':
        if products is not None or previous is not None:
            raise InputError('products and previous require OpenVEX')
        csaf.analyze(data, add)
    else:
        winners = openvex.analyze(data, products, add)
        if previous is not None:
            if detect_format(previous) != 'openvex':
                raise InputError('previous must be OpenVEX')
            previous_winners = openvex.analyze(previous, products, lambda *args: None)
            version_diff.compare(data, previous, products, winners, previous_winners, add)
    return findings


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise InputError(message)


def main(argv: Optional[Sequence[str]] = None, *, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = Parser(prog='vex-statement-check', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strictness', choices=('schema', 'go-vex'), default='go-vex')
    parser.add_argument('--previous')
    parser.add_argument('--products')
    parser.add_argument('files', nargs='+')
    try:
        args = parser.parse_args(argv)
        if args.previous is not None and len(args.files) != 1:
            raise InputError('--previous requires exactly one file')
        products = load_products_file(args.products) if args.products is not None else None
        if args.previous is not None:
            previous = load_file(args.previous)
            if detect_format(previous) != 'openvex':
                raise InputError('previous must be OpenVEX')
        else:
            previous = None
        findings = []
        for path in args.files:
            findings.extend(check_document(load_file(path), file_label=path, strictness=args.strictness, previous=previous, products=products))
        summary = {s: sum(f.severity == s for f in findings) for s in ('error', 'warn', 'info')}
        code = 1 if summary['error'] else 0
        if args.json:
            print(json.dumps({'strictness': args.strictness, 'files': args.files, 'findings': [asdict(f) for f in findings], 'summary': summary, 'exit_code': code}, indent=2), file=stdout)
        else:
            for f in findings:
                print('{}: {} {} {}: {}'.format(f.file, f.path, f.check_id, f.severity, f.message), file=stdout)
        return code
    except InputError as exc:
        print('error: {}'.format(exc), file=stderr)
        return 2
