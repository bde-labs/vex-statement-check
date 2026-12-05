# vex-statement-check

Check OpenVEX 0.2.0 and CSAF 2.0 / 2.1 VEX documents offline for completeness and internal consistency.

[![Checks](https://github.com/bde-labs/vex-statement-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/vex-statement-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.9+, standard library only):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/vex-statement-check vex-statement-check path/to/doc.vex.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/vex-statement-check
vex-statement-check --json path/to/doc.vex.json

# Or clone and run on bundled samples
git clone https://github.com/bde-labs/vex-statement-check.git && cd vex-statement-check
python3 -B -m vex_statement_check samples/openvex-clean.json
python3 -B -m vex_statement_check samples/openvex-bad.json
python3 -B -m vex_statement_check --json samples/csaf-vex-bad.json
bash check
```

Example output on `samples/openvex-bad.json` (exits `1`; clean documents produce empty stdout and exit `0`):

```text
samples/openvex-bad.json: statements[0] not-affected-missing-reason error: status 'not_affected' requires justification or impact_statement
samples/openvex-bad.json: statements[1] affected-missing-action error: status 'affected' requires non-empty action_statement
samples/openvex-bad.json: statements[2].justification extraneous-status-field error: justification does not belong to status 'fixed'
```

## CLI options

```sh
vex-statement-check [--json] [--strictness {schema,go-vex}] [--products FILE] [--previous FILE] FILE...
```

- `--json`: emit structured JSON output with findings, summary counts, and exit code.
- `--strictness schema`: use less restrictive status-field rules (`go-vex` is the default).
- `--products FILE`: supply product inheritance data for OpenVEX documents.
- `--previous FILE`: compare a single OpenVEX document against a previous version.

## Timestamp rules

OpenVEX timestamps must be RFC 3339 date-times. A leap second (`23:59:60` UTC on the last day of a month, or the same instant in a local offset) is accepted. Like POSIX time, it compares equal to the first second of the next day.

## Exit codes

- `0`: no errors
- `1`: findings include one or more errors
- `2`: invalid input or CLI options

## Scope and non-goals

This tool checks VEX document completeness and internal consistency offline. It does **not** assess vulnerability exploitability.

## Contributing

Bug reports, fixtures, and questions are welcome via [GitHub Issues](https://github.com/bde-labs/vex-statement-check/issues) and [GitHub Discussions](https://github.com/bde-labs/vex-statement-check/discussions). Run `bash check` before opening a pull request.
