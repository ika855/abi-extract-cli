# abi-extract-cli

`abi-extract-cli` reads an Ethereum ABI JSON file and prints the 4-byte function selectors or the 32-byte event topics. It is a small learning project built with the Python standard library.

## Quick start

Clone the repository and run the script from the project root.

```sh
git clone https://github.com/ika855/abi-extract-cli.git
cd abi-extract-cli
python abiextract.py token.abi.json --selectors
```

Sample selector output:

```text
0xa9059cbb  transfer(address,uint256)
```

Sample event output:

```sh
python abiextract.py token.abi.json --events
```

```text
0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef  Transfer(address,address,uint256)
```

## What it does

- Parses function and event entries from an ABI array.
- Builds the canonical signature, including tuple components.
- Computes Keccak-256 locally with no third-party packages.
- Prints selectors for functions and topics for events.
- Can write the same rows to a SQLite database.

## Options

```text
python abiextract.py ABI_FILE --selectors
python abiextract.py ABI_FILE --events
python abiextract.py ABI_FILE --selectors --json
python abiextract.py ABI_FILE --events --sqlite abi.sqlite
```

`--selectors` and `--events` are mutually exclusive. `--json` prints a list of records with `kind`, `name`, `signature`, and `value`. `--sqlite` stores the same records in an `abi_entries` table.

## Output format

Text output is one row per line:

```text
VALUE  SIGNATURE
```

JSON output is a list of objects. The `value` field is a 4-byte selector for functions and a 32-byte topic for events. Both include the `0x` prefix.

## Development and tests

The project uses only the Python standard library. Run the test suite with:

```sh
python -m unittest discover -s tests -v
```

The tests cover known selector and topic values, tuple signatures, JSON loading, CLI text output, and SQLite export.

## Limits

The extractor reads ABI JSON only. It does not fetch ABIs from a node or block explorer. Anonymous events are parsed but still get a topic based on their signature. Malformed ABI roots return exit code 2 with a short error message.
