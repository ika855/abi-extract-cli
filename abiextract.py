'''Extract function selectors and event topics from Ethereum ABI JSON.'''
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

MASK = (1 << 64) - 1
ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

def _rotl(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & MASK

def _keccak_f(state: list[int]) -> None:
    for rc in RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc

def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        _keccak_f(state)
    return b''.join(state[i].to_bytes(8, 'little') for i in range(4))

def canonical_type(param: dict[str, Any]) -> str:
    type_name = str(param.get('type', ''))
    if type_name.startswith('tuple'):
        components = param.get('components', [])
        inner = ','.join(canonical_type(item) for item in components if isinstance(item, dict))
        return f'({inner}){type_name[5:]}'
    return type_name

@dataclass(frozen=True)
class AbiEntry:
    kind: str
    name: str
    inputs: tuple[dict[str, Any], ...] = ()
    anonymous: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> AbiEntry | None:
        kind = raw.get('type')
        name = raw.get('name')
        if kind not in {'function', 'event'} or not isinstance(name, str) or not name:
            return None
        inputs = raw.get('inputs', [])
        if not isinstance(inputs, list):
            inputs = []
        clean = tuple(item for item in inputs if isinstance(item, dict))
        return cls(kind=kind, name=name, inputs=clean, anonymous=bool(raw.get('anonymous', False)))

    def signature(self) -> str:
        joined = ','.join(canonical_type(item) for item in self.inputs)
        return f'{self.name}({joined})'

    def fingerprint(self) -> str:
        digest = keccak256(self.signature().encode('utf-8'))
        if self.kind == 'function':
            return '0x' + digest[:4].hex()
        return '0x' + digest.hex()

def load_entries(path: Path) -> list[AbiEntry]:
    with path.open(encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError('ABI root must be a JSON array')
    entries = []
    for raw in data:
        if isinstance(raw, dict):
            entry = AbiEntry.from_dict(raw)
            if entry is not None:
                entries.append(entry)
    return entries

def rows_for(entries: Sequence[AbiEntry], kind: str) -> list[dict[str, str]]:
    rows = []
    for entry in entries:
        if entry.kind == kind:
            rows.append({
                'kind': entry.kind,
                'name': entry.name,
                'signature': entry.signature(),
                'value': entry.fingerprint(),
            })
    return rows

def write_sqlite(path: Path, rows: Sequence[dict[str, str]]) -> None:
    with sqlite3.connect(str(path)) as conn:
        conn.execute(
            'CREATE TABLE IF NOT EXISTS abi_entries ('
            'kind TEXT NOT NULL, name TEXT NOT NULL, signature TEXT NOT NULL, '
            'value TEXT NOT NULL, PRIMARY KEY (kind, signature))'
        )
        conn.executemany(
            'INSERT OR REPLACE INTO abi_entries (kind, name, signature, value) '
            'VALUES (:kind, :name, :signature, :value)',
            rows,
        )

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='abiextract', description='Extract selectors and event topics from an ABI JSON file.')
    parser.add_argument('abi_file', type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--selectors', action='store_true', help='print function selectors')
    group.add_argument('--events', action='store_true', help='print event topics')
    parser.add_argument('--json', action='store_true', help='print JSON records instead of text lines')
    parser.add_argument('--sqlite', type=Path, help='write records to this SQLite database')
    return parser

def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        entries = load_entries(args.abi_file)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    kind = 'function' if args.selectors else 'event'
    rows = rows_for(entries, kind)
    if args.sqlite:
        write_sqlite(args.sqlite, rows)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(row['value'] + '  ' + row['signature'])
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
