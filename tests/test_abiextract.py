import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from abiextract import AbiEntry, canonical_type, keccak256, load_entries, main, rows_for

ABI = [
    {'type': 'function', 'name': 'transfer', 'inputs': [{'type': 'address'}, {'type': 'uint256'}]},
    {'type': 'event', 'name': 'Transfer', 'inputs': [{'type': 'address'}, {'type': 'address'}, {'type': 'uint256'}]},
    {'type': 'function', 'name': 'batch', 'inputs': [{'type': 'tuple[]', 'components': [{'type': 'address'}, {'type': 'uint256'}]}]},
]

class KeccakTest(unittest.TestCase):
    def test_known_selector(self):
        self.assertEqual(keccak256(b'transfer(address,uint256)')[:4].hex(), 'a9059cbb')

    def test_known_event_topic(self):
        topic = keccak256(b'Transfer(address,address,uint256)').hex()
        self.assertEqual(topic, 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef')

class EntryTest(unittest.TestCase):
    def test_tuple_array_signature(self):
        entry = AbiEntry.from_dict(ABI[2])
        self.assertIsNotNone(entry)
        self.assertEqual(entry.signature(), 'batch((address,uint256)[])')

    def test_canonical_type_plain(self):
        self.assertEqual(canonical_type({'type': 'uint256'}), 'uint256')

class LoadTest(unittest.TestCase):
    def test_load_and_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps(ABI), encoding='utf-8')
            entries = load_entries(path)
            selectors = rows_for(entries, 'function')
            events = rows_for(entries, 'event')
        self.assertEqual(selectors[0]['value'], '0xa9059cbb')
        self.assertEqual(events[0]['name'], 'Transfer')
        self.assertEqual(events[0]['value'], '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef')

class CliTest(unittest.TestCase):
    def test_selectors_text_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps(ABI), encoding='utf-8')
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([str(path), '--selectors'])
        self.assertEqual(code, 0)
        self.assertIn('0xa9059cbb  transfer(address,uint256)', out.getvalue())

    def test_sqlite_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            db = Path(tmp) / 'abi.sqlite'
            path.write_text(json.dumps(ABI), encoding='utf-8')
            with redirect_stdout(io.StringIO()):
                code = main([str(path), '--events', '--sqlite', str(db)])
            with sqlite3.connect(db) as conn:
                count = conn.execute('SELECT COUNT(*) FROM abi_entries').fetchone()[0]
        self.assertEqual(code, 0)
        self.assertEqual(count, 1)

if __name__ == '__main__':
    unittest.main()
