import json
import math
import tempfile
import unittest
from pathlib import Path

import server
import cli_utils


def valid_packet(**overrides):
    packet = {
        "hostname": "station",
        "seq": 1,
        "timestamp": 1000.0,
        "temp": 20.0,
        "humidity": 50.0,
        "wind_speed": 10.0,
    }
    packet.update(overrides)
    return packet


class ParsePayloadTests(unittest.TestCase):
    def test_valid_packet_is_accepted(self):
        payload = server.parse_payload(json.dumps(valid_packet()).encode())
        self.assertEqual(payload, valid_packet())

    def test_missing_hostname_defaults_to_unknown(self):
        packet = valid_packet()
        del packet["hostname"]
        payload = server.parse_payload(json.dumps(packet).encode())
        self.assertEqual(payload["hostname"], "unknown")

    def test_rejects_malformed_packets(self):
        bad_inputs = [
            b"\xff\xfe",
            b"not json",
            b"[]",
            b"null",
            b'"text"',
            json.dumps(valid_packet(hostname=[])).encode(),
            json.dumps({"hostname": "partial"}).encode(),
            json.dumps({}).encode(),
            json.dumps(valid_packet(temp="hot")).encode(),
            json.dumps(valid_packet(seq=True)).encode(),
            json.dumps(valid_packet(seq=1.5)).encode(),
            json.dumps(valid_packet(timestamp=math.nan)).encode(),
            json.dumps(valid_packet(humidity=math.inf)).encode(),
        ]
        for data in bad_inputs:
            with self.subTest(data=data):
                self.assertIsNone(server.parse_payload(data))


class AggregateWindowTests(unittest.TestCase):
    def test_duplicate_sequences_are_deduplicated(self):
        packets = [
            valid_packet(seq=1, temp=10.0),
            valid_packet(seq=1, temp=99.0),
            valid_packet(seq=3, temp=30.0),
        ]
        rows = server.aggregate_window({"station": packets}, window_end=1005.0)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["packets_expected"], 3)
        self.assertEqual(row["packets_received"], 2)
        self.assertEqual(row["loss_percentage"], 33.33)
        self.assertEqual(row["temp_avg"], 20.0)
        self.assertEqual(row["temp_max"], 30.0)

    def test_loss_percentage_is_clamped_to_valid_range(self):
        packets = [valid_packet(seq=5), valid_packet(seq=5)]
        row = server.aggregate_window({"station": packets}, window_end=1001.0)[0]
        self.assertEqual(row["loss_percentage"], 0.0)

    def test_future_timestamp_does_not_produce_negative_latency(self):
        packets = [valid_packet(timestamp=1060.0)]
        row = server.aggregate_window({"station": packets}, window_end=1000.0)[0]
        self.assertEqual(row["avg_latency_ms"], 0.0)


class CsvTests(unittest.TestCase):
    def test_init_csv_overwrites_existing_file_with_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "telemetry.csv"
            csv_path.write_text("old data\n")
            old_file = server.CSV_FILE
            server.CSV_FILE = str(csv_path)
            try:
                server.init_csv()
                text = csv_path.read_text()
                self.assertEqual(text.splitlines(), [",".join(server.CSV_COLUMNS)])
                self.assertNotIn("old data", text)

                server.append_csv_rows([{column: "" for column in server.CSV_COLUMNS}])
                server.init_csv()
                self.assertEqual(len(csv_path.read_text().splitlines()), 1)
            finally:
                server.CSV_FILE = old_file


class CliValidationTests(unittest.TestCase):
    def test_port_number_accepts_valid_ports(self):
        self.assertEqual(cli_utils.port_number("1"), 1)
        self.assertEqual(cli_utils.port_number("65535"), 65535)

    def test_port_number_rejects_invalid_ports(self):
        for value in ("0", "-1", "65536", "70000", "abc"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    cli_utils.port_number(value)

    def test_psk_key_rejects_empty_and_too_long_keys(self):
        with self.assertRaises(Exception):
            cli_utils.psk_key("")
        with self.assertRaises(Exception):
            cli_utils.psk_key("a" * 33)
        self.assertEqual(cli_utils.psk_key("my_secret_key"), "my_secret_key")


if __name__ == "__main__":
    unittest.main()
