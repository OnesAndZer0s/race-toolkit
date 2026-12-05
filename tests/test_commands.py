import asyncio
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from librace.commands import (
    _build_packet,
    command_book_list,
    command_packet,
    parse_args,
)
from librace.packets import EnterBluetooth30DUT, EnterBluetooth40DTM, RFTestStandby


class PacketCommandTests(unittest.TestCase):
    def parse_packet_args(self, *arguments):
        with patch.object(sys, "argv", ["race_toolkit.py", "packet", *arguments]):
            return parse_args()

    def test_power_off_packet_command(self):
        args = self.parse_packet_args("--id", "RACE_SYSTEM_PMUOFF_MODE")
        self.assertEqual(_build_packet(args).pack().hex(), "055a0300111101")

    def test_nvkey_read_packet_command(self):
        args = self.parse_packet_args(
            "--id",
            "RACE_NVKEY_READFULLKEY",
            "--nv-id",
            "F500",
            "--length",
            "28",
        )
        self.assertEqual(_build_packet(args).pack().hex(), "055a0600000a00f52800")

    def test_nvkey_write_packet_command(self):
        args = self.parse_packet_args(
            "--id",
            "RACE_NVKEY_WRITEFULLKEY",
            "--nv-id",
            "3A00",
            "--nv-value",
            "00 ff",
        )
        self.assertEqual(_build_packet(args).pack().hex(), "055a0600010a003a00ff")

    def test_anc_packet_command(self):
        args = self.parse_packet_args(
            "--id",
            "ANC_ON",
            "--filter-index",
            "0x01",
            "--anc-mode",
            "0x04",
            "--sync-mode",
            "1",
        )
        self.assertEqual(_build_packet(args).pack().hex(), "055a0700060e000a010401")

    def test_generic_at_packet_command(self):
        args = self.parse_packet_args(
            "--id", "RACE_AT_COMMAND", "--at-command", "AT+EBTER=SET_DUT_ONLY"
        )
        self.assertEqual(
            _build_packet(args).pack().hex(),
            "055a1900920f41542b45425445523d5345545f4455545f4f4e4c590d0a",
        )

    def test_other_anc_packet_commands(self):
        for command_id, payload_id in (
            ("ANC_OFF", 0x0B),
            ("ANC_READ_GAIN", 0x0D),
            ("ANC_HYBRID_CAPABILITY", 0x16),
            ("ANC_ENTER_MP_MODE", 0x10),
        ):
            with self.subTest(command_id=command_id):
                args = self.parse_packet_args("--id", command_id)
                self.assertEqual(_build_packet(args).payload[1], payload_id)

        gain_options = (
            "--gain-ff-l",
            "600",
            "--gain-fb-l",
            "-100",
            "--gain-ff-r",
            "600",
            "--gain-fb-r",
            "-100",
        )
        for command_id, payload_id in (
            ("ANC_SET_GAIN", 0x0C),
            ("ANC_WRITE_GAIN", 0x0E),
        ):
            with self.subTest(command_id=command_id):
                args = self.parse_packet_args("--id", command_id, *gain_options)
                self.assertEqual(_build_packet(args).payload[1], payload_id)

    def test_nvkey_read_requires_parameters(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            self.parse_packet_args("--id", "RACE_NVKEY_READFULLKEY")

    def test_nvkey_write_requires_value(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            self.parse_packet_args("--id", "RACE_NVKEY_WRITEFULLKEY", "--nv-id", "3A00")

    def test_invalid_anc_values_are_rejected(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            self.parse_packet_args("--id", "ANC_OFF", "--sync-mode", "3")

        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            self.parse_packet_args(
                "--id",
                "ANC_SET_GAIN",
                "--gain-ff-l",
                "32768",
                "--gain-fb-l",
                "0",
                "--gain-ff-r",
                "0",
                "--gain-fb-r",
                "0",
            )

    def test_rf_test_modes_send_standby_then_mode_without_waiting(self):
        for command_id, mode_packet in (
            ("BT_3_0_DUT", EnterBluetooth30DUT()),
            ("BT_4_0_DTM", EnterBluetooth40DTM()),
        ):
            with self.subTest(command_id=command_id):
                args = self.parse_packet_args("--id", command_id)
                race = AsyncMock()
                asyncio.run(command_packet(race, args))

                self.assertEqual(
                    [entry.args[0].pack() for entry in race.send.await_args_list],
                    [RFTestStandby().pack(), mode_packet.pack()],
                )
                race.send_sync.assert_not_awaited()

    def test_generic_at_command_sends_without_waiting(self):
        args = self.parse_packet_args(
            "--id", "RACE_AT_COMMAND", "--at-command", "AT+TEST"
        )
        race = AsyncMock()
        asyncio.run(command_packet(race, args))

        self.assertEqual(
            race.send.await_args.args[0].pack(),
            _build_packet(args).pack(),
        )
        race.send_sync.assert_not_awaited()

    def test_command_book_list_includes_command_names_and_request_ids(self):
        xml = """\
<CommandBook>
  <RAW_COMMAND><RequestFormat><data type="uint8_array" /></RequestFormat></RAW_COMMAND>
  <RACE_READ><RequestFormat><race_id type="uint16" value="0x1234" /></RequestFormat></RACE_READ>
  <RACE_DYNAMIC><RequestFormat><packet_id type="uint16" /></RequestFormat></RACE_DYNAMIC>
</CommandBook>
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "command_dut.xml"
            path.write_text(xml)
            output = StringIO()
            with redirect_stdout(output):
                command_book_list(str(path))

        self.assertIn("RAW_COMMAND", output.getvalue())
        self.assertIn("RACE_READ", output.getvalue())
        self.assertIn("race_id=0x1234", output.getvalue())
        self.assertIn("packet_id=<dynamic>", output.getvalue())


if __name__ == "__main__":
    unittest.main()
