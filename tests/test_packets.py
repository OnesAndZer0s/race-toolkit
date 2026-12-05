import struct
import unittest

from librace.constants import RaceId, RaceType
from librace.packets import (
    ANCOff,
    ANCOn,
    ANCOnResponse,
    ATCommand,
    EnterBluetooth30DUT,
    EnterBluetooth40DTM,
    EnterANCMPMode,
    GetANCHybridCapability,
    GetANCHybridCapabilityResponse,
    PowerOff,
    PowerOffResponse,
    RaceHeader,
    ReadNVKey,
    ReadNVKeyResponse,
    ReadANCGain,
    ReadANCGainResponse,
    RFTestStandby,
    SetANCGain,
    SetANCGainResponse,
    WriteANCGainToNVKey,
    WriteNVKey,
    WriteNVKeyResponse,
)


class NVKeyPacketTests(unittest.TestCase):
    def test_read_nv_key_matches_application_note_example(self):
        packet = ReadNVKey(nv_id=0xF500, length=0x28)
        self.assertEqual(packet.pack().hex(), "055a0600000a00f52800")

    def test_read_nv_key_response_round_trip(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_NVKEY_READFULLKEY,
        )
        packet = ReadNVKeyResponse(header, bytes(range(40)))
        self.assertEqual(packet.pack()[2:8].hex(), "2c00000a2800")
        response = ReadNVKeyResponse.unpack(packet.pack())
        self.assertEqual(response.value, bytes(range(40)))

    def test_write_nv_key_contains_id_and_value(self):
        packet = WriteNVKey(nv_id=0x3A00, value=b"\x00")
        self.assertEqual(packet.pack().hex(), "055a0500010a003a00")

    def test_write_nv_key_response_returns_status(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_NVKEY_WRITEFULLKEY,
        )
        response = WriteNVKeyResponse.unpack(WriteNVKeyResponse(header, 0).pack())
        self.assertEqual(response.return_code, 0)


class ANCAndPowerPacketTests(unittest.TestCase):
    def test_anc_on_matches_documented_payload(self):
        packet = ANCOn(filter_coefficient_index=1, anc_mode=0, sync_mode=0)
        self.assertEqual(packet.pack().hex(), "055a0700060e000a010000")

    def test_anc_commands_encode_payload_ids_and_gain_values(self):
        self.assertEqual(ANCOff(sync_mode=2).pack().hex(), "055a0500060e000b02")
        gains = (600, -1, 0, -1500)
        expected_gains = struct.pack("<4h", *gains).hex()
        self.assertEqual(
            SetANCGain(*gains).pack().hex(), f"055a0c00060e000c{expected_gains}"
        )
        self.assertEqual(ReadANCGain().pack().hex(), "055a0400060e000d")
        self.assertEqual(
            WriteANCGainToNVKey(*gains).pack().hex(),
            f"055a0c00060e000e{expected_gains}",
        )
        self.assertEqual(GetANCHybridCapability().pack().hex(), "055a0400060e0016")
        self.assertEqual(EnterANCMPMode().pack().hex(), "055a0400060e0010")

    def test_anc_response_decodes_gain_indices(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_DSPREALTIME_ANC,
        )
        values = (600, -1, 0, -1500)
        response = SetANCGainResponse(
            header, 0, SetANCGain.PAYLOAD_ID, struct.pack("<4h", *values)
        )
        decoded = SetANCGainResponse.unpack(response.pack())
        self.assertEqual(decoded.gain_indices, (600, -1, 0, -1500))

        read_response = ReadANCGainResponse(
            header, 0, ReadANCGain.PAYLOAD_ID, struct.pack("<4h", *values)
        )
        decoded_read = ReadANCGainResponse.unpack(read_response.pack())
        self.assertEqual(decoded_read.gain_indices, (600, -1, 0, -1500))

    def test_hybrid_capability_response_decodes_support_flag(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_DSPREALTIME_ANC,
        )
        response = GetANCHybridCapabilityResponse(
            header, 0, GetANCHybridCapability.PAYLOAD_ID, b"\x01"
        )
        decoded = GetANCHybridCapabilityResponse.unpack(response.pack())
        self.assertTrue(decoded.supported)

    def test_anc_response_rejects_wrong_payload_id(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_DSPREALTIME_ANC,
        )
        response = ANCOnResponse(header, 0, GetANCHybridCapability.PAYLOAD_ID, b"")
        with self.assertRaises(ValueError):
            ANCOnResponse.unpack(response.pack())

    def test_power_off_matches_application_note_example(self):
        packet = PowerOff()
        self.assertEqual(packet.pack().hex(), "055a0300111101")

    def test_power_off_response_decodes_status(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_SYSTEM_PMUOFF_MODE,
        )
        response = PowerOffResponse.unpack(PowerOffResponse(header, 0).pack())
        self.assertEqual(response.return_code, 0)

    def test_bluetooth_rf_test_command_bytes(self):
        self.assertEqual(
            ATCommand("AT+EBTER=SET_DUT_ONLY").pack().hex(),
            "055a1900920f41542b45425445523d5345545f4455545f4f4e4c590d0a",
        )
        self.assertEqual(
            ATCommand("AT+TEST\r\n").pack(),
            ATCommand("AT+TEST").pack(),
        )
        with self.assertRaisesRegex(ValueError, "single line"):
            ATCommand("AT+ONE\nAT+TWO")

        self.assertEqual(
            RFTestStandby().pack().hex(),
            "055a1800920f41542b4254434d49543d42545f5354414e4442590d0a",
        )
        self.assertEqual(
            EnterBluetooth30DUT().pack().hex(),
            "055a1900920f41542b45425445523d5345545f4455545f4f4e4c590d0a",
        )
        self.assertEqual(
            EnterBluetooth40DTM().pack().hex(),
            "055a0e00920f41542b45425445523d300d0a",
        )

    def test_power_off_response_rejects_unrelated_packets(self):
        header = RaceHeader(
            head=0x05,
            type_=RaceType.RESPONSE,
            id_=RaceId.RACE_NVKEY_READFULLKEY,
        )
        packet = PowerOffResponse(header, 0).pack()
        with self.assertRaisesRegex(ValueError, "command ID"):
            PowerOffResponse.unpack(packet)

        header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_SYSTEM_PMUOFF_MODE,
        )
        packet = PowerOffResponse(header, 0).pack()
        with self.assertRaisesRegex(ValueError, "packet type"):
            PowerOffResponse.unpack(packet)


if __name__ == "__main__":
    unittest.main()
