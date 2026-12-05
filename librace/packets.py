import logging
import struct
from librace.constants import RaceId, RaceType
from librace.util import fota_checksum


class RaceHeader:
    """Represents the header of a RACE packet."""

    FORMAT = (
        "<BBHH"  # head (1 byte) + type (1 byte) + length (2 byte) + cmd id (2 byte)
    )
    SIZE = struct.calcsize(FORMAT)

    def __init__(self, head: int, type_: int, id_: int, length: int = 0):
        self.head = head
        self.type = type_
        self.length = length
        self.id = id_

    def pack(self):
        """Serialize the header into bytes."""
        return struct.pack(self.FORMAT, self.head, self.type, self.length, self.id)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into a RaceHeader instance."""
        if len(data) < cls.SIZE:
            raise ValueError("Data too short for RaceHeader")
        head, type_, length, id_ = struct.unpack(cls.FORMAT, data[: cls.SIZE])
        return cls(head, type_, id_, length)

    def __str__(self):
        s = f"head: {self.head}, type: {self.type:#02x}, length: {self.length:#04x}, id: {self.id:#04x}"
        return s


class RacePacket:
    """Represents a full RACE protocol packet, including header and payload."""

    def __init__(self, header: RaceHeader, payload: bytes = b""):
        self.header = header
        self.payload = payload
        self.header.length = len(payload) + 2  # length includes the cmd ID field

    def pack(self):
        """Serialize the packet to bytes."""
        return self.header.pack() + self.payload

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into a RacePacket instance."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        return cls(header, payload)


def _unpack_packet_payload(data: bytes):
    header = RaceHeader.unpack(data)
    if header.length < 2:
        raise ValueError("RACE packet length is shorter than its command ID")

    payload_length = header.length - 2
    payload = data[RaceHeader.SIZE : RaceHeader.SIZE + payload_length]
    if len(payload) != payload_length:
        raise ValueError("Data too short for declared RACE packet length")
    return header, payload


class ReadFlashPage(RacePacket):
    """Represents a RACE message that reads a flash page."""

    def __init__(self, address: int, size: int = 0x100, storage_type: int = 0):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_STORAGE_PAGE_READ,
        )
        payload = (
            bytes([storage_type]) + bytes([size >> 8]) + struct.pack("<I", address)
        )
        super().__init__(race_header, payload)


class ReadFlashPageResponse(RacePacket):
    """Represents a RACE message that contains a flash page."""

    PREAMBLE_FORMAT = "<BBBBI"  # return_code (1 byte) + storage_type (1 byte) + 0x00 (1 byte) + uninitialised (1 byte) +  read_adress (2 byte)
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(
        self,
        header: RaceHeader,
        return_code: int,
        storage_type: int,
        page_address: int,
        page_data: bytes,
    ):
        self.header = header
        self.page_data = page_data
        self.page_address = page_address
        self.return_code = return_code
        self.storage_type = storage_type
        payload = (
            struct.pack(
                self.PREAMBLE_FORMAT, return_code, storage_type, 0, 0, page_address
            )
            + page_data
        )
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into an instance."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        page_data = payload[cls.PREAMBLE_SIZE : cls.PREAMBLE_SIZE + header.length]
        return_code, storage_type, _, _, page_address = struct.unpack(
            ReadFlashPageResponse.PREAMBLE_FORMAT, payload[:8]
        )
        return cls(header, return_code, storage_type, page_address, page_data)


class ReturnCodeResponse(RacePacket):
    """Represents a RACE response message that just returns a one byte return code."""

    PREAMBLE_FORMAT = "<B"  # return_code (1 byte)
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(self, header: RaceHeader, return_code: int):
        self.header = header
        self.return_code = return_code
        payload = struct.pack(self.PREAMBLE_FORMAT, return_code)
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into an instance."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        return_code = struct.unpack(cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE])[
            0
        ]
        return cls(header, return_code)


class WriteFlashPage(RacePacket):
    """Represents a RACE message that writes a flash page (0x100)."""

    PREAMBLE_FORMAT = "<BB"  # storage_type (1 byte) + num. of pages (1 byte) +
    PAGE_FORMAT = "<BI"  # n * [crc (1 byte) + address (4 bytes) + data]
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(self, start_address: int, data: bytes, storage_type: int = 0):
        if len(data) % 0x100 != 0:
            logging.error(
                f"Length of data must be a multiple of 0x100 (is {hex(len(data))})."
            )
            return None

        num_pages = int(len(data) / 0x100)

        pages = [data[i : i + 0x100] for i in range(0, len(data), 0x100)]
        payload = b""
        for i, page in enumerate(pages):
            checksum = fota_checksum(page)
            address = start_address + (i * 0x100)
            payload += struct.pack(self.PAGE_FORMAT, checksum, address) + page

        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_STORAGE_PAGE_PROGRAM,
        )
        preamble = struct.pack(self.PREAMBLE_FORMAT, storage_type, num_pages)
        payload = preamble + payload
        super().__init__(race_header, payload)


class WriteFlashPageResponse(RacePacket):
    """Writa Flash Page Response"""

    PREAMBLE_FORMAT = "<BBBI"  # return_code? (1 byte) + ??? (1 byte) + num pages? (1 byte) + addr (4 bytes)
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(self, header: RaceHeader, return_code: int, num_pages: int, addr: int):
        self.header = header
        self.return_code = return_code
        self.num_pages = num_pages
        self.addr = addr
        payload = struct.pack(self.PREAMBLE_FORMAT, return_code, 0x00, num_pages, addr)
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        return_code, _, num_pages, addr = struct.unpack(
            cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE]
        )
        return cls(header, return_code, num_pages, addr)


class ErasePartition(RacePacket):
    """Erase FOTA Flash area"""

    PREAMBLE_FORMAT = (
        "<BII"  # storage_type (1 byte) + length (4 bytes) address (4 bytes)
    )
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(self, address: int, length: int, storage_type: int = 0):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_STORAGE_PARTITION_ERASE,
        )
        payload = struct.pack(self.PREAMBLE_FORMAT, storage_type, length, address)
        super().__init__(race_header, payload)


class ErasePartitionReponse(ReturnCodeResponse):
    """Erase FOTA flash area response"""


class FotaPartitionInfoQuery(RacePacket):
    """FOTA Partition Info Query: Request FOTA Start Address"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_PARTITION_INFO_QUERY,
        )
        # ??? (1 byte)
        payload = b"\x00"
        super().__init__(race_header, payload)


class FotaPartitionInfoQueryResponse(RacePacket):
    """FOTA Partition Info Query Response"""

    PREAMBLE_FORMAT = "<BHII"  # return_code (1 byte) + ??? (2 bytes) + fota start address (4 byte) + fota length (4 byte)
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(
        self, header: RaceHeader, return_code: int, start_addr: int, length: int
    ):
        self.header = header
        self.return_code = return_code
        self.start_addr = start_addr
        self.length = length
        payload = struct.pack(
            self.PREAMBLE_FORMAT, return_code, 0x00, start_addr, length
        )
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        return_code, _, start_addr, length = struct.unpack(
            cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE]
        )
        return cls(header, return_code, start_addr, length)


class FotaStart(RacePacket):
    """FOTA Start."""

    def __init__(self):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_START,
        )
        payload = b"\x01\x00"
        super().__init__(race_header, payload)


class FotaStartResponse(ReturnCodeResponse):
    """FOTA Start response with one byte status code"""


class FotaStop(RacePacket):
    """FOTA Stop."""

    def __init__(self):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_STOP,
        )
        payload = b"\x01\x00"
        super().__init__(race_header, payload)


class FotaStopResponse(ReturnCodeResponse):
    """FOTA Stop response with one byte status code"""


class FotaStartTransaction(RacePacket):
    """Start FOTA Transaction"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_START_TRANSACTION,
        )
        payload = b""
        super().__init__(race_header, payload)


class FotaStartTransactionResponse(ReturnCodeResponse):
    """FOTA Start Transaction response with one byte status code"""


class FotaWriteState(RacePacket):
    """FOTA Write State Packet"""

    def __init__(self, state: bytes = b"\x01\x02"):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_WRITE_STATE,
        )
        payload = state
        super().__init__(race_header, payload)


class FotaWriteStateResponse(ReturnCodeResponse):
    """FOTA Write State response with one byte status code"""


class FotaIntegrityCheck(RacePacket):
    """FOTA Integrity Check Packet"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_INTEGRITY_CHECK,
        )
        payload = b"\x01\x00\x00"
        super().__init__(race_header, payload)


class FotaIntegrityCheckResponse(ReturnCodeResponse):
    """FOTA Integrity Check response with one byte status code"""


class FotaCommit(RacePacket):
    """FOTA Integrity Check Packet"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x15,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_FOTA_COMMIT,
        )
        payload = b"\x00"
        super().__init__(race_header, payload)


class FotaCommitResponse(ReturnCodeResponse):
    """FOTA Commit response with one byte status code"""


class GetLinkKey(RacePacket):
    """Represents a RACE message that obtains link keys for bonded Bluetooth devices."""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_GET_LINK_KEY,
        )
        super().__init__(race_header)


class GetLinkKeyResponse(RacePacket):
    """Represents a RACE message that contains link keys for bonded Bluetooth devices."""

    PREAMBLE_FORMAT = (
        "<BBB"  # reserved1 (1 byte) + num_of_devices (1 byte) + reserved2 (1 byte)
    )
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)
    RECORD_SIZE = 6 + 16  # 6 bytes addr + 16 bytes link key
    # NOTE: Devices we have seen so far, don't actually set the bdaddr
    # but leave the bytes unintialised

    def __init__(self, header: RaceHeader, num_of_devices: int, link_keys: list[bytes]):
        self.num_of_devices = num_of_devices
        self.link_keys = link_keys

        # build the payload: count repetitions of (00000000000000 + key)
        records = b"".join([bytes([0x00] * 6) + key for key in link_keys])
        payload = struct.pack(self.PREAMBLE_FORMAT, 0, num_of_devices, 0) + records
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into a GetLinkKeyResponse."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]

        # parse just the count, ignore the two reserved bytes
        _, num_of_devices, _ = struct.unpack(
            cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE]
        )
        records = payload[cls.PREAMBLE_SIZE :]

        link_keys = []
        for i in range(num_of_devices):
            off = i * (cls.RECORD_SIZE + 1)
            # addr = records[off : off + 6][::-1]
            key = records[off + 6 : off + cls.RECORD_SIZE]
            link_keys.append(key)

        return cls(header, num_of_devices, link_keys)


class GetEDRAddress(RacePacket):
    """Represents a RACE message that obtains the device's Bluetooth Address"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_GET_BD_ADDRESS,
        )
        super().__init__(race_header)


class GetEDRAddressResponse(RacePacket):
    """Represents a RACE message that contains the device's Bluetooth Address"""

    PREAMBLE_FORMAT = "<BB"  # return_code (1 byte) + agent_or_partner (1 byte)
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(self, header: RaceHeader, return_code: int, bd_addr: bytes):
        self.header = header
        self.bd_addr = bd_addr
        self.return_code = return_code
        payload = struct.pack(self.PREAMBLE_FORMAT, return_code, 0) + bd_addr
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into an instance."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        # address bytes need to be reversed
        bd_addr = payload[cls.PREAMBLE_SIZE : cls.PREAMBLE_SIZE + header.length][::-1]
        return_code, _ = struct.unpack(
            cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE]
        )
        return cls(header, return_code, bd_addr)


class GetSDKInfo(RacePacket):
    """Represents a RACE message that requests the SDK Info"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_READ_SDK_VERSION,
        )
        super().__init__(race_header)


class BuildVersion(RacePacket):
    """Represents a RACE message that requests the SDK Info"""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_GET_BUILD_VERSION,
        )
        super().__init__(race_header)


class ReadAddress(RacePacket):
    """Represents a RACE message that reads 4 byte from a memory adress."""

    def __init__(self, address: int):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_READ_ADDRESS,
        )
        payload = b"\x00\x00" + struct.pack("<I", address)
        super().__init__(race_header, payload)


class ReadAddressResponse(RacePacket):
    """Represents a RACE message that contains a read address response."""

    PREAMBLE_FORMAT = (
        "<BHI"  # return_code (1 byte) + 0x00 (2 byte) + read_adress (4 byte)
    )
    PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

    def __init__(
        self, header: RaceHeader, return_code: int, page_address: int, page_data: bytes
    ):
        self.header = header
        self.page_data = page_data
        self.page_address = page_address
        self.return_code = return_code
        payload = (
            struct.pack(self.PREAMBLE_FORMAT, return_code, 0, page_address) + page_data
        )
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        """Deserialize bytes into an instance."""
        header = RaceHeader.unpack(data)
        payload = data[RaceHeader.SIZE : RaceHeader.SIZE + header.length]
        page_data = payload[cls.PREAMBLE_SIZE : cls.PREAMBLE_SIZE + header.length]
        return_code, _, page_address = struct.unpack(
            cls.PREAMBLE_FORMAT, payload[: cls.PREAMBLE_SIZE]
        )
        return cls(header, return_code, page_address, page_data)

class ReadNVKey(RacePacket):
    """Request an NV key by ID and value length."""

    def __init__(self, nv_id: int, length: int):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_NVKEY_READFULLKEY,
        )
        payload = struct.pack("<HH", nv_id, length)
        super().__init__(race_header, payload)


class ReadNVKeyResponse(RacePacket):
    """Response containing an NV key value."""

    def __init__(self, header: RaceHeader, value: bytes):
        self.value = value
        payload = struct.pack("<H", len(value)) + value
        super().__init__(header, payload)

    @classmethod
    def unpack(cls, data: bytes):
        header, payload = _unpack_packet_payload(data)
        if len(payload) < 2:
            raise ValueError("Data too short for NV key response length")

        value_length = struct.unpack("<H", payload[:2])[0]
        value = payload[2:]
        if len(value) != value_length:
            raise ValueError(
                f"NV key response declares {value_length} value bytes, got {len(value)}"
            )
        return cls(header, value)


class WriteNVKey(RacePacket):
    """Write an NV key value."""

    def __init__(self, nv_id: int, value: bytes):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_NVKEY_WRITEFULLKEY,
        )
        super().__init__(race_header, struct.pack("<H", nv_id) + value)


class WriteNVKeyResponse(ReturnCodeResponse):
    """Response to an NV key write."""


class ANCCommand(RacePacket):
    """Base packet for commands using the DSP realtime ANC command ID."""

    PAYLOAD_ID: int

    def __init__(self, payload: bytes = b""):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_DSPREALTIME_ANC,
        )
        super().__init__(race_header, b"\x00" + bytes([self.PAYLOAD_ID]) + payload)


class ANCOn(ANCCommand):
    """Enable ANC with the requested filter, mode, and sync mode."""

    PAYLOAD_ID = 0x0A

    def __init__(
        self, filter_coefficient_index: int, anc_mode: int, sync_mode: int = 0
    ):
        if filter_coefficient_index not in (*range(0x01, 0x05), *range(0x09, 0x0C)):
            raise ValueError(
                "ANC filter coefficient index must be 0x01-0x04 or 0x09-0x0B"
            )
        if anc_mode not in (0x00, 0x01, 0x02, 0x04):
            raise ValueError("ANC mode must be 0x00, 0x01, 0x02, or 0x04")
        if sync_mode not in (0x00, 0x01, 0x02):
            raise ValueError("ANC sync mode must be 0x00, 0x01, or 0x02")
        super().__init__(bytes([filter_coefficient_index, anc_mode, sync_mode]))


class ANCOff(ANCCommand):
    """Disable ANC for the requested sync mode."""

    PAYLOAD_ID = 0x0B

    def __init__(self, sync_mode: int = 0):
        if sync_mode not in (0x00, 0x01, 0x02):
            raise ValueError("ANC sync mode must be 0x00, 0x01, or 0x02")
        super().__init__(bytes([sync_mode]))


class SetANCGain(ANCCommand):
    """Set four 0.01-dB ANC gain indices (left FF/FB, right FF/FB)."""

    PAYLOAD_ID = 0x0C

    def __init__(
        self, gain_ff_l: int, gain_fb_l: int, gain_ff_r: int, gain_fb_r: int
    ):
        super().__init__(struct.pack("<4h", gain_ff_l, gain_fb_l, gain_ff_r, gain_fb_r))


class ReadANCGain(ANCCommand):
    """Read the ANC gains stored in NvKey."""

    PAYLOAD_ID = 0x0D


class WriteANCGainToNVKey(ANCCommand):
    """Write four 0.01-dB ANC gain indices to NvKey."""

    PAYLOAD_ID = 0x0E

    def __init__(
        self, gain_ff_l: int, gain_fb_l: int, gain_ff_r: int, gain_fb_r: int
    ):
        super().__init__(struct.pack("<4h", gain_ff_l, gain_fb_l, gain_ff_r, gain_fb_r))


class GetANCHybridCapability(ANCCommand):
    """Query whether hybrid ANC is supported."""

    PAYLOAD_ID = 0x16


class EnterANCMPMode(ANCCommand):
    """Enter ANC mass-production mode."""

    PAYLOAD_ID = 0x10


class ANCResponse(RacePacket):
    """Response adapter shared by ANC commands."""

    PAYLOAD_ID: int | None = None

    def __init__(
        self, header: RaceHeader, return_code: int, payload_id: int, data: bytes
    ):
        self.return_code = return_code
        self.payload_id = payload_id
        self.data = data
        super().__init__(header, bytes([return_code, payload_id]) + data)

    @classmethod
    def unpack(cls, data: bytes):
        header, payload = _unpack_packet_payload(data)
        if len(payload) < 2:
            raise ValueError("Data too short for ANC response")

        return_code, payload_id = payload[:2]
        if cls.PAYLOAD_ID is not None and payload_id != cls.PAYLOAD_ID:
            raise ValueError(
                f"Expected ANC payload ID {cls.PAYLOAD_ID:#04x}, got {payload_id:#04x}"
            )
        return cls(header, return_code, payload_id, payload[2:])

    @property
    def gain_indices(self):
        if len(self.data) != 8:
            raise ValueError("ANC gain response must contain four 16-bit values")
        return struct.unpack("<4h", self.data)


class ANCOnResponse(ANCResponse):
    """Response to an ANC-on command."""

    PAYLOAD_ID = ANCOn.PAYLOAD_ID


class ANCOffResponse(ANCResponse):
    """Response to an ANC-off command."""

    PAYLOAD_ID = ANCOff.PAYLOAD_ID


class SetANCGainResponse(ANCResponse):
    """Response to an ANC gain-setting command."""

    PAYLOAD_ID = SetANCGain.PAYLOAD_ID


class ReadANCGainResponse(ANCResponse):
    """Response to an ANC gain-read command."""

    PAYLOAD_ID = ReadANCGain.PAYLOAD_ID


class WriteANCGainToNVKeyResponse(ANCResponse):
    """Response to an ANC gain NvKey-write command."""

    PAYLOAD_ID = WriteANCGainToNVKey.PAYLOAD_ID


class GetANCHybridCapabilityResponse(ANCResponse):
    """Response to an ANC hybrid-capability query."""

    PAYLOAD_ID = GetANCHybridCapability.PAYLOAD_ID

    @property
    def supported(self):
        if len(self.data) != 1:
            raise ValueError("ANC hybrid-capability response must contain one byte")
        return self.data[0] == 0x01


class EnterANCMPModeResponse(ANCResponse):
    """Response to an ANC mass-production-mode command."""

    PAYLOAD_ID = EnterANCMPMode.PAYLOAD_ID


class BluetoothRFTestCommand(RacePacket):
    """Base packet for Bluetooth RF-test AT commands."""

    AT_COMMAND: bytes

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_AT_COMMAND,
        )
        super().__init__(race_header, self.AT_COMMAND)


class ATCommand(BluetoothRFTestCommand):
    """Send a single ASCII AT command through the RACE AT-command ID."""

    def __init__(self, command: str):
        try:
            command_bytes = command.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError("AT command must contain only ASCII characters") from error

        if not command_bytes.startswith(b"AT"):
            raise ValueError("AT command must start with 'AT'")
        if command_bytes.endswith(b"\r\n"):
            command_bytes = command_bytes[:-2]
        if b"\r" in command_bytes or b"\n" in command_bytes:
            raise ValueError("AT command must be a single line")

        self.AT_COMMAND = command_bytes + b"\r\n"
        super().__init__()


class RFTestStandby(BluetoothRFTestCommand):
    """Place the Bluetooth stack in standby before selecting an RF-test mode."""

    AT_COMMAND = b"AT+BTCMIT=BT_STANDBY\r\n"


class EnterBluetooth30DUT(BluetoothRFTestCommand):
    """Enter Bluetooth 3.0 DUT mode after sending RFTestStandby."""

    AT_COMMAND = b"AT+EBTER=SET_DUT_ONLY\r\n"


class EnterBluetooth40DTM(BluetoothRFTestCommand):
    """Enter Bluetooth 4.0 DTM after sending RFTestStandby."""

    AT_COMMAND = b"AT+EBTER=0\r\n"


class PowerOff(RacePacket):
    """Request that the device power off."""

    def __init__(self):
        race_header = RaceHeader(
            head=0x05,
            type_=RaceType.CMD_EXPECTS_RESPONSE,
            id_=RaceId.RACE_SYSTEM_PMUOFF_MODE,
        )
        super().__init__(race_header, b"\x01")


class PowerOffResponse(ReturnCodeResponse):
    """Response to a power-off command."""

    @classmethod
    def unpack(cls, data: bytes):
        header, payload = _unpack_packet_payload(data)
        if header.type != RaceType.RESPONSE:
            raise ValueError("Unexpected packet type for power-off response")
        if header.id != RaceId.RACE_SYSTEM_PMUOFF_MODE:
            raise ValueError("Unexpected command ID for power-off response")
        if len(payload) != cls.PREAMBLE_SIZE:
            raise ValueError("Power-off response must contain one status byte")
        return cls(header, payload[0])
