"""Minimal standalone client for the inverter's SEC protocol over UART.

Opens the DSP serial link, accepts a ``Command``-shaped object (the same
contract used by every ``Q…/S…`` subclass in
``coremod_extracted/out00-PYZ.pyz_extracted/lib/imeon_communication/imeon_commands.py``),
builds the SEC frame, transmits it, reads the response, verifies the CRC
and lets the command parse its own payload.

Nothing from the original ``lib/`` package is imported, so this file
plays nicely with a refactored ``imeon_commands.py`` without dragging in
redis, sqlite, threading, locking or logging configuration.

The wire format (transcribed from
``ImeonSec.do_execute_command`` and ``checksum.py``):

    TX (query)    : ^ P NNN <payload> \\r              (no CRC on TX)
    TX (set)      : ^ S NNN <payload> \\r              (no CRC on TX)
    RX (query)    : ^ D NNN <payload> <crc_hi> <crc_lo> \\r
    RX (set ack)  : ^ 1 <crc_hi> <crc_lo> \\r          (3 bytes after type)
    RX (set nack) : ^ 0 <crc_hi> <crc_lo> \\r

``NNN`` is the 3-ASCII-digit window length and equals
``len(payload)+1`` on TX (the +1 accounts for the trailing CR).  On RX
``rx_size = int("NNN")`` is the number of bytes following ``NNN``
(payload + 2 CRC + 1 CR).

CRC is CRC16-XMODEM (poly ``0x1021``, init ``0x0000``) with three-byte
"stuffing" so that the frame delimiters can never appear inside the
CRC:

    0x0A -> 0x0B   ('\\n')
    0x0D -> 0x0E   ('\\r')
    0x28 -> 0x29   ('(')

Logic transcribed (only stripped of logging, redis, locks, baudrate
rolling, multiprocessing-timeout, BDRCommand magic, USB auto-discovery
and the legacy "3.6" serial protocol branch) from:

    lib/imeon_communication/imeon_sec/imeon_sec.py
        ImeonSec.__open, ImeonSec.do_execute_command
    lib/imeon_communication/imeon_sec/checksum.py
        Checksum.compute_checksum, Checksum.verify, __adjust_crc_byte
    lib/imeon_communication/imeon_sec/consts.py
        SEC_PACKET_TYPE_* constants

Only ``pyserial`` is needed at runtime; the CRC16-XMODEM routine is
inlined so the ``crc16`` PyPI package the original ships with is not a
dependency.
"""

import struct
import time

import serial


# ---------------------------------------------------------------------------
# SEC protocol constants (verbatim from imeon_communication/imeon_sec/consts.py
# and imeon_models.Protocols.SEC.value)
# ---------------------------------------------------------------------------

SEC_PACKET_TYPE_PC_QUERY_COMMAND  = b'P'   # PC -> inverter, "please return ..."
SEC_PACKET_TYPE_SET_COMMAND       = b'S'   # PC -> inverter, "please set ..."
SEC_PACKET_TYPE_DEVICE_RESPONSE   = b'D'   # inverter -> PC, query response
SEC_PACKET_TYPE_DEVICE_ACCEPTANCE = b'1'   # inverter -> PC, set accepted
SEC_PACKET_TYPE_DEVICE_REFUSAL    = b'0'   # inverter -> PC, set refused

SEC_PROTOCOL_START_BYTE = b'^'             # imeon_models.Protocols.SEC.value


class ImeonSECException(Exception):
    """Raised on any communication-level failure (timeout, framing, CRC, ...)."""


# ---------------------------------------------------------------------------
# CRC16-XMODEM with the three byte-stuffing tricks the IMEON DSP applies.
# ---------------------------------------------------------------------------

def _crc16_xmodem(data):
    """CRC16-XMODEM (poly 0x1021, init 0x0000); equivalent to ``crc16.crc16xmodem``."""
    crc = 0x0000
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _adjust_crc_byte(b):
    """The byte-stuffing trick from ``Checksum.__adjust_crc_byte``.

    Maps each frame-delimiter byte to its 'safe' neighbour so that the
    CRC can never look like a frame boundary.
    """
    if b == 0x0A:    # '\n'
        return 0x0B
    if b == 0x0D:    # '\r'
        return 0x0E
    if b == 0x28:    # '('
        return 0x29
    return b


def sec_compute_crc(payload):
    """Return the 2-byte SEC CRC for ``payload`` (MSB first, byte-stuffed)."""
    crc = _crc16_xmodem(payload)
    msb = _adjust_crc_byte((crc & 0xFF00) >> 8)
    lsb = _adjust_crc_byte(crc & 0xFF)
    return bytes([msb, lsb])


def sec_verify_crc(payload, observed):
    return sec_compute_crc(payload) == observed


# ---------------------------------------------------------------------------
# The client itself
# ---------------------------------------------------------------------------

class ImeonInverter:
    """Open the inverter DSP UART, send a Command, parse its response."""

    DEFAULT_PORT = "/dev/ttyO1"      # ImeonSec "old3_6" port
    DEFAULT_BAUD = 9600              # ImeonSec post-2017 default
    DEFAULT_READ_TIMEOUT_SEC = 1.0   # matches ImeonSec.__default_timeout
    DEFAULT_WRITE_TIMEOUT_SEC = 0.75 # matches ImeonSec.__default_write_timeout

    def __init__(self,
                 port=DEFAULT_PORT,
                 baud_rate=DEFAULT_BAUD,
                 type_inverter=None,
                 read_timeout_sec=DEFAULT_READ_TIMEOUT_SEC,
                 write_timeout_sec=DEFAULT_WRITE_TIMEOUT_SEC):
        """``type_inverter`` (e.g. ``"neo_5k"``, ``"9.12"``, ``"3.6"``, ...) is
        forwarded to ``command.parse_sec_rx_payload(payload, type_inverter,
        sz_msg)``. Most commands ignore it; some use it for version-aware
        response decoding. ``None`` is accepted and propagated as-is.
        """
        self.port = port
        self.baud_rate = baud_rate
        self.type_inverter = type_inverter
        self.read_timeout_sec = read_timeout_sec
        self.write_timeout_sec = write_timeout_sec
        self.ser = None

    # ----- open / close ----------------------------------------------------

    def open(self):
        if self.ser is not None:
            return
        self.ser = serial.Serial(
            port=self.port,
            baudrate=self.baud_rate,
            timeout=self.read_timeout_sec,
            write_timeout=self.write_timeout_sec,
            parity=serial.PARITY_NONE,
            stopbits=serial.STOPBITS_ONE,
            bytesize=serial.EIGHTBITS,
        )

    def close(self):
        if self.ser is None:
            return
        try:
            self.ser.close()
        finally:
            self.ser = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # ----- TX framing ------------------------------------------------------

    @staticmethod
    def _build_tx_frame(message_type, payload):
        """``^P NNN <payload> \\r`` (query) or ``^S NNN <payload> \\r`` (set)."""
        packet_length = str(len(payload) + 1).zfill(3).encode()
        return SEC_PROTOCOL_START_BYTE + message_type + packet_length + payload + b'\r'

    def _raw_send_tx_frame(self, tx_frame):
        """Write the full frame to the wire.

        Replicates the exact chunking ``ImeonSec.do_execute_command``
        does: short frames (<=15 byte pre-CR window) are written in one
        shot, longer frames are dribbled out in growing chunks with a
        50 ms sleep between them and a final lone CR.  The chunking is
        load-bearing on the original hardware; preserve it byte-for-byte.
        """
        payload = tx_frame[:-1]      # everything before the trailing \r
        if len(payload) > 15:
            bc = round(len(payload) / 14)
            a, b, i = 0, 15, 0
            while True:
                self.ser.write(payload[a:b])
                a = b
                b = b * (i + 2)
                i += 1
                if i > bc:
                    break
                time.sleep(0.05)
            time.sleep(0.05)
            self.ser.write(b'\r')
        else:
            self.ser.write(tx_frame)
        try:
            self.ser.flush()         # block until the UART has drained
        except Exception:
            pass

    # ----- RX helpers ------------------------------------------------------

    def _read_until_start_byte(self, max_garbage=4):
        """Read 1-byte chunks until we see ``^``, tolerating up to
        ``max_garbage`` leading bytes (mirrors the ``count_ > 4`` cap in
        ``do_execute_command``)."""
        for _ in range(max_garbage):
            r = self.ser.read(1)
            if len(r) == 0:
                raise ImeonSECException("Timeout waiting for SEC start byte ('^')")
            if r == SEC_PROTOCOL_START_BYTE:
                return
        raise ImeonSECException(
            "No SEC start byte in first %d response bytes" % max_garbage
        )

    def _read_exact(self, n):
        data = self.ser.read(n)
        if len(data) != n:
            raise ImeonSECException(
                "Short read: expected %d bytes, got %d" % (n, len(data))
            )
        return data

    # ----- the only method you usually call --------------------------------

    def execute(self, command, type_inverter=None):
        """Send ``command`` and parse the response.

        ``command`` is duck-typed.  It must expose at least:

            command.get_sec_message_type() -> b'P' or b'S'
            command.get_sec_tx_payload()   -> bytes (e.g. b'ID', b'PIGS', ...)
            command.parse_sec_rx_payload(payload: bytes,
                                         type_inverter: str | None,
                                         sz_msg: int) -> None
            command.has_crc                -> bool (optional, default True)
            command.success                -> bool (mutated by parse)

        which is exactly the contract of the ``Command`` base class in
        ``imeon_commands.py`` (post-refactor: drop the ``ImeonSQLite()``
        / ``set_log_formater`` calls from ``Command.__init__`` and the
        ``get_firmware_version`` / ``check_firmware_from_ref`` helpers
        if you don't need them).

        Returns ``bool(command.success)``.
        """
        if self.ser is None:
            self.open()

        message_type = command.get_sec_message_type()
        tx_payload = command.get_sec_tx_payload()
        if not tx_payload:
            raise ImeonSECException(
                "command %r has no SEC tx payload (refactored away?)" % command
            )

        tx_frame = self._build_tx_frame(message_type, tx_payload)

        # Discard any stale RX bytes before we transmit, otherwise we
        # may mistake them for the start of the response.
        try:
            self.ser.reset_input_buffer()
        except Exception:
            pass

        self._raw_send_tx_frame(tx_frame)

        # ---- RX --------------------------------------------------------
        self._read_until_start_byte(max_garbage=4)
        packet_type = self._read_exact(1)

        if message_type == SEC_PACKET_TYPE_PC_QUERY_COMMAND:
            if packet_type != SEC_PACKET_TYPE_DEVICE_RESPONSE:
                raise ImeonSECException(
                    "Expected 'D' query response, got %r" % packet_type
                )
            sz_bytes = self._read_exact(3)
            try:
                rx_size = int(sz_bytes)
            except ValueError as e:
                raise ImeonSECException(
                    "Malformed size field %r" % sz_bytes
                ) from e
            size_for_crc = sz_bytes
        elif message_type == SEC_PACKET_TYPE_SET_COMMAND:
            if packet_type not in (SEC_PACKET_TYPE_DEVICE_ACCEPTANCE,
                                   SEC_PACKET_TYPE_DEVICE_REFUSAL):
                raise ImeonSECException(
                    "Expected set-ack '0' or '1', got %r" % packet_type
                )
            rx_size = 3              # CRC_HI + CRC_LO + \r
            size_for_crc = b''
        else:
            raise ImeonSECException(
                "Unsupported SEC message type %r" % message_type
            )

        rx_payload = self._read_exact(rx_size)
        if rx_payload[-1:] != b'\r':
            raise ImeonSECException(
                "Expected trailing CR, got %r" % rx_payload[-1:]
            )
        rx_payload = rx_payload[:-1]   # strip \r

        has_crc = getattr(command, 'has_crc', True)
        if has_crc:
            crc = rx_payload[-2:]
            crc_payload = (SEC_PROTOCOL_START_BYTE
                           + packet_type
                           + size_for_crc
                           + rx_payload[:-2])
            if not sec_verify_crc(crc_payload, crc):
                raise ImeonSECException(
                    "CRC mismatch: payload=%r got=%r want=%r"
                    % (crc_payload, crc, sec_compute_crc(crc_payload))
                )
            rx_payload = rx_payload[:-2]

        # Hand the cleaned payload off to the Command for parsing.
        if (message_type == SEC_PACKET_TYPE_SET_COMMAND
                and packet_type == SEC_PACKET_TYPE_DEVICE_REFUSAL):
            command.success = False
        else:
            command.parse_sec_rx_payload(
                rx_payload,
                type_inverter if type_inverter is not None else self.type_inverter,
                rx_size,
            )

        return bool(getattr(command, 'success', False))


# =========================================================================
# Example: how to wire a Command up
# =========================================================================
#
# ``_ExampleQIDCommand`` below is a stand-in that mirrors ``QIDCommand``
# from ``lib/imeon_communication/imeon_commands.py`` exactly, but with
# the ``ImeonSQLite``/``set_log_formater`` plumbing stripped out of
# ``__init__``.  Once you've pulled ``imeon_commands.py`` out of the
# ``lib/`` tree, you should be able to do::
#
#     from imeon_commands import QIDCommand, QFWVCommand, QGSCommand
#     with ImeonInverter(port="/dev/ttyS0") as inv:
#         qid = QIDCommand()
#         inv.execute(qid)
#         print(qid.serial_number)
#
# i.e. drop the original classes straight in.  The four methods this
# file actually touches on a command are:
#
#     get_sec_message_type, get_sec_tx_payload,
#     parse_sec_rx_payload, has_crc / success.


class _ExampleQIDCommand:
    """Stand-in mirroring ``QIDCommand`` (Query IDentification, returns serial number).

    On the wire:
        TX: ``^P003ID\\r``
        RX: ``^D025<2-byte ASCII length L><20 bytes, only first L meaningful><2 CRC>\\r``
    """

    has_crc = True

    def __init__(self):
        self.success = False
        self.serial_number = None

    def get_sec_message_type(self):
        return SEC_PACKET_TYPE_PC_QUERY_COMMAND          # b'P'

    def get_sec_tx_payload(self):
        return b'ID'                                     # frame becomes b'^P003ID\r'

    def parse_sec_rx_payload(self, payload, type_inverter, sz_msg):
        # 22-byte payload: 2 ASCII digits of "real length", then 20 raw bytes.
        length_field, raw = struct.unpack("2s 20s", payload)
        real_length = int(length_field)
        self.serial_number = raw[:real_length].decode().strip()
        self.success = True


if __name__ == "__main__":
    import argparse
    import pprint

    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--port", default=ImeonInverter.DEFAULT_PORT,
                   help="serial device (default: %(default)s)")
    p.add_argument("--baud", type=int, default=ImeonInverter.DEFAULT_BAUD,
                   help="baud rate (default: %(default)s; ImeonSec also "
                        "knows 2400 for old 3.6 boards and 115200 for "
                        "neo_5k boards / USB adapters)")
    p.add_argument("--type-inverter", default=None,
                   help="optional inverter type string forwarded to "
                        "parse_sec_rx_payload (most commands ignore it)")
    args = p.parse_args()

    with ImeonInverter(port=args.port, baud_rate=args.baud,
                       type_inverter=args.type_inverter) as inv:
        # 1) Build a Command (here, our local QID stand-in)
        cmd = _ExampleQIDCommand()
        # 2) Hand it to the client: writes the SEC frame, reads & CRC-checks
        #    the response, then calls cmd.parse_sec_rx_payload on the payload.
        ok = inv.execute(cmd)
        if ok:
            pprint.pprint({"serial_number": cmd.serial_number})
        else:
            print("command failed (set refused or parse marked it unsuccessful)")
