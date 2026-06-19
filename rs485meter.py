"""Minimal standalone client for the COMPTEUR RS485 power meter.

Polls the meter for one full measurement frame and returns the same
``data_dict`` that ``CompteurRS485.get_all_data`` would produce, with no
threading, redis, sqlite, logging plumbing or higher-level state machine
involved.

The wire protocol is a Modbus-RTU "Read Input Registers" frame:

    request  : [ADDR] [0x04] [0x00 0x00] [0x00 0x48] [CRC_LO CRC_HI]
    response : [ADDR] [0x04] [0x90] [144 bytes of payload] [CRC_LO CRC_HI]

The 144-byte payload is 36 big-endian ``float32`` values; only the
indices we know how to interpret are exposed in the returned dict.  The
layout is documented in the docstring of ``CompteurRS485`` in
``COMPTEUR-1.4.3.10-py3.4/Compteur/compteur_rs485.py``.

Logic transcribed (without modification, only stripped of logging, DB
calls and locks) from:

* ``COMPTEUR-1.4.3.10-py3.4/Compteur/rs485_worker.py``
      ``do_open``, ``__rawSend``, ``__rawGetExpectedSize``
* ``COMPTEUR-1.4.3.10-py3.4/Compteur/compteur_rs485.py``
      ``__makeCmd``, ``__genCRC``, ``__checkMsg``, ``__send_cmd``,
      ``split_float_from_result``, ``get_all_data``

Only ``pyserial`` is required at runtime.
"""

import math
import struct
import serial


READ_INPUT_REGISTER_FUNCTION_CODE = 4
READ_ALL_NB_REGISTERS = 72         # 72 16-bit regs = 144 bytes = 36 float32 values
READ_ALL_PAYLOAD_BYTES = 144
READ_ALL_RESPONSE_BYTES = 149      # ADDR + FN + LEN + 144 payload + CRC_LO + CRC_HI

# (dict key, index in the 36-float array, optional rounding digits).
# Indices come straight from CompteurRS485.get_all_data; the missing
# indices (22, 25, 27, 29, 32, 34) are documented as Null in the
# meter register map.
_DATA_FIELDS = (
    ("voltage_1",        0, None),
    ("voltage_2",        1, None),
    ("voltage_3",        2, None),
    ("current_1",        3, None),
    ("current_2",        4, None),
    ("current_3",        5, None),
    ("power_1",          6, 1),
    ("power_2",          7, 1),
    ("power_3",          8, 1),
    ("va_l1",            9, None),
    ("va_l2",           10, None),
    ("va_l3",           11, None),
    ("var_l1",          12, None),
    ("var_l2",          13, None),
    ("var_l3",          14, None),
    ("pf_l1",           15, None),
    ("pf_l2",           16, None),
    ("pf_l3",           17, None),
    ("pa_l1",           18, None),
    ("pa_l2",           19, None),
    ("pa_l3",           20, None),
    ("neutral_voltage", 21, None),
    ("line_current",    23, None),
    ("total_current",   24, None),
    ("power",           26, 1),
    ("va_total",        28, None),
    ("var_total",       30, None),
    ("power_factor",    31, None),
    ("power_angle",     33, None),
    ("frequency",       35, None),
)
_EMPTY_DATA_DICT = {name: None for name, _, _ in _DATA_FIELDS}


def _gen_crc(tab):
    """Modbus-RTU CRC16 over a list of ints. Returns ``[crc_lo, crc_hi]``.

    Verbatim from ``CompteurRS485.__genCRC``.
    """
    crc = 0xFFFF
    for x in tab:
        crc ^= x
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return [crc & 0xFF, (crc & 0xFF00) >> 8]


def _make_read_all_cmd(bus_address):
    """Build the 'read 72 input registers starting at 0' request frame.

    Mirrors ``CompteurRS485.__makeCmd('voltage_1', bit_size_request=72)``;
    ``voltage_1`` lives at address 0 in the meter's register map so the
    start address is just (0, 0).
    """
    cmd = [
        bus_address,
        READ_INPUT_REGISTER_FUNCTION_CODE,
        0,                      # start address hi
        0,                      # start address lo  (voltage_1)
        0,                      # nb registers hi
        READ_ALL_NB_REGISTERS,  # nb registers lo
    ]
    cmd.extend(_gen_crc(cmd))
    return cmd


def _check_crc(msg_ints):
    """CRC-verify a response represented as a list of ints."""
    if len(msg_ints) < 4:
        return False
    crc = _gen_crc(msg_ints[:-2])
    return msg_ints[-2] == crc[0] and msg_ints[-1] == crc[1]


def _split_floats(msg_bytes_list, expected_nb_byte=READ_ALL_PAYLOAD_BYTES):
    """Decode the 36 big-endian float32 values out of the response payload.

    ``msg_bytes_list`` is a list of single-byte ``bytes`` objects (the
    same shape ``RS485Worker.__rawGetExpectedSize`` produces).  We slice
    off the 3-byte header (``ADDR | FN | LEN``) and the 2-byte CRC
    trailer to leave the 144-byte payload, then unpack 36 ``>f`` values.
    """
    data_msg = msg_bytes_list[3:-2]
    if len(data_msg) < expected_nb_byte:
        raise IOError(
            "incomplete frame: got {} payload bytes, expected {}".format(
                len(data_msg), expected_nb_byte
            )
        )
    floats = []
    for i in range(0, len(data_msg), 4):
        chunk = data_msg[i] + data_msg[i + 1] + data_msg[i + 2] + data_msg[i + 3]
        (val,) = struct.unpack(">f", chunk)
        floats.append(round(float(val), 2))
    return floats


class RS485Meter:
    """Open the RS485 port, issue one read-all frame, decode the response."""

    DEFAULT_PORT = "/dev/ttyO4"      # DEFAULT_RS485_PORT in Compteur/db.py
    DEFAULT_BAUD = 9600
    DEFAULT_BUS_ADDRESS = 1          # default of CompteurDB.get_meter_main_address()
    READ_TIMEOUT_SEC = 1.0           # per-chunk pyserial read timeout
    WRITE_TIMEOUT_SEC = 2.0
    READ_OVERALL_TIMEOUT_SEC = 2.0   # how long we keep retrying empty 8-byte reads

    def __init__(self, port=DEFAULT_PORT, baud_rate=DEFAULT_BAUD,
                 bus_address=DEFAULT_BUS_ADDRESS):
        self.port = port
        self.baud_rate = baud_rate
        self.bus_address = bus_address
        self.ser = None

    # ------------------------------------------------------------------ open / close

    def open(self):
        """Open the serial port. Idempotent."""
        if self.ser is not None:
            return
        self.ser = serial.Serial(
            port=self.port,
            baudrate=self.baud_rate,
            timeout=self.READ_TIMEOUT_SEC,
            write_timeout=self.WRITE_TIMEOUT_SEC,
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

    # ----------------------------------------------------------------- raw I/O

    def _raw_send(self, cmd):
        """Write the request frame in 8-byte chunks (mirrors ``RS485Worker.__rawSend``)."""
        payload = bytearray(cmd)
        chunks = [bytes(payload[i:i + 8]) for i in range(0, len(payload), 8)]
        for chunk in chunks:
            self.ser.write(chunk)

    def _raw_get_expected_size(self, expected_size,
                               overall_timeout_sec=READ_OVERALL_TIMEOUT_SEC):
        """Read ``expected_size`` bytes in 8-byte chunks.

        Mirrors ``RS485Worker.__rawGetExpectedSize``: returns a list of
        single-byte ``bytes`` objects on success, empty list on timeout.
        """
        msg = []
        timeout_count = 0
        max_timeouts = overall_timeout_sec / self.READ_TIMEOUT_SEC
        for _ in range(int(math.ceil(expected_size / 8))):
            try:
                tmp = self.ser.read(8)
            except Exception:
                tmp = None
            if tmp is None:
                timeout_count += 1
                if timeout_count >= max_timeouts:
                    return []
            else:
                for byte_val in tmp:
                    msg.append(byte_val.to_bytes(1, "big"))
        return msg

    # ----------------------------------------------------------------- public API

    def read_all(self):
        """Send one read-all frame and return the populated ``data_dict``.

        Returned dict has the same keys as ``CompteurRS485.get_all_data``;
        on any failure (timeout, CRC mismatch, short frame) all values
        are ``None``.
        """
        if self.ser is None:
            self.open()

        cmd = _make_read_all_cmd(self.bus_address)
        self._raw_send(cmd)
        msg = self._raw_get_expected_size(READ_ALL_RESPONSE_BYTES)
        if not msg or len(msg) < READ_ALL_RESPONSE_BYTES:
            return dict(_EMPTY_DATA_DICT)

        msg_ints = [int.from_bytes(b, "big") for b in msg]
        if not _check_crc(msg_ints):
            return dict(_EMPTY_DATA_DICT)

        try:
            floats = _split_floats(msg, READ_ALL_PAYLOAD_BYTES)
        except IOError:
            return dict(_EMPTY_DATA_DICT)

        data_dict = dict(_EMPTY_DATA_DICT)
        for name, idx, ndigits in _DATA_FIELDS:
            try:
                v = floats[idx]
            except IndexError:
                continue
            data_dict[name] = round(v, ndigits) if ndigits is not None else v
        return data_dict


if __name__ == "__main__":
    import argparse
    import pprint

    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--port", default=RS485Meter.DEFAULT_PORT,
                   help="serial device (default: %(default)s)")
    p.add_argument("--baud", type=int, default=RS485Meter.DEFAULT_BAUD,
                   help="baud rate (default: %(default)s)")
    p.add_argument("--address", type=int, default=RS485Meter.DEFAULT_BUS_ADDRESS,
                   help="Modbus slave address (default: %(default)s)")
    args = p.parse_args()

    with RS485Meter(port=args.port, baud_rate=args.baud, bus_address=args.address) as meter:
        pprint.pprint(meter.read_all())
