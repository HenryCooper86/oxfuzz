"""A small UDS ECU for oxfuzz's private virtual CAN bus.

Listens for requests on 0x7E0, answers on 0x7E8, and sends an engine-speed
frame on 0x0C9 ten times a second. Standard library only.

    oxfuzz automotive scan <project> --simulator uds_ecu.py
    oxfuzz automotive monitor <project> --simulator uds_ecu.py
"""

import socket
import struct
import sys
import time

REQUEST_ID = 0x7E0
RESPONSE_ID = 0x7E8
ENGINE_ID = 0x0C9
FRAME = "=IB3x8s"

SERVICE_NOT_SUPPORTED = 0x11
REQUEST_OUT_OF_RANGE = 0x31
IDENTIFIERS = {0xF190: b"OXF", 0xF18C: b"001"}


def answer(request: bytes) -> bytes:
    """The UDS response to one request."""
    service = request[0]
    if service == 0x3E:
        return bytes([0x7E, request[1] if len(request) > 1 else 0])
    if service == 0x10 and len(request) > 1:
        return bytes([0x50, request[1]])
    if service == 0x22 and len(request) > 2:
        value = IDENTIFIERS.get(int.from_bytes(request[1:3], "big"))
        if value is None:
            return bytes([0x7F, service, REQUEST_OUT_OF_RANGE])
        return bytes([0x62, request[1], request[2]]) + value
    return bytes([0x7F, service, SERVICE_NOT_SUPPORTED])


def main(interface: str) -> None:
    bus = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    bus.bind((interface,))
    bus.settimeout(0.1)
    # oxfuzz waits for this line before it starts the operation.
    print("READY", flush=True)
    speed = 800
    next_engine_frame = time.monotonic()
    while True:
        if time.monotonic() >= next_engine_frame:
            speed = 800 + (speed + 25) % 2000
            data = speed.to_bytes(2, "big")
            bus.send(struct.pack(FRAME, ENGINE_ID, len(data), data))
            next_engine_frame += 0.1
        try:
            identifier, length, data = struct.unpack(FRAME, bus.recv(16))
        except TimeoutError:
            continue
        # ISO-TP single frames only: the first byte is the payload length.
        size = data[0]
        if identifier == REQUEST_ID and 1 <= size < length <= 8:
            response = answer(data[1 : 1 + size])
            frame = bytes([len(response)]) + response
            bus.send(struct.pack(FRAME, RESPONSE_ID, len(frame), frame))


if __name__ == "__main__":
    main(sys.argv[1])
