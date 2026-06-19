import rs485meter
import inverter_sec
import argparse
import pprint

#with rs485meter.RS485Meter() as meter:
#    pprint.pprint(meter.read_all())

with inverter_sec.ImeonInverter() as inv:
    # 1) Build a Command (here, our local QID stand-in)
    cmd = inverter_sec._ExampleQIDCommand()
    # 2) Hand it to the client: writes the SEC frame, reads & CRC-checks
    #    the response, then calls cmd.parse_sec_rx_payload on the payload.
    ok = inv.execute(cmd)
    if ok:
        pprint.pprint({"serial_number": cmd.serial_number})
    else:
        print("command failed (set refused or parse marked it unsuccessful)")


#
#if __name__ == "__main__":
#    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
#    p.add_argument("--port", default=RS485Meter.DEFAULT_PORT,
#                   help="serial device (default: %(default)s)")
#    p.add_argument("--baud", type=int, default=RS485Meter.DEFAULT_BAUD,
#                   help="baud rate (default: %(default)s)")
#    p.add_argument("--address", type=int, default=RS485Meter.DEFAULT_BUS_ADDRESS,
#                   help="Modbus slave address (default: %(default)s)")
#    args = p.parse_args()
#
#    with RS485Meter(port=args.port, baud_rate=args.baud, bus_address=args.address) as meter:
#        pprint.pprint(meter.read_all())
