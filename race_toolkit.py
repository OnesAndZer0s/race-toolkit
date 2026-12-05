import asyncio
import argparse
import logging

from bumble.colors import color

from librace.commands import (
    command_bdaddr,
    command_buildversion,
    command_check,
    command_dump_partition,
    command_flash,
    command_fota,
    command_link_keys,
    command_mediainfo,
    command_packet,
    command_ram,
    command_raw,
    command_sdkinfo,
    parse_args,
)
from librace.race import RACE
from librace.transport import (
    GATTBleakTransport,
    GATTBumbleTransport,
    RFCOMMTransport,
    USBHIDTransport,
)
from librace.util import setup_logging


def init_transport(args: argparse.Namespace):
    if args.transport.lower() == "rfcomm":
        if args.target_address is None:
            raise ValueError("RFCOMM transport needs --target-address!")
        return RFCOMMTransport(args.controller, args.target_address, args.authenticate)
    elif args.transport.lower() == "bleak":
        return GATTBleakTransport(args.target_address, args.le_names)
    elif args.transport.lower() == "gatt":
        return GATTBumbleTransport(
            args.controller, args.target_address, args.le_names, args.authenticate
        )
    elif args.transport.lower() == "usb":
        return USBHIDTransport(args.device)


async def main():
    args = parse_args()
    setup_logging(args.debug)

    if args.command == "check":
        await command_check(args)
    else:
        try:
            transport = init_transport(args)
        except ValueError as e:
            logging.error(
                color(f"Error! Transport could not be initialized:\n{e}", "red")
            )
            return
        try:
            r = RACE(transport, args.send_delay)
            if args.command == "ram":
                await command_ram(r, args.address, args.size, args.outfile, args.debug)
            elif args.command == "raw":
                await command_raw(r, args.id, args.outfile)
            elif args.command == "packet":
                await command_packet(r, args.id, args.outfile)
            elif args.command == "flash":
                await command_flash(
                    r, args.address, args.size, args.outfile, args.debug
                )
            elif args.command == "link-keys":
                await command_link_keys(r, args.outfile)
            elif args.command == "bdaddr":
                await command_bdaddr(r, args.outfile)
            elif args.command == "sdkinfo":
                await command_sdkinfo(r, args.outfile)
            elif args.command == "buildversion":
                await command_buildversion(r, args.outfile)
            elif args.command == "mediainfo":
                await command_mediainfo(r)
            elif args.command == "dump-partition":
                await command_dump_partition(r, args.outfile)
            elif args.command == "fota":
                await command_fota(
                    r, args.fota_file, args.dont_reflash, args.chunks_per_write
                )
        finally:
            await r.close()


if __name__ == "__main__":
    asyncio.run(main())
