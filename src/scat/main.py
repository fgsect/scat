#!/usr/bin/env python3
# coding: utf8

import scat.iodevices
import scat.writers
import scat.parsers
import scat.parsers.abstractparser
import scat.parsers.qualcomm.qdss

import argparse
import faulthandler
import logging
import os, sys
import signal
import inspect

current_parser: scat.parsers.abstractparser.AbstractParser
logger = logging.getLogger('scat')
try:
    import importlib.metadata
    __version__ = importlib.metadata.version('signalcat')
except:
    __version__ = 'unknown'

if os.name != 'nt':
    faulthandler.register(signal.SIGUSR1)

def sigint_handler(signal, frame):
    global current_parser
    current_parser.stop_diag()
    sys.exit(0)

def hexint(string):
    if string[0:2] == '0x' or string[0:2] == '0X':
        return int(string[2:], 16)
    else:
        return int(string)

class ListUSBAction(argparse.Action):
    # List USB devices and then exit
    def __call__(self, parser, namespace, values, option_string=None):
        scat.iodevices.USBIO().list_usb_devices()
        parser.exit()

def scat_main():
    global current_parser
    # Load parser modules
    parser_dict = {}
    for parser_module in dir(scat.parsers):
        if parser_module.startswith('__'):
            continue
        m = getattr(scat.parsers, parser_module)
        if inspect.isclass(m) and issubclass(m, scat.parsers.abstractparser.AbstractParser):
            c = m()
            parser_dict[c.shortname] = c

    valid_layers = ['ip', 'nas', 'rrc', 'pdcp', 'rlc', 'mac', 'qmi']

    parser = argparse.ArgumentParser(description='Reads diagnostic messages from smartphone baseband.')
    parser.register('action', 'listusb', ListUSBAction)

    parser.add_argument('-D', '--debug', help='Print debug information, mostly hexdumps.', action='store_true')
    parser.add_argument('-t', '--type', help='Baseband type to be parsed.\nAvailable types: {}'.format(', '.join(parser_dict.keys())), required=True, choices=list(parser_dict.keys()))
    parser.add_argument('-l', '--list-devices', help='List USB devices and exit', nargs=0, action='listusb')
    parser.add_argument('-V', '--version', action='version', version='SCAT {}'.format(__version__))
    parser.add_argument('-L', '--layer', help='Specify the layers to see as GSMTAP packets (comma separated).\nAvailable layers: {}, Default: "ip,nas,rrc"'.format(', '.join(valid_layers)), type=str, default='ip,nas,rrc')
    parser.add_argument('-f', '--format', help='Select display format for LAC/RAC/TAC/CID: [d]ecimal, he[x]adecimal (default), [b]oth.', type=str, default='x', choices=['d', 'x', 'b'])
    parser.add_argument('-3', '--gsmtapv3', help='Enable GSMTAPv3 for 2G/3G/4G. Default: enabled only for 5G NR', action='store_true')

    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument('-s', '--serial', help='Use serial diagnostic port')
    input_group.add_argument('-u', '--usb', action='store_true', help='Use USB diagnostic port')
    input_group.add_argument('-T', '--tcp', metavar='HOST:PORT', help='Use tcp socket diagnostic port (adress:port)')
    input_group.add_argument('-d', '--dump', help='Read from baseband dump (QMDL, SDM, LPD, experimental: iOS QDSS directory or 0x*.bin segments)', nargs='*')

    serial_group = parser.add_argument_group('Serial device settings')
    serial_group.add_argument('-b', '--baudrate', help='Set the serial baud rate', type=int, default=115200)
    serial_group.add_argument('--no-rts', action='store_true', help='Do not enable the RTS/CTS')
    serial_group.add_argument('--no-dsr', action='store_true', help='Do not enable the DSR/DTR')

    usb_group = parser.add_argument_group('USB device settings')
    usb_group.add_argument('-v', '--vendor', help='Specify USB vendor ID', type=hexint)
    usb_group.add_argument('-p', '--product', help='Specify USB product ID', type=hexint)
    usb_group.add_argument('-a', '--address', help='Specify USB device address(bus:address)', type=str)
    usb_group.add_argument('-c', '--config', help='Specify USB configuration number for DM port', type=int, default=-1)
    usb_group.add_argument('-i', '--interface', help='Specify USB interface number for DM port', type=int, default=2)

    if 'qc' in parser_dict.keys():
        qc_group = parser.add_argument_group('Qualcomm specific settings')
        qc_group.add_argument('--qmdl', help='Store log as QMDL file (Qualcomm only)')
        qc_group.add_argument('--qsr-hash', help='Specify QSR message hash file (usually QSRMessageHash.db), implies --msgs', type=str)
        qc_group.add_argument('--qsr4-hash', help='Specify QSR4 message hash file (need to obtain from the device firmware), implies --msgs', type=str)
        qc_group.add_argument('--events', action='store_true', help='Decode Events as GSMTAP logging')
        qc_group.add_argument('--msgs', action='store_true', help='Decode Extended Message Reports and QSR Message Reports as GSMTAP logging')
        qc_group.add_argument('--cacombos', action='store_true', help='Display raw values of UE CA combo information on 4G/5G (0xB0CD/0xB826)')
        qc_group.add_argument('--disable-crc-check', action='store_true', help='Disable CRC mismatch checks. Improves performance by avoiding CRC calculations.')

    if 'sec' in parser_dict.keys():
        sec_group = parser.add_argument_group('Samsung specific settings')
        sec_group.add_argument('-m', '--model', help='Override autodetected device model for analyzing diagnostic messages', type=str)
        sec_group.add_argument('--start-magic', help='Magic value provided for starting DM session. Default: 0x41414141', type=str, default='0x41414141')
        sec_group.add_argument('--sdmraw', help='Store log as raw SDM file (Samsung only)')
        sec_group.add_argument('--trace', action='store_true', help='Decode trace')
        sec_group.add_argument('--const-file', help='Path to const.bin file. Required for --trace option. Must match with the baseband firmware version.', type=str)
        sec_group.add_argument('--trace-file', help='Path to trace.bin file. Required for --trace option. Must match with the baseband firmware version.', type=str)
        sec_group.add_argument('--modem-file', help='Path to modem.bin file. Required for --trace option. Must match with the baseband firmware version.', type=str)
        sec_group.add_argument('--ilm', action='store_true', help='Decode ILM')
        sec_group.add_argument('--all-items', action='store_true', help='Enable all SDM items')


    if 'hisi' in parser_dict.keys():
        hisi_group = parser.add_argument_group('HiSilicon specific settings')
        try:
            hisi_group.add_argument('--msgs', action='store_true', help='Decode debug messages GSMTAP logging')
            hisi_group.add_argument('--disable-crc-check', action='store_true', help='Disable CRC mismatch checks. Improves performance by avoiding CRC calculations.')
        except argparse.ArgumentError:
            pass

    ip_group = parser.add_argument_group('GSMTAP IP settings')
    ip_group.add_argument('-P', '--port', help='Change UDP port to emit GSMTAP packets', type=int, default=4729)
    ip_group.add_argument('--port-up', help='Change UDP port to emit user plane packets', type=int, default=47290)
    ip_group.add_argument('-H', '--hostname', help='Change base host name/IP to emit GSMTAP packets. For dual SIM devices the subsequent IP address will be used.', type=str, default='127.0.0.1')

    ip_group.add_argument('-F', '--pcap-file', help='Write GSMTAP packets directly to specified PCAP(NG) file')
    ip_group.add_argument('--pcapng-file', help='Same as -F/--pcap-file, but explicitly use PCAPNG')
    ip_group.add_argument('-C', '--combine-stdout', action='store_true', help='Write standard output messages as osmocore log file, along with other GSMTAP packets.')

    args = parser.parse_args()

    GSMTAP_IP = args.hostname
    GSMTAP_PORT = args.port
    IP_OVER_UDP_PORT = args.port_up

    if not args.type in parser_dict.keys():
        print('Error: invalid baseband type {} specified. Available modules: {}'.format(args.type, ', '.join(parser_dict.keys())))
        sys.exit(1)

    layers = args.layer.split(',')
    for l in layers:
        if not l in valid_layers:
            print('Error: invalid layer {} specified. Available layers: {}'.format(l, ', '.join(valid_layers)))
            sys.exit(1)

    # Device preparation
    io_device: scat.iodevices.AbstractIO
    if args.serial:
        io_device = scat.iodevices.SerialIO(args.serial, args.baudrate, not args.no_rts, not args.no_dsr)
    elif args.tcp:
        address, port = args.tcp.split(':')
        address = str(address)
        port = int(port, base= 10)
        io_device =scat.iodevices.TCPIO(address, port)
    elif args.usb:
        io_device = scat.iodevices.USBIO()
        if args.address:
            usb_bus, usb_device = args.address.split(':')
            usb_bus = int(usb_bus, base=10)
            usb_device = int(usb_device, base=10)
            io_device.probe_device_by_bus_dev(usb_bus, usb_device)
        elif args.vendor == None:
            io_device.guess_device()
        else:
            io_device.probe_device_by_vid_pid(args.vendor, args.product)

        if args.config > 0:
            io_device.set_configuration(args.config)
        io_device.claim_interface(args.interface)
    elif args.dump:
        dump_files = args.dump
        if args.type == 'qc':
            # Directories are accepted for QDSS dumps, which consist of many segment files
            dump_files = scat.parsers.qualcomm.qdss.expand_dump_paths(args.dump)
            if len(dump_files) == 0:
                print('Error: no QDSS segment files (0x????????.bin) found in {}'.format(', '.join(args.dump)))
                sys.exit(1)
        io_device = scat.iodevices.FileIO(dump_files)
    else:
        print('Error: no device specified.')
        sys.exit(1)

    writer: list[scat.writers.AbstractWriter]
    # Writer preparation
    writer = [scat.writers.SocketWriter(GSMTAP_IP, GSMTAP_PORT, IP_OVER_UDP_PORT)]
    if args.pcap_file:
        if os.path.splitext(args.pcap_file)[1].lower() == '.pcapng':
            writer.append(scat.writers.PcapngWriter(args.pcap_file, GSMTAP_PORT, IP_OVER_UDP_PORT))
        else:
            writer.append(scat.writers.PcapWriter(args.pcap_file, GSMTAP_PORT, IP_OVER_UDP_PORT))

    if args.pcapng_file:
        if not(args.pcap_file and args.pcap_file == args.pcapng_file):
            writer.append(scat.writers.PcapngWriter(args.pcapng_file, GSMTAP_PORT, IP_OVER_UDP_PORT))

    current_parser = parser_dict[args.type]
    current_parser.set_io_device(io_device)
    current_parser.set_writer(writer)

    if args.debug:
        logger.setLevel(logging.DEBUG)
        current_parser.set_parameter({'log_level': logging.DEBUG})
    else:
        logger.setLevel(logging.INFO)
        current_parser.set_parameter({'log_level': logging.INFO})
    ch = logging.StreamHandler(stream = sys.stdout)
    f = logging.Formatter('%(asctime)s %(name)s (%(funcName)s) %(levelname)s: %(message)s')
    ch.setFormatter(f)
    logger.addHandler(ch)

    if args.type == 'qc':
        current_parser.set_parameter({
            'qsr-hash': args.qsr_hash,
            'qsr4-hash': args.qsr4_hash,
            'events': args.events,
            'msgs': args.msgs,
            'cacombos': args.cacombos,
            'combine-stdout': args.combine_stdout,
            'disable-crc-check': args.disable_crc_check,
            'layer': layers,
            'format': args.format,
            'gsmtapv3': args.gsmtapv3})
    elif args.type == 'sec':
        if args.trace:
            if (args.const_file is None or args.trace_file is None) and (args.modem_file is None):
                print('Warning: decoding --trace requires either --modem-file or both --const-file and --trace-file. Trace will be acquired but not decoded')

        current_parser.set_parameter({
            'model': args.model,
            'start-magic': args.start_magic,
            'trace': args.trace,
            'const-file': args.const_file,
            'trace-file': args.trace_file,
            'modem-file': args.modem_file,
            'ilm': args.ilm,
            'combine-stdout': args.combine_stdout,
            'layer': layers,
            'all-items': args.all_items,
            'format': args.format,
            'gsmtapv3': args.gsmtapv3})
    elif args.type == 'hisi':
        current_parser.set_parameter({
            'msgs': args.msgs,
            'combine-stdout': args.combine_stdout,
            'disable-crc-check': args.disable_crc_check,
            'layer': layers,
            'format': args.format,
            'gsmtapv3': args.gsmtapv3})

    # Run process
    if args.serial or args.usb or args.tcp:
        current_parser.stop_diag()
        current_parser.init_diag()
        current_parser.prepare_diag()

        signal.signal(signal.SIGINT, sigint_handler)

        if not (args.qmdl == None) and args.type == 'qc':
            current_parser.run_diag(scat.writers.RawWriter(args.qmdl))
        if not (args.sdmraw == None) and args.type == 'sec':
            current_parser.run_diag(scat.writers.RawWriter(args.sdmraw))
        else:
            current_parser.run_diag()

        current_parser.stop_diag()
    elif args.dump:
        current_parser.read_dump()
    else:
        assert('Invalid input handler?')
        sys.exit(1)

if __name__ == '__main__':
    scat_main()
