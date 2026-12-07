#!/usr/bin/env python3
"""
ARP Spoofing Detector

A tool for detecting ARP spoofing/ARP poisoning attacks on a local network.

⚠️  SECURITY WARNING: This tool is for educational and authorized security testing purposes only.
Do not use this tool on networks you do not have permission to test. ARP spoofing detection
and prevention should only be performed in environments where you have explicit authorization.

Unauthorized use of network scanning tools may violate local laws and regulations.

Usage:
    python3 arp_spoof_detector.py -i <interface> [-t <target_ip>] [--interval <seconds>]

Examples:
    python3 arp_spoof_detector.py -i eth0
    python3 arp_spoof_detector.py -i Wi-Fi -t 192.168.1.1
    python3 arp_spoof_detector.py --interface eth0 --target 192.168.1.100 --interval 5
"""

import argparse
import logging
import sys
import time
import scapy.all as scapy


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def get_arguments():
    """
    Parse command-line arguments.

    Returns:
        argparse.Namespace: Parsed arguments containing interface and optional target IP.
    """
    parser = argparse.ArgumentParser(
        description="ARP Spoofing Detector - Detects ARP poisoning attacks on local networks",
        epilog="⚠️  For educational use only. Must have authorization to test the target network.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        required=True,
        help="Network interface to sniff on (e.g., eth0, Wi-Fi, en0)",
    )
    parser.add_argument(
        "-t",
        "--target",
        help="Specific target IP to monitor (optional, defaults to gateway)",
    )
    parser.add_argument(
        "-i2",
        "--interval",
        type=float,
        default=2.0,
        help="Time interval between ARP checks in seconds (default: 2.0)",
    )
    return parser.parse_args()


def get_mac_address(ip: str, interface: str) -> str | None:
    """
    Resolve the MAC address for a given IP address using ARP.

    Args:
        ip: The IP address to resolve.
        interface: The network interface to use for the ARP request.

    Returns:
        str | None: The MAC address if found, None otherwise.
    """
    logger.debug(f"Resolving MAC address for IP: {ip}")
    try:
        arp_request = scapy.ARP(pdst=ip)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered = scapy.srp(
            arp_request_broadcast, timeout=3, verbose=False, iface=interface
        )[0]

        if answered:
            mac = answered[0][1].hwsrc
            logger.info(f"Found MAC address for {ip}: {mac}")
            return mac
        else:
            logger.warning(f"Could not resolve MAC address for {ip}")
            return None
    except Exception as e:
        logger.error(f"Error resolving MAC for {ip}: {e}")
        return None


def process_packet(packet, target_ip: str, interface: str):
    """
    Process sniffed packets to detect ARP spoofing.

    Args:
        packet: The sniffed packet.
        target_ip: The IP address being monitored.
        interface: The network interface being used.
    """
    if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 2:
        try:
            real_mac = get_mac_address(packet[scapy.ARP].psrc, interface)
            response_mac = packet[scapy.ARP].hwsrc

            if real_mac and response_mac and real_mac != response_mac:
                logger.warning("[+] Potential ARP spoofing detected!")
                logger.warning(
                    f"  Gateway IP: {packet[scapy.ARP].psrc}"
                )
                logger.warning(
                    f"  Real MAC:   {real_mac}"
                )
                logger.warning(
                    f"  Response MAC: {response_mac}"
                )
                logger.warning(
                    f"  Interface:  {interface}"
                )
                logger.warning("-" * 60)
        except IndexError:
            logger.debug("IndexError while processing ARP packet")
        except Exception as e:
            logger.error(f"Unexpected error processing packet: {e}")


def sniff(interface: str, target_ip: str | None = None, interval: float = 2.0):
    """
    Start sniffing for ARP packets on the specified interface.

    Args:
        interface: The network interface to sniff on.
        target_ip: Optional specific IP to monitor (defaults to detecting all).
        interval: Time in seconds between ARP table checks.
    """
    logger.info(f"Starting ARP spoofing detection on interface: {interface}")
    if target_ip:
        logger.info(f"Monitoring specific target: {target_ip}")

    logger.info("Waiting for ARP packets... (Press Ctrl+C to stop)")
    logger.info("-" * 60)

    try:
        scapy.sniff(
            iface=interface,
            store=False,
            prn=lambda pkt: process_packet(pkt, target_ip, interface),
            timeout=interval,
        )
    except KeyboardInterrupt:
        logger.info("\nARP spoofing detection stopped by user")
    except Exception as e:
        logger.error(f"Error during sniffing: {e}")


def main():
    """Main entry point for the ARP spoofing detector."""
    args = get_arguments()

    # Validate interface
    if not args.interface:
        logger.error("Interface is required. Use --help for more information.")
        sys.exit(1)

    # Validate interval
    if args.interval <= 0:
        logger.error("Interval must be a positive number.")
        sys.exit(1)

    # Start detection
    sniff(
        interface=args.interface,
        target_ip=args.target,
        interval=args.interval,
    )


if __name__ == "__main__":
    main()