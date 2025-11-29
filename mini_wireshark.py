#!/usr/bin/env python3
"""
Mini Wireshark - Network Packet Analyzer
A lightweight network monitoring tool built with Scapy for educational purposes.

Features:
- Live packet capture and analysis
- Protocol parsing (IP, TCP, UDP, DNS, HTTP)
- Threat detection (ARP spoofing, SYN flood, DNS anomalies)
- Real-time alerts and logging

Author: AI Assistant
Compatible with: Windows (with Npcap) and Linux
"""

import argparse
import sys
import signal
import threading
import time
from datetime import datetime

# Third-party imports
try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.http import HTTPRequest
    from scapy.layers.l2 import ARP, Ether
    import colorama
    from colorama import Fore, Style, Back
    import pandas as pd
except ImportError as e:
    print(f"Error importing required modules: {e}")
    print("Please install required packages: pip install -r requirements.txt")
    sys.exit(1)

# Local imports
from packet_analyzer import PacketAnalyzer
from threat_detector import ThreatDetector
from packet_logger import PacketLogger
from protocol_parsers import ProtocolParser

# Initialize colorama for cross-platform colored output
colorama.init(autoreset=True)


class MiniWireshark:
    """
    Main class for the Mini Wireshark network monitoring tool.
    Handles packet capture, analysis, and coordination between components.
    """
    
    def __init__(self, interface=None, output_file="network_capture", log_format="json"):
        """
        Initialize the Mini Wireshark instance.
        
        Args:
            interface (str): Network interface to capture on (None for auto-detect)
            output_file (str): Base name for output files
            log_format (str): Output format ('json' or 'csv')
        """
        self.interface = interface
        self.output_file = output_file
        self.log_format = log_format
        self.running = False
        self.packet_count = 0
        
        # Initialize components
        self.protocol_parser = ProtocolParser()
        self.threat_detector = ThreatDetector()
        self.packet_logger = PacketLogger(output_file, log_format)
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'ip_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'dns_packets': 0,
            'http_packets': 0,
            'arp_packets': 0,
            'alerts': 0
        }
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """Handle Ctrl+C and termination signals gracefully."""
        print(f"\n{Fore.YELLOW}[INFO] Shutting down Mini Wireshark...")
        self.stop_capture()
    
    def _print_banner(self):
        """Print application banner and information."""
        banner = f"""
{Fore.CYAN}{'='*60}
{Fore.CYAN}           MINI WIRESHARK - Network Monitor
{Fore.CYAN}{'='*60}
{Fore.GREEN}Interface: {self.interface or 'Auto-detected'}
{Fore.GREEN}Output File: {self.output_file}.{self.log_format}
{Fore.GREEN}Log Format: {self.log_format.upper()}
{Fore.CYAN}{'='*60}
{Style.RESET_ALL}"""
        print(banner)
    
    def _print_statistics(self):
        """Print periodic statistics."""
        stats_str = f"""
{Fore.CYAN}[STATS] Total: {self.stats['total_packets']} | IP: {self.stats['ip_packets']} | TCP: {self.stats['tcp_packets']} | UDP: {self.stats['udp_packets']} | DNS: {self.stats['dns_packets']} | HTTP: {self.stats['http_packets']} | ARP: {self.stats['arp_packets']} | Alerts: {self.stats['alerts']}"""
        print(stats_str, end='\r')
    
    def _packet_handler(self, packet):
        """
        Main packet processing function.
        
        Args:
            packet: Scapy packet object to process
        """
        try:
            self.packet_count += 1
            self.stats['total_packets'] += 1
            
            # Parse packet information
            packet_info = self.protocol_parser.parse_packet(packet)
            
            if not packet_info:
                return
            
            # Update statistics
            if packet_info.get('protocol'):
                protocol = packet_info['protocol'].lower()
                if protocol in self.stats:
                    self.stats[f'{protocol}_packets'] += 1
            
            # Check for threats
            alerts = self.threat_detector.analyze_packet(packet, packet_info)
            
            if alerts:
                self.stats['alerts'] += len(alerts)
                for alert in alerts:
                    self._print_alert(alert)
            
            # Log packet
            self.packet_logger.log_packet(packet_info, alerts)
            
            # Print packet info (for interesting packets)
            if self._is_interesting_packet(packet_info):
                self._print_packet_info(packet_info)
            
            # Print statistics every 100 packets
            if self.packet_count % 100 == 0:
                self._print_statistics()
                
        except Exception as e:
            print(f"{Fore.RED}[ERROR] Error processing packet: {e}")
    
    def _is_interesting_packet(self, packet_info):
        """
        Determine if a packet is interesting enough to display.
        
        Args:
            packet_info (dict): Parsed packet information
            
        Returns:
            bool: True if packet should be displayed
        """
        protocol = packet_info.get('protocol', '').lower()
        
        # Always show HTTP, DNS, and packets with alerts
        interesting_protocols = ['http', 'dns']
        
        if protocol in interesting_protocols:
            return True
        
        # Show TCP packets with flags or specific ports
        if protocol == 'tcp':
            flags = packet_info.get('flags', '')
            src_port = packet_info.get('src_port', 0)
            dst_port = packet_info.get('dst_port', 0)
            
            # Show SYN, FIN, RST packets or common service ports
            if any(flag in flags for flag in ['S', 'F', 'R']) or \
               any(port in [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995] 
                   for port in [src_port, dst_port]):
                return True
        
        return False
    
    def _print_packet_info(self, packet_info):
        """
        Print formatted packet information.
        
        Args:
            packet_info (dict): Parsed packet information
        """
        timestamp = packet_info.get('timestamp', datetime.now().strftime('%H:%M:%S'))
        protocol = packet_info.get('protocol', 'Unknown').upper()
        src_ip = packet_info.get('src_ip', 'Unknown')
        dst_ip = packet_info.get('dst_ip', 'Unknown')
        
        # Color code by protocol
        color = Fore.WHITE
        if protocol == 'HTTP':
            color = Fore.GREEN
        elif protocol == 'DNS':
            color = Fore.BLUE
        elif protocol == 'TCP':
            color = Fore.YELLOW
        elif protocol == 'UDP':
            color = Fore.MAGENTA
        elif protocol == 'ARP':
            color = Fore.CYAN
        
        base_info = f"{color}[{timestamp}] {protocol:<6} {src_ip:<15} -> {dst_ip:<15}"
        
        # Add protocol-specific information
        if protocol in ['TCP', 'UDP']:
            src_port = packet_info.get('src_port', '')
            dst_port = packet_info.get('dst_port', '')
            info = f"{base_info} ({src_port} -> {dst_port})"
            
            if protocol == 'TCP':
                flags = packet_info.get('flags', '')
                if flags:
                    info += f" [{flags}]"
        
        elif protocol == 'DNS':
            query = packet_info.get('dns_query', '')
            query_type = packet_info.get('dns_type', '')
            if query:
                info = f"{base_info} Query: {query} ({query_type})"
            else:
                info = base_info
                
        elif protocol == 'HTTP':
            method = packet_info.get('http_method', '')
            url = packet_info.get('http_url', '')
            if method and url:
                info = f"{base_info} {method} {url}"
            else:
                info = base_info
                
        elif protocol == 'ARP':
            operation = packet_info.get('arp_operation', '')
            hw_src = packet_info.get('arp_hw_src', '')
            hw_dst = packet_info.get('arp_hw_dst', '')
            info = f"{base_info} {operation} {hw_src}"
        else:
            info = base_info
        
        print(info)
    
    def _print_alert(self, alert):
        """
        Print security alert with appropriate formatting.
        
        Args:
            alert (dict): Alert information
        """
        alert_type = alert.get('type', 'Unknown')
        severity = alert.get('severity', 'LOW')
        message = alert.get('message', '')
        timestamp = alert.get('timestamp', datetime.now().strftime('%H:%M:%S'))
        
        # Color code by severity
        if severity == 'HIGH':
            color = Fore.RED + Back.WHITE
        elif severity == 'MEDIUM':
            color = Fore.YELLOW
        else:
            color = Fore.BLUE
        
        alert_msg = f"\n{color}[ALERT] {timestamp} - {severity} - {alert_type}: {message}{Style.RESET_ALL}\n"
        print(alert_msg)
    
    def start_capture(self):
        """Start packet capture on the specified interface."""
        try:
            self._print_banner()
            
            # Check if we can capture packets
            if not self._check_capture_capability():
                return
            
            # Auto-detect interface if not specified
            if not self.interface:
                self.interface = self._get_default_interface()
                print(f"{Fore.GREEN}[INFO] Auto-detected interface: {self.interface}")
            
            print(f"{Fore.GREEN}[INFO] Starting packet capture on {self.interface}...")
            print(f"{Fore.GREEN}[INFO] Press Ctrl+C to stop capture")
            print()
            
            self.running = True
            
            # Start packet capture with error handling
            try:
                sniff(iface=self.interface, prn=self._packet_handler, store=0, stop_filter=lambda x: not self.running)
            except OSError as e:
                if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                    self._handle_windows_capture_error()
                else:
                    raise e
            
        except PermissionError:
            print(f"{Fore.RED}[ERROR] Permission denied. Please run as administrator/root.")
            sys.exit(1)
        except Exception as e:
            print(f"{Fore.RED}[ERROR] Failed to start capture: {e}")
            if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                self._handle_windows_capture_error()
            else:
                sys.exit(1)
    
    def stop_capture(self):
        """Stop packet capture and cleanup."""
        self.running = False
        
        # Final statistics
        print(f"\n{Fore.GREEN}[INFO] Capture stopped. Final statistics:")
        for key, value in self.stats.items():
            print(f"  {key.replace('_', ' ').title()}: {value}")
        
        # Save and close logs
        self.packet_logger.close()
        print(f"{Fore.GREEN}[INFO] Logs saved to: {self.output_file}.{self.log_format}")
        
        if self.stats['alerts'] > 0:
            print(f"{Fore.YELLOW}[WARNING] {self.stats['alerts']} security alerts detected! Check logs for details.")
    
    def _check_capture_capability(self):
        """Check if packet capture is possible on this system."""
        import platform
        
        try:
            # Test basic Scapy functionality
            interfaces = get_if_list()
            if not interfaces:
                print(f"{Fore.RED}[ERROR] No network interfaces found.")
                return False
            
            # Platform-specific checks
            system = platform.system()
            if system == "Windows":
                return self._check_windows_capture()
            elif system in ["Linux", "Darwin"]:
                return self._check_unix_capture()
            else:
                print(f"{Fore.YELLOW}[WARNING] Unsupported platform: {system}")
                return True  # Try anyway
                
        except Exception as e:
            print(f"{Fore.RED}[ERROR] Failed to check capture capability: {e}")
            return False
    
    def _check_windows_capture(self):
        """Check Windows-specific capture requirements."""
        try:
            # Try to create a simple socket to test Npcap
            from scapy.arch.windows import get_windows_if_list
            
            # Check for Npcap installation
            import os
            npcap_paths = [
                "C:/Windows/System32/Npcap",
                "C:/Windows/SysWOW64/Npcap"
            ]
            
            npcap_found = any(os.path.exists(path) for path in npcap_paths)
            
            if not npcap_found:
                print(f"{Fore.RED}[ERROR] Npcap not found!")
                self._show_npcap_instructions()
                return False
            
            # Test if we can access interfaces
            try:
                win_interfaces = get_windows_if_list()
                if not win_interfaces:
                    print(f"{Fore.RED}[ERROR] No Windows interfaces accessible.")
                    return False
                    
                return True
                
            except Exception as e:
                if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                    print(f"{Fore.RED}[ERROR] Npcap/WinPcap not properly configured.")
                    self._show_npcap_instructions()
                    return False
                else:
                    print(f"{Fore.YELLOW}[WARNING] Interface test failed: {e}")
                    return True  # Try anyway
                
        except ImportError:
            print(f"{Fore.YELLOW}[WARNING] Cannot import Windows-specific modules.")
            return True  # Try anyway
        except Exception as e:
            print(f"{Fore.YELLOW}[WARNING] Windows capture check failed: {e}")
            return True  # Try anyway
    
    def _check_unix_capture(self):
        """Check Unix/Linux capture requirements."""
        import os
        
        # Check if running as root
        if os.geteuid() != 0:
            print(f"{Fore.RED}[ERROR] Root privileges required for packet capture.")
            print(f"{Fore.YELLOW}[INFO] Please run with: sudo python {' '.join(sys.argv)}")
            return False
        
        return True
    
    def _show_npcap_instructions(self):
        """Show Npcap installation instructions."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}           NPCAP INSTALLATION REQUIRED")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.YELLOW}To capture packets on Windows, you need Npcap:")
        print(f"{Fore.GREEN}1. Download Npcap from: {Fore.BLUE}https://nmap.org/npcap/")
        print(f"{Fore.GREEN}2. Run installer as Administrator")
        print(f"{Fore.GREEN}3. Check 'Install Npcap in WinPcap API-compatible mode'")
        print(f"{Fore.GREEN}4. Restart your computer")
        print(f"{Fore.GREEN}5. Run this script as Administrator")
        print(f"\n{Fore.YELLOW}Alternative: Use the demo mode without packet capture:")
        print(f"{Fore.CYAN}   python run_example.py")
        print(f"{Fore.CYAN}{'='*60}\n")
    
    def _handle_windows_capture_error(self):
        """Handle Windows-specific capture errors."""
        print(f"\n{Fore.RED}[ERROR] Windows packet capture failed!")
        print(f"{Fore.YELLOW}This is likely due to Npcap not being properly installed.")
        self._show_npcap_instructions()
        
        # Offer alternative
        print(f"{Fore.CYAN}[INFO] You can still:")
        print(f"{Fore.GREEN}1. Run the demo: python run_example.py")
        print(f"{Fore.GREEN}2. Install Npcap and try again")
        print(f"{Fore.GREEN}3. Use a Linux/macOS system for packet capture")
    
    def _get_default_interface(self):
        """
        Get the default network interface for packet capture.
        
        Returns:
            str: Interface name
        """
        try:
            # Try to get the default route interface
            route = conf.route.route("8.8.8.8")
            if route and len(route) >= 4:
                return route[0]
            
            # Fallback to first available interface
            interfaces = get_if_list()
            for iface in interfaces:
                if iface != 'lo' and not iface.startswith('lo'):
                    return iface
            
            return interfaces[0] if interfaces else None
            
        except Exception:
            # Last resort - try common interface names
            common_interfaces = ['eth0', 'wlan0', 'en0', 'Wi-Fi', 'Ethernet']
            for iface in common_interfaces:
                if iface in get_if_list():
                    return iface
            
            return get_if_list()[0] if get_if_list() else None


def main():
    """Main entry point for the application."""
    parser = argparse.ArgumentParser(
        description="Mini Wireshark - Network Packet Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python mini_wireshark.py                    # Auto-detect interface
  python mini_wireshark.py -i eth0           # Specific interface
  python mini_wireshark.py -o capture_logs   # Custom output file
  python mini_wireshark.py -f csv            # CSV output format
        """
    )
    
    parser.add_argument('-i', '--interface', 
                       help='Network interface to capture on (auto-detect if not specified)')
    parser.add_argument('-o', '--output', 
                       default='network_capture',
                       help='Output file base name (default: network_capture)')
    parser.add_argument('-f', '--format', 
                       choices=['json', 'csv'], 
                       default='json',
                       help='Output format (default: json)')
    parser.add_argument('--list-interfaces', 
                       action='store_true',
                       help='List available network interfaces')
    
    args = parser.parse_args()
    
    # List interfaces if requested
    if args.list_interfaces:
        print("Available network interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)
    
    # Create and start Mini Wireshark
    mini_wireshark = MiniWireshark(
        interface=args.interface,
        output_file=args.output,
        log_format=args.format
    )
    
    mini_wireshark.start_capture()


if __name__ == "__main__":
    main()
