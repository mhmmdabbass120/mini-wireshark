#!/usr/bin/env python3
"""
Example script demonstrating how to use the Mini Wireshark components
This script shows basic usage and can be used for testing without root privileges
"""

import time
import json
from datetime import datetime

# Import our modules
from protocol_parsers import ProtocolParser
from threat_detector import ThreatDetector
from packet_logger import PacketLogger
from packet_analyzer import PacketAnalyzer

def create_sample_packet_info():
    """Create sample packet data for demonstration."""
    sample_packets = [
        {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'protocol': 'TCP',
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'src_port': 54321,
            'dst_port': 53,
            'size': 64,
            'flags': 'S',
            'flags_int': 2
        },
        {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'protocol': 'DNS',
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'src_port': 54321,
            'dst_port': 53,
            'size': 78,
            'dns_query': 'malware.com',
            'dns_type': 1
        },
        {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'protocol': 'HTTP',
            'src_ip': '192.168.1.100',
            'dst_ip': '93.184.216.34',
            'src_port': 54322,
            'dst_port': 80,
            'size': 512,
            'http_method': 'GET',
            'http_url': 'http://example.com/index.html',
            'http_host': 'example.com'
        },
        {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
            'protocol': 'ARP',
            'src_ip': '192.168.1.1',
            'dst_ip': '192.168.1.100',
            'arp_operation': 'Reply',
            'arp_hw_src': '00:11:22:33:44:55',
            'arp_hw_dst': 'aa:bb:cc:dd:ee:ff',
            'size': 42
        }
    ]
    return sample_packets

def demonstrate_threat_detection():
    """Demonstrate threat detection capabilities."""
    print("🔍 Demonstrating Threat Detection:")
    print("=" * 50)
    
    threat_detector = ThreatDetector()
    sample_packets = create_sample_packet_info()
    
    for packet_info in sample_packets:
        # Note: In real usage, this would be called with actual Scapy packet objects
        # For demo purposes, we're just showing the packet_info analysis
        print(f"Analyzing packet: {packet_info['protocol']} {packet_info['src_ip']} -> {packet_info['dst_ip']}")
        
        # Simulate some threat scenarios
        if packet_info['protocol'] == 'DNS' and 'malware.com' in packet_info.get('dns_query', ''):
            alerts = [{
                'type': 'Malicious Domain Query',
                'severity': 'HIGH',
                'message': f"Query to known malicious domain: {packet_info['dns_query']}",
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'domain': packet_info['dns_query']
            }]
            for alert in alerts:
                print(f"  🚨 ALERT: {alert['severity']} - {alert['message']}")
        else:
            print("  ✅ No threats detected")
        print()

def demonstrate_logging():
    """Demonstrate logging capabilities."""
    print("📝 Demonstrating Logging System:")
    print("=" * 50)
    
    # JSON logging
    json_logger = PacketLogger("demo_capture", "json")
    print(f"JSON Logger initialized")
    
    sample_packets = create_sample_packet_info()
    
    for i, packet_info in enumerate(sample_packets):
        # Create a sample alert for some packets
        alerts = []
        if packet_info['protocol'] == 'DNS' and 'malware.com' in packet_info.get('dns_query', ''):
            alerts = [{
                'type': 'Demo Alert',
                'severity': 'MEDIUM',
                'message': f"Demo alert for packet {i+1}",
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }]
        
        json_logger.log_packet(packet_info, alerts)
        print(f"  Logged packet {i+1}: {packet_info['protocol']} traffic")
    
    # Display statistics
    stats = json_logger.get_statistics()
    print(f"\nLogging Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    json_logger.close()
    print()

def demonstrate_analysis():
    """Demonstrate packet analysis capabilities."""
    print("📊 Demonstrating Packet Analysis:")
    print("=" * 50)
    
    analyzer = PacketAnalyzer()
    sample_packets = create_sample_packet_info()
    
    for i, packet_info in enumerate(sample_packets):
        print(f"Analyzing packet {i+1}: {packet_info['protocol']}")
        
        # Note: In real usage, this would be called with actual Scapy packet objects
        # For demo purposes, we're showing the structure
        analysis_result = {
            'packet_id': f"demo_packet_{i+1}",
            'protocol': packet_info['protocol'],
            'timestamp': packet_info['timestamp'],
            'flow_analysis': f"Flow analysis for {packet_info['src_ip']} -> {packet_info['dst_ip']}",
            'session_tracking': f"Session tracking for {packet_info['protocol']} traffic"
        }
        
        print(f"  Flow: {packet_info['src_ip']}:{packet_info.get('src_port', 'N/A')} -> {packet_info['dst_ip']}:{packet_info.get('dst_port', 'N/A')}")
        print(f"  Size: {packet_info['size']} bytes")
        print(f"  Analysis: {analysis_result['flow_analysis']}")
        print()
    
    stats = analyzer.get_statistics()
    print(f"Analysis Statistics:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
    print()

def demonstrate_protocol_parsing():
    """Demonstrate protocol parsing capabilities."""
    print("🔍 Demonstrating Protocol Parsing:")
    print("=" * 50)
    
    parser = ProtocolParser()
    sample_packets = create_sample_packet_info()
    
    for i, packet_info in enumerate(sample_packets):
        print(f"Packet {i+1} - {packet_info['protocol']} Protocol:")
        print(f"  Source: {packet_info['src_ip']}:{packet_info.get('src_port', 'N/A')}")
        print(f"  Destination: {packet_info['dst_ip']}:{packet_info.get('dst_port', 'N/A')}")
        print(f"  Size: {packet_info['size']} bytes")
        
        # Protocol-specific information
        if packet_info['protocol'] == 'TCP':
            print(f"  TCP Flags: {packet_info.get('flags', 'N/A')}")
        elif packet_info['protocol'] == 'DNS':
            print(f"  DNS Query: {packet_info.get('dns_query', 'N/A')}")
        elif packet_info['protocol'] == 'HTTP':
            print(f"  HTTP Method: {packet_info.get('http_method', 'N/A')}")
            print(f"  URL: {packet_info.get('http_url', 'N/A')}")
        elif packet_info['protocol'] == 'ARP':
            print(f"  ARP Operation: {packet_info.get('arp_operation', 'N/A')}")
            print(f"  Hardware Source: {packet_info.get('arp_hw_src', 'N/A')}")
        
        print()

def main():
    """Main demonstration function."""
    print("🌐 Mini Wireshark - Component Demonstration")
    print("=" * 60)
    print("This script demonstrates the capabilities of Mini Wireshark")
    print("without requiring root privileges or actual packet capture.")
    print("=" * 60)
    print()
    
    try:
        # Demonstrate each component
        demonstrate_protocol_parsing()
        demonstrate_threat_detection()
        demonstrate_analysis()
        demonstrate_logging()
        
        print("✅ Demonstration completed successfully!")
        print()
        print("💡 To run actual packet capture, use:")
        print("   sudo python mini_wireshark.py  (Linux/macOS)")
        print("   python mini_wireshark.py      (Windows as Administrator)")
        print()
        print("📁 Check the 'logs/' directory for generated demo files.")
        
    except Exception as e:
        print(f"❌ Error during demonstration: {e}")
        print("Please ensure all required modules are properly installed.")

if __name__ == "__main__":
    main()

