"""
Packet Logger for Mini Wireshark
Handles logging of captured packets and security alerts to JSON and CSV formats.
"""

import json
import csv
import os
from datetime import datetime
from pathlib import Path

try:
    import pandas as pd
except ImportError:
    print("Warning: pandas not available. CSV functionality may be limited.")
    pd = None


class PacketLogger:
    """
    Logger for network packets and security alerts.
    Supports both JSON and CSV output formats.
    """
    
    def __init__(self, output_file="network_capture", log_format="json"):
        """
        Initialize the packet logger.
        
        Args:
            output_file (str): Base name for output files
            log_format (str): Output format ('json' or 'csv')
        """
        self.output_file = output_file
        self.log_format = log_format.lower()
        self.packet_count = 0
        self.alert_count = 0
        
        # Create output directory if it doesn't exist
        self.output_dir = Path("logs")
        self.output_dir.mkdir(exist_ok=True)
        
        # Set up file paths
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.packets_file = self.output_dir / f"{output_file}_packets_{timestamp}.{self.log_format}"
        self.alerts_file = self.output_dir / f"{output_file}_alerts_{timestamp}.{self.log_format}"
        
        # Initialize files based on format
        if self.log_format == "json":
            self._init_json_files()
        elif self.log_format == "csv":
            self._init_csv_files()
        else:
            raise ValueError(f"Unsupported log format: {log_format}")
        
        print(f"[INFO] Logging packets to: {self.packets_file}")
        print(f"[INFO] Logging alerts to: {self.alerts_file}")
    
    def _init_json_files(self):
        """Initialize JSON log files."""
        # Create initial JSON structure
        with open(self.packets_file, 'w') as f:
            json.dump({
                "metadata": {
                    "created": datetime.now().isoformat(),
                    "format": "json",
                    "version": "1.0"
                },
                "packets": []
            }, f, indent=2)
        
        with open(self.alerts_file, 'w') as f:
            json.dump({
                "metadata": {
                    "created": datetime.now().isoformat(),
                    "format": "json",
                    "version": "1.0"
                },
                "alerts": []
            }, f, indent=2)
    
    def _init_csv_files(self):
        """Initialize CSV log files with headers."""
        # Packet CSV headers
        packet_headers = [
            'timestamp', 'protocol', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
            'size', 'flags', 'eth_src', 'eth_dst', 'ip_ttl', 'tcp_seq', 'tcp_ack',
            'dns_query', 'dns_type', 'http_method', 'http_url', 'http_status_code',
            'arp_operation', 'arp_hw_src', 'arp_hw_dst', 'icmp_type', 'raw_packet'
        ]
        
        with open(self.packets_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(packet_headers)
        
        # Alert CSV headers
        alert_headers = [
            'timestamp', 'alert_type', 'severity', 'message', 'src_ip', 'dst_ip',
            'additional_info'
        ]
        
        with open(self.alerts_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(alert_headers)
    
    def log_packet(self, packet_info, alerts=None):
        """
        Log a packet and any associated alerts.
        
        Args:
            packet_info (dict): Parsed packet information
            alerts (list): List of alert dictionaries (optional)
        """
        try:
            # Log packet data
            if self.log_format == "json":
                self._log_packet_json(packet_info)
            elif self.log_format == "csv":
                self._log_packet_csv(packet_info)
            
            self.packet_count += 1
            
            # Log alerts if any
            if alerts:
                for alert in alerts:
                    self.log_alert(alert)
                    
        except Exception as e:
            print(f"[ERROR] Failed to log packet: {e}")
    
    def log_alert(self, alert):
        """
        Log a security alert.
        
        Args:
            alert (dict): Alert information
        """
        try:
            if self.log_format == "json":
                self._log_alert_json(alert)
            elif self.log_format == "csv":
                self._log_alert_csv(alert)
            
            self.alert_count += 1
            
        except Exception as e:
            print(f"[ERROR] Failed to log alert: {e}")
    
    def _log_packet_json(self, packet_info):
        """Log packet to JSON file."""
        # Read current data
        with open(self.packets_file, 'r') as f:
            data = json.load(f)
        
        # Add new packet
        data["packets"].append(packet_info)
        
        # Update metadata
        data["metadata"]["last_updated"] = datetime.now().isoformat()
        data["metadata"]["packet_count"] = len(data["packets"])
        
        # Write back to file
        with open(self.packets_file, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    
    def _log_packet_csv(self, packet_info):
        """Log packet to CSV file."""
        # Define the order of fields for CSV
        csv_fields = [
            'timestamp', 'protocol', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
            'size', 'flags', 'eth_src', 'eth_dst', 'ip_ttl', 'tcp_seq', 'tcp_ack',
            'dns_query', 'dns_type', 'http_method', 'http_url', 'http_status_code',
            'arp_operation', 'arp_hw_src', 'arp_hw_dst', 'icmp_type', 'raw_packet'
        ]
        
        # Extract values in the correct order
        row = []
        for field in csv_fields:
            value = packet_info.get(field, '')
            # Convert complex data types to strings
            if isinstance(value, (dict, list)):
                value = json.dumps(value)
            elif value is None:
                value = ''
            row.append(str(value))
        
        # Append to CSV file
        with open(self.packets_file, 'a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(row)
    
    def _log_alert_json(self, alert):
        """Log alert to JSON file."""
        # Read current data
        with open(self.alerts_file, 'r') as f:
            data = json.load(f)
        
        # Add new alert
        data["alerts"].append(alert)
        
        # Update metadata
        data["metadata"]["last_updated"] = datetime.now().isoformat()
        data["metadata"]["alert_count"] = len(data["alerts"])
        
        # Write back to file
        with open(self.alerts_file, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    
    def _log_alert_csv(self, alert):
        """Log alert to CSV file."""
        row = [
            alert.get('timestamp', ''),
            alert.get('type', ''),
            alert.get('severity', ''),
            alert.get('message', ''),
            alert.get('src_ip', ''),
            alert.get('dst_ip', ''),
            json.dumps({k: v for k, v in alert.items() 
                       if k not in ['timestamp', 'type', 'severity', 'message', 'src_ip', 'dst_ip']})
        ]
        
        # Append to CSV file
        with open(self.alerts_file, 'a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(row)
    
    def get_statistics(self):
        """Get logging statistics."""
        return {
            'packets_logged': self.packet_count,
            'alerts_logged': self.alert_count,
            'packets_file': str(self.packets_file),
            'alerts_file': str(self.alerts_file),
            'format': self.log_format
        }
    
    def create_summary_report(self):
        """Create a summary report of captured data."""
        try:
            if self.log_format == "json":
                return self._create_json_summary()
            elif self.log_format == "csv" and pd is not None:
                return self._create_csv_summary()
            else:
                return "Summary generation not available for this format."
        except Exception as e:
            return f"Error generating summary: {e}"
    
    def _create_json_summary(self):
        """Create summary from JSON logs."""
        try:
            # Read packet data
            with open(self.packets_file, 'r') as f:
                packet_data = json.load(f)
            
            # Read alert data
            with open(self.alerts_file, 'r') as f:
                alert_data = json.load(f)
            
            packets = packet_data.get('packets', [])
            alerts = alert_data.get('alerts', [])
            
            # Protocol distribution
            protocols = {}
            for packet in packets:
                protocol = packet.get('protocol', 'Unknown')
                protocols[protocol] = protocols.get(protocol, 0) + 1
            
            # Alert severity distribution
            alert_severities = {}
            for alert in alerts:
                severity = alert.get('severity', 'Unknown')
                alert_severities[severity] = alert_severities.get(severity, 0) + 1
            
            # Top source IPs
            src_ips = {}
            for packet in packets:
                src_ip = packet.get('src_ip')
                if src_ip:
                    src_ips[src_ip] = src_ips.get(src_ip, 0) + 1
            
            top_src_ips = sorted(src_ips.items(), key=lambda x: x[1], reverse=True)[:10]
            
            summary = {
                'total_packets': len(packets),
                'total_alerts': len(alerts),
                'protocol_distribution': protocols,
                'alert_severity_distribution': alert_severities,
                'top_source_ips': dict(top_src_ips),
                'capture_duration': self._calculate_duration(packets),
                'generated_at': datetime.now().isoformat()
            }
            
            # Save summary
            summary_file = self.output_dir / f"{self.output_file}_summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(summary_file, 'w') as f:
                json.dump(summary, f, indent=2)
            
            return f"Summary saved to: {summary_file}"
            
        except Exception as e:
            return f"Error creating JSON summary: {e}"
    
    def _create_csv_summary(self):
        """Create summary from CSV logs using pandas."""
        try:
            # Read packet data
            packets_df = pd.read_csv(self.packets_file)
            alerts_df = pd.read_csv(self.alerts_file)
            
            # Protocol distribution
            protocol_dist = packets_df['protocol'].value_counts().to_dict()
            
            # Alert severity distribution
            if not alerts_df.empty:
                severity_dist = alerts_df['severity'].value_counts().to_dict()
            else:
                severity_dist = {}
            
            # Top source IPs
            top_src_ips = packets_df['src_ip'].value_counts().head(10).to_dict()
            
            summary = {
                'total_packets': len(packets_df),
                'total_alerts': len(alerts_df),
                'protocol_distribution': protocol_dist,
                'alert_severity_distribution': severity_dist,
                'top_source_ips': top_src_ips,
                'generated_at': datetime.now().isoformat()
            }
            
            # Save summary
            summary_file = self.output_dir / f"{self.output_file}_summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(summary_file, 'w') as f:
                json.dump(summary, f, indent=2)
            
            return f"Summary saved to: {summary_file}"
            
        except Exception as e:
            return f"Error creating CSV summary: {e}"
    
    def _calculate_duration(self, packets):
        """Calculate capture duration from packet timestamps."""
        if len(packets) < 2:
            return "N/A"
        
        try:
            first_time = datetime.fromisoformat(packets[0]['timestamp'])
            last_time = datetime.fromisoformat(packets[-1]['timestamp'])
            duration = last_time - first_time
            return str(duration)
        except:
            return "N/A"
    
    def close(self):
        """Close logger and perform cleanup."""
        print(f"[INFO] Packet logging complete:")
        print(f"  Packets logged: {self.packet_count}")
        print(f"  Alerts logged: {self.alert_count}")
        print(f"  Format: {self.log_format.upper()}")
        
        # Generate summary report
        if self.packet_count > 0:
            summary_result = self.create_summary_report()
            print(f"  {summary_result}")
        
        # File information
        if self.packets_file.exists():
            size_bytes = self.packets_file.stat().st_size
            size_mb = size_bytes / (1024 * 1024)
            print(f"  Packets file: {self.packets_file} ({size_mb:.2f} MB)")
        
        if self.alerts_file.exists():
            size_bytes = self.alerts_file.stat().st_size
            size_kb = size_bytes / 1024
            print(f"  Alerts file: {self.alerts_file} ({size_kb:.2f} KB)")


class LogAnalyzer:
    """
    Utility class for analyzing logged network data.
    """
    
    def __init__(self, log_file_path):
        """
        Initialize log analyzer.
        
        Args:
            log_file_path (str): Path to the log file to analyze
        """
        self.log_file_path = Path(log_file_path)
        self.log_format = self.log_file_path.suffix.lower().lstrip('.')
    
    def analyze_traffic_patterns(self):
        """Analyze traffic patterns from logs."""
        if self.log_format == 'json':
            return self._analyze_json_patterns()
        elif self.log_format == 'csv' and pd is not None:
            return self._analyze_csv_patterns()
        else:
            return "Analysis not available for this format."
    
    def _analyze_json_patterns(self):
        """Analyze patterns from JSON logs."""
        try:
            with open(self.log_file_path, 'r') as f:
                data = json.load(f)
            
            packets = data.get('packets', [])
            
            # Time-based analysis
            hourly_traffic = {}
            for packet in packets:
                timestamp = packet.get('timestamp', '')
                if timestamp:
                    hour = timestamp.split(' ')[1].split(':')[0] if ' ' in timestamp else '00'
                    hourly_traffic[hour] = hourly_traffic.get(hour, 0) + 1
            
            # Protocol analysis
            protocol_sizes = {}
            for packet in packets:
                protocol = packet.get('protocol', 'Unknown')
                size = packet.get('size', 0)
                if protocol not in protocol_sizes:
                    protocol_sizes[protocol] = {'count': 0, 'total_size': 0}
                protocol_sizes[protocol]['count'] += 1
                protocol_sizes[protocol]['total_size'] += int(size) if isinstance(size, (int, str)) and str(size).isdigit() else 0
            
            return {
                'hourly_traffic': hourly_traffic,
                'protocol_analysis': protocol_sizes,
                'total_packets': len(packets)
            }
            
        except Exception as e:
            return f"Error analyzing JSON: {e}"
    
    def _analyze_csv_patterns(self):
        """Analyze patterns from CSV logs."""
        try:
            df = pd.read_csv(self.log_file_path)
            
            # Convert timestamp to datetime
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df['hour'] = df['timestamp'].dt.hour
            
            # Hourly traffic
            hourly_traffic = df['hour'].value_counts().sort_index().to_dict()
            
            # Protocol analysis
            protocol_analysis = {}
            for protocol in df['protocol'].unique():
                if pd.notna(protocol):
                    subset = df[df['protocol'] == protocol]
                    protocol_analysis[protocol] = {
                        'count': len(subset),
                        'total_size': subset['size'].sum() if 'size' in subset.columns else 0
                    }
            
            return {
                'hourly_traffic': hourly_traffic,
                'protocol_analysis': protocol_analysis,
                'total_packets': len(df)
            }
            
        except Exception as e:
            return f"Error analyzing CSV: {e}"

