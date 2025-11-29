"""
Threat Detection Module for Mini Wireshark
Detects various network security threats and anomalies including:
- ARP spoofing attacks
- SYN flood attacks
- DNS anomalies and suspicious queries
- Port scanning
- Unusual traffic patterns
"""

import time
from datetime import datetime, timedelta
from collections import defaultdict, deque
import ipaddress

try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.dns import DNS
    from scapy.layers.l2 import ARP
except ImportError:
    print("Error: Scapy not installed. Please install with: pip install scapy")
    exit(1)


class ThreatDetector:
    """
    Network threat detection system for identifying suspicious activities.
    """
    
    def __init__(self):
        """Initialize the threat detector with tracking structures."""
        
        # ARP spoofing detection
        self.arp_table = {}  # IP -> (MAC, last_seen)
        self.arp_conflicts = defaultdict(list)  # IP -> [(MAC, timestamp), ...]
        
        # SYN flood detection
        self.syn_tracker = defaultdict(deque)  # dst_ip -> deque of syn timestamps
        self.syn_threshold = 50  # SYN packets per minute threshold
        self.syn_window = 60  # Time window in seconds
        
        # DNS anomaly detection
        self.dns_queries = defaultdict(int)  # domain -> count
        self.suspicious_domains = set()
        self.dns_query_history = deque(maxlen=1000)  # Recent queries for pattern analysis
        
        # Port scanning detection
        self.port_scan_tracker = defaultdict(lambda: defaultdict(set))  # src_ip -> dst_ip -> set of ports
        self.port_scan_threshold = 10  # Different ports threshold
        self.port_scan_window = 300  # 5 minutes
        self.port_scan_history = defaultdict(deque)  # src_ip -> deque of (dst_ip, port, timestamp)
        
        # Connection tracking for anomaly detection
        self.connection_tracker = defaultdict(lambda: {'syn': 0, 'ack': 0, 'fin': 0, 'rst': 0})
        
        # Rate limiting for alerts (to avoid spam)
        self.alert_throttle = defaultdict(float)  # alert_key -> last_alert_time
        self.throttle_duration = 60  # Minimum seconds between same alert types
        
        # Known malicious indicators
        self.malicious_domains = {
            'malware.com', 'phishing.net', 'trojan.org', 'botnet.info',
            'c2server.com', 'maliciousdomain.net'
        }
        
        # Suspicious TLDs and patterns
        self.suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.pw', '.cc'}
        self.dga_patterns = []  # Domain Generation Algorithm patterns
    
    def analyze_packet(self, packet, packet_info):
        """
        Analyze a packet for potential threats.
        
        Args:
            packet: Scapy packet object
            packet_info: Parsed packet information from ProtocolParser
            
        Returns:
            list: List of alert dictionaries
        """
        alerts = []
        
        try:
            # ARP-based threat detection
            if packet.haslayer(ARP):
                arp_alerts = self._detect_arp_threats(packet[ARP], packet_info)
                alerts.extend(arp_alerts)
            
            # TCP-based threat detection
            if packet.haslayer(TCP):
                tcp_alerts = self._detect_tcp_threats(packet[TCP], packet_info)
                alerts.extend(tcp_alerts)
            
            # DNS-based threat detection
            if packet.haslayer(DNS):
                dns_alerts = self._detect_dns_threats(packet[DNS], packet_info)
                alerts.extend(dns_alerts)
            
            # General IP-based threat detection
            if packet.haslayer(IP):
                ip_alerts = self._detect_ip_threats(packet[IP], packet_info)
                alerts.extend(ip_alerts)
            
            return alerts
            
        except Exception as e:
            # Log error but don't stop processing
            return [{
                'type': 'Detection Error',
                'severity': 'LOW',
                'message': f'Error analyzing packet: {str(e)}',
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }]
    
    def _detect_arp_threats(self, arp_layer, packet_info):
        """Detect ARP-based threats like spoofing."""
        alerts = []
        
        try:
            src_ip = arp_layer.psrc
            src_mac = arp_layer.hwsrc
            operation = arp_layer.op
            
            # Only process ARP replies for spoofing detection
            if operation == 2:  # ARP Reply
                current_time = time.time()
                
                # Check if we've seen this IP before
                if src_ip in self.arp_table:
                    stored_mac, last_seen = self.arp_table[src_ip]
                    
                    # Check for MAC address change (potential spoofing)
                    if stored_mac != src_mac:
                        # Record the conflict
                        self.arp_conflicts[src_ip].append((src_mac, current_time))
                        
                        # Check if this is recent enough to be suspicious
                        if current_time - last_seen < 300:  # 5 minutes
                            alert_key = f"arp_spoof_{src_ip}"
                            if self._should_alert(alert_key):
                                alerts.append({
                                    'type': 'ARP Spoofing',
                                    'severity': 'HIGH',
                                    'message': f'ARP spoofing detected! IP {src_ip} changed from MAC {stored_mac} to {src_mac}',
                                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                    'src_ip': src_ip,
                                    'old_mac': stored_mac,
                                    'new_mac': src_mac,
                                    'details': {
                                        'conflict_count': len(self.arp_conflicts[src_ip]),
                                        'time_since_last': current_time - last_seen
                                    }
                                })
                
                # Update ARP table
                self.arp_table[src_ip] = (src_mac, current_time)
                
                # Clean old conflicts (older than 1 hour)
                if src_ip in self.arp_conflicts:
                    self.arp_conflicts[src_ip] = [
                        (mac, ts) for mac, ts in self.arp_conflicts[src_ip]
                        if current_time - ts < 3600
                    ]
        
        except Exception as e:
            pass  # Silently handle parsing errors
        
        return alerts
    
    def _detect_tcp_threats(self, tcp_layer, packet_info):
        """Detect TCP-based threats like SYN floods and port scans."""
        alerts = []
        
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            src_port = packet_info.get('src_port')
            dst_port = packet_info.get('dst_port')
            flags = packet_info.get('flags_int', 0)
            current_time = time.time()
            
            # SYN flood detection
            if flags & 0x02:  # SYN flag
                self.syn_tracker[dst_ip].append(current_time)
                
                # Remove old entries outside the time window
                while (self.syn_tracker[dst_ip] and 
                       current_time - self.syn_tracker[dst_ip][0] > self.syn_window):
                    self.syn_tracker[dst_ip].popleft()
                
                # Check if threshold exceeded
                if len(self.syn_tracker[dst_ip]) > self.syn_threshold:
                    alert_key = f"syn_flood_{dst_ip}"
                    if self._should_alert(alert_key):
                        alerts.append({
                            'type': 'SYN Flood',
                            'severity': 'HIGH',
                            'message': f'SYN flood detected against {dst_ip} ({len(self.syn_tracker[dst_ip])} SYN packets in {self.syn_window}s)',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'target_ip': dst_ip,
                            'packet_count': len(self.syn_tracker[dst_ip]),
                            'time_window': self.syn_window
                        })
            
            # Port scanning detection
            if src_ip and dst_ip and dst_port:
                # Track port access patterns
                self.port_scan_tracker[src_ip][dst_ip].add(dst_port)
                self.port_scan_history[src_ip].append((dst_ip, dst_port, current_time))
                
                # Clean old history
                while (self.port_scan_history[src_ip] and 
                       current_time - self.port_scan_history[src_ip][0][2] > self.port_scan_window):
                    self.port_scan_history[src_ip].popleft()
                
                # Check for port scanning behavior
                unique_ports = len(self.port_scan_tracker[src_ip][dst_ip])
                if unique_ports > self.port_scan_threshold:
                    alert_key = f"port_scan_{src_ip}_{dst_ip}"
                    if self._should_alert(alert_key):
                        recent_ports = set()
                        for _, port, ts in self.port_scan_history[src_ip]:
                            if current_time - ts <= self.port_scan_window:
                                recent_ports.add(port)
                        
                        alerts.append({
                            'type': 'Port Scan',
                            'severity': 'MEDIUM',
                            'message': f'Port scan detected from {src_ip} to {dst_ip} ({len(recent_ports)} ports in {self.port_scan_window/60:.1f}m)',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'scanner_ip': src_ip,
                            'target_ip': dst_ip,
                            'ports_scanned': len(recent_ports),
                            'time_window': self.port_scan_window
                        })
            
            # Connection anomaly detection
            if dst_ip:
                conn_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}"
                
                if flags & 0x02:  # SYN
                    self.connection_tracker[conn_key]['syn'] += 1
                elif flags & 0x10:  # ACK
                    self.connection_tracker[conn_key]['ack'] += 1
                elif flags & 0x01:  # FIN
                    self.connection_tracker[conn_key]['fin'] += 1
                elif flags & 0x04:  # RST
                    self.connection_tracker[conn_key]['rst'] += 1
                
                # Detect unusual patterns (many SYNs without ACKs)
                conn_stats = self.connection_tracker[conn_key]
                if (conn_stats['syn'] > 10 and 
                    conn_stats['ack'] == 0 and 
                    conn_stats['syn'] % 10 == 0):  # Alert every 10 SYNs
                    
                    alert_key = f"conn_anomaly_{conn_key}"
                    if self._should_alert(alert_key):
                        alerts.append({
                            'type': 'Connection Anomaly',
                            'severity': 'MEDIUM',
                            'message': f'Unusual connection pattern: {conn_stats["syn"]} SYN packets without ACK response',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'connection': conn_key,
                            'syn_count': conn_stats['syn'],
                            'ack_count': conn_stats['ack']
                        })
        
        except Exception as e:
            pass  # Silently handle parsing errors
        
        return alerts
    
    def _detect_dns_threats(self, dns_layer, packet_info):
        """Detect DNS-based threats and anomalies."""
        alerts = []
        
        try:
            # Only analyze DNS queries (not responses)
            if dns_layer.qr == 0 and dns_layer.qd:  # Query
                query_name = packet_info.get('dns_query', '').lower()
                if not query_name:
                    return alerts
                
                current_time = time.time()
                self.dns_queries[query_name] += 1
                self.dns_query_history.append((query_name, current_time))
                
                # Check for known malicious domains
                if query_name in self.malicious_domains:
                    alerts.append({
                        'type': 'Malicious Domain Query',
                        'severity': 'HIGH',
                        'message': f'Query to known malicious domain: {query_name}',
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'domain': query_name,
                        'query_count': self.dns_queries[query_name]
                    })
                
                # Check for suspicious TLDs
                for suspicious_tld in self.suspicious_tlds:
                    if query_name.endswith(suspicious_tld):
                        alert_key = f"suspicious_tld_{query_name}"
                        if self._should_alert(alert_key):
                            alerts.append({
                                'type': 'Suspicious Domain TLD',
                                'severity': 'MEDIUM',
                                'message': f'Query to domain with suspicious TLD: {query_name}',
                                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                'domain': query_name,
                                'tld': suspicious_tld
                            })
                        break
                
                # Check for DGA-like domains (Domain Generation Algorithm)
                if self._is_dga_like(query_name):
                    alert_key = f"dga_domain_{query_name}"
                    if self._should_alert(alert_key):
                        alerts.append({
                            'type': 'Possible DGA Domain',
                            'severity': 'MEDIUM',
                            'message': f'Domain appears to be generated by algorithm: {query_name}',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'domain': query_name
                        })
                
                # Check for excessive queries to same domain
                if self.dns_queries[query_name] % 50 == 0 and self.dns_queries[query_name] > 50:
                    alert_key = f"dns_flood_{query_name}"
                    if self._should_alert(alert_key):
                        alerts.append({
                            'type': 'DNS Query Flood',
                            'severity': 'MEDIUM',
                            'message': f'Excessive queries to domain: {query_name} ({self.dns_queries[query_name]} times)',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'domain': query_name,
                            'query_count': self.dns_queries[query_name]
                        })
                
                # Check for non-existent domain patterns (basic heuristics)
                if self._looks_like_nxdomain(query_name):
                    alert_key = f"nxdomain_{query_name}"
                    if self._should_alert(alert_key):
                        alerts.append({
                            'type': 'Suspicious NXDOMAIN',
                            'severity': 'LOW',
                            'message': f'Query to likely non-existent domain: {query_name}',
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'domain': query_name
                        })
        
        except Exception as e:
            pass  # Silently handle parsing errors
        
        return alerts
    
    def _detect_ip_threats(self, ip_layer, packet_info):
        """Detect IP-level threats and anomalies."""
        alerts = []
        
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            
            # Check for private IP addresses in suspicious contexts
            if src_ip and dst_ip:
                try:
                    src_addr = ipaddress.ip_address(src_ip)
                    dst_addr = ipaddress.ip_address(dst_ip)
                    
                    # Check for external communication from/to unusual private ranges
                    if (src_addr.is_private and not dst_addr.is_private) or \
                       (not src_addr.is_private and dst_addr.is_private):
                        
                        # This is normal for NAT, but log unusual private ranges
                        unusual_ranges = ['169.254.', '172.16.', '172.31.', '192.168.']
                        for range_prefix in unusual_ranges:
                            if src_ip.startswith(range_prefix) or dst_ip.startswith(range_prefix):
                                if range_prefix in ['169.254.']:  # Link-local addresses
                                    alert_key = f"link_local_{src_ip}_{dst_ip}"
                                    if self._should_alert(alert_key):
                                        alerts.append({
                                            'type': 'Link-Local Communication',
                                            'severity': 'LOW',
                                            'message': f'Link-local address communication: {src_ip} -> {dst_ip}',
                                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                                            'src_ip': src_ip,
                                            'dst_ip': dst_ip
                                        })
                                break
                
                except ValueError:
                    # Invalid IP address format
                    pass
        
        except Exception as e:
            pass  # Silently handle parsing errors
        
        return alerts
    
    def _is_dga_like(self, domain):
        """
        Check if a domain looks like it was generated by a Domain Generation Algorithm.
        Basic heuristics for educational purposes.
        """
        if not domain or len(domain) < 8:
            return False
        
        # Remove TLD for analysis
        domain_parts = domain.split('.')
        if len(domain_parts) < 2:
            return False
        
        domain_name = domain_parts[0]
        
        # Check for DGA characteristics
        # 1. Long random-looking strings
        if len(domain_name) > 15:
            # Count vowels and consonants
            vowels = sum(1 for c in domain_name if c in 'aeiou')
            consonants = sum(1 for c in domain_name if c.isalpha() and c not in 'aeiou')
            
            # DGA domains often have unusual vowel/consonant ratios
            if consonants > 0:
                vowel_ratio = vowels / len(domain_name)
                if vowel_ratio < 0.15 or vowel_ratio > 0.6:
                    return True
        
        # 2. Check for patterns of repeating characters
        repeating_chars = sum(1 for i in range(len(domain_name)-1) 
                             if domain_name[i] == domain_name[i+1])
        if repeating_chars > len(domain_name) * 0.3:
            return True
        
        # 3. Check for entropy (simplified)
        unique_chars = len(set(domain_name))
        if len(domain_name) > 10 and unique_chars < len(domain_name) * 0.4:
            return True
        
        return False
    
    def _looks_like_nxdomain(self, domain):
        """
        Basic heuristics to identify domains that likely don't exist.
        """
        # Very basic checks - in practice, you'd need DNS response analysis
        suspicious_patterns = [
            'temp-', 'tmp-', 'test-', 'fake-', 'random-',
            '.local', '.invalid', '.test'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in domain:
                return True
        
        # Check for purely numeric subdomains (often suspicious)
        parts = domain.split('.')
        if len(parts) > 1 and parts[0].isdigit():
            return True
        
        return False
    
    def _should_alert(self, alert_key):
        """
        Check if enough time has passed since the last alert of this type.
        Prevents alert spam.
        """
        current_time = time.time()
        last_alert_time = self.alert_throttle.get(alert_key, 0)
        
        if current_time - last_alert_time >= self.throttle_duration:
            self.alert_throttle[alert_key] = current_time
            return True
        
        return False
    
    def get_statistics(self):
        """Get threat detection statistics."""
        return {
            'arp_table_size': len(self.arp_table),
            'arp_conflicts': len(self.arp_conflicts),
            'active_syn_trackers': len(self.syn_tracker),
            'dns_queries_tracked': len(self.dns_queries),
            'port_scan_trackers': len(self.port_scan_tracker),
            'connection_trackers': len(self.connection_tracker)
        }

