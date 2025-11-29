"""
Packet Analyzer for Mini Wireshark
Provides higher-level analysis and correlation of network packets.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
import threading
import time

try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.dns import DNS
    from scapy.layers.l2 import ARP
except ImportError:
    print("Error: Scapy not installed. Please install with: pip install scapy")
    exit(1)


class PacketAnalyzer:
    """
    High-level packet analysis and correlation engine.
    Provides insights into network behavior and traffic patterns.
    """
    
    def __init__(self):
        """Initialize the packet analyzer."""
        self.session_tracker = SessionTracker()
        self.flow_analyzer = FlowAnalyzer()
        self.behavior_analyzer = BehaviorAnalyzer()
        
        # Statistics
        self.stats = {
            'analyzed_packets': 0,
            'active_sessions': 0,
            'active_flows': 0,
            'behaviors_detected': 0
        }
        
        # Thread safety
        self.lock = threading.Lock()
    
    def analyze_packet(self, packet, packet_info):
        """
        Perform comprehensive analysis of a packet.
        
        Args:
            packet: Scapy packet object
            packet_info (dict): Parsed packet information
            
        Returns:
            dict: Analysis results
        """
        with self.lock:
            analysis_results = {
                'timestamp': datetime.now().isoformat(),
                'packet_id': packet_info.get('timestamp', '') + '_' + str(self.stats['analyzed_packets']),
                'session_info': None,
                'flow_info': None,
                'behavior_info': None
            }
            
            try:
                # Session tracking
                if packet_info.get('protocol') in ['TCP', 'UDP']:
                    session_info = self.session_tracker.track_session(packet, packet_info)
                    analysis_results['session_info'] = session_info
                
                # Flow analysis
                flow_info = self.flow_analyzer.analyze_flow(packet, packet_info)
                analysis_results['flow_info'] = flow_info
                
                # Behavior analysis
                behavior_info = self.behavior_analyzer.analyze_behavior(packet, packet_info)
                analysis_results['behavior_info'] = behavior_info
                
                # Update statistics
                self.stats['analyzed_packets'] += 1
                self.stats['active_sessions'] = len(self.session_tracker.active_sessions)
                self.stats['active_flows'] = len(self.flow_analyzer.active_flows)
                
                return analysis_results
                
            except Exception as e:
                analysis_results['error'] = str(e)
                return analysis_results
    
    def get_statistics(self):
        """Get analyzer statistics."""
        with self.lock:
            return self.stats.copy()
    
    def cleanup_old_data(self, max_age_minutes=30):
        """Clean up old tracking data."""
        with self.lock:
            self.session_tracker.cleanup(max_age_minutes)
            self.flow_analyzer.cleanup(max_age_minutes)
            self.behavior_analyzer.cleanup(max_age_minutes)


class SessionTracker:
    """
    Tracks network sessions (TCP connections and UDP flows).
    """
    
    def __init__(self):
        """Initialize session tracker."""
        self.active_sessions = {}  # session_id -> session_data
        self.session_history = deque(maxlen=1000)  # Recent session events
    
    def track_session(self, packet, packet_info):
        """
        Track network sessions.
        
        Args:
            packet: Scapy packet object
            packet_info (dict): Parsed packet information
            
        Returns:
            dict: Session information
        """
        try:
            protocol = packet_info.get('protocol')
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            src_port = packet_info.get('src_port')
            dst_port = packet_info.get('dst_port')
            
            if not all([protocol, src_ip, dst_ip, src_port, dst_port]):
                return None
            
            # Create session identifier
            session_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
            reverse_session_id = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
            
            # Check if this is part of an existing session
            existing_id = None
            if session_id in self.active_sessions:
                existing_id = session_id
            elif reverse_session_id in self.active_sessions:
                existing_id = reverse_session_id
            
            current_time = time.time()
            
            if existing_id:
                # Update existing session
                session = self.active_sessions[existing_id]
                session['last_seen'] = current_time
                session['packet_count'] += 1
                session['total_bytes'] += packet_info.get('size', 0)
                
                # TCP-specific tracking
                if protocol == 'TCP':
                    self._update_tcp_session(session, packet_info)
                
                return {
                    'session_id': existing_id,
                    'status': 'existing',
                    'duration': current_time - session['start_time'],
                    'packet_count': session['packet_count'],
                    'total_bytes': session['total_bytes']
                }
            
            else:
                # Create new session
                new_session = {
                    'session_id': session_id,
                    'protocol': protocol,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'start_time': current_time,
                    'last_seen': current_time,
                    'packet_count': 1,
                    'total_bytes': packet_info.get('size', 0),
                    'state': 'active'
                }
                
                # TCP-specific initialization
                if protocol == 'TCP':
                    new_session.update({
                        'tcp_state': 'unknown',
                        'syn_seen': False,
                        'ack_seen': False,
                        'fin_seen': False,
                        'rst_seen': False
                    })
                    self._update_tcp_session(new_session, packet_info)
                
                self.active_sessions[session_id] = new_session
                self.session_history.append({
                    'event': 'session_created',
                    'session_id': session_id,
                    'timestamp': current_time
                })
                
                return {
                    'session_id': session_id,
                    'status': 'new',
                    'duration': 0,
                    'packet_count': 1,
                    'total_bytes': new_session['total_bytes']
                }
                
        except Exception as e:
            return {'error': str(e)}
    
    def _update_tcp_session(self, session, packet_info):
        """Update TCP-specific session information."""
        flags = packet_info.get('flags', '')
        
        if 'S' in flags:
            session['syn_seen'] = True
            if not session['ack_seen']:
                session['tcp_state'] = 'syn_sent'
        
        if 'A' in flags:
            session['ack_seen'] = True
            if session['syn_seen']:
                session['tcp_state'] = 'established'
        
        if 'F' in flags:
            session['fin_seen'] = True
            session['tcp_state'] = 'closing'
        
        if 'R' in flags:
            session['rst_seen'] = True
            session['tcp_state'] = 'reset'
            session['state'] = 'closed'
    
    def cleanup(self, max_age_minutes=30):
        """Remove old sessions."""
        current_time = time.time()
        cutoff_time = current_time - (max_age_minutes * 60)
        
        expired_sessions = [
            session_id for session_id, session in self.active_sessions.items()
            if session['last_seen'] < cutoff_time
        ]
        
        for session_id in expired_sessions:
            del self.active_sessions[session_id]
            self.session_history.append({
                'event': 'session_expired',
                'session_id': session_id,
                'timestamp': current_time
            })


class FlowAnalyzer:
    """
    Analyzes network traffic flows and patterns.
    """
    
    def __init__(self):
        """Initialize flow analyzer."""
        self.active_flows = {}  # flow_id -> flow_data
        self.flow_patterns = defaultdict(list)  # pattern_type -> [flow_ids]
        self.bandwidth_tracker = defaultdict(deque)  # ip -> deque of (timestamp, bytes)
    
    def analyze_flow(self, packet, packet_info):
        """
        Analyze network flow characteristics.
        
        Args:
            packet: Scapy packet object
            packet_info (dict): Parsed packet information
            
        Returns:
            dict: Flow analysis results
        """
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            protocol = packet_info.get('protocol')
            size = packet_info.get('size', 0)
            
            if not all([src_ip, dst_ip, protocol]):
                return None
            
            current_time = time.time()
            
            # Track bandwidth usage
            self._track_bandwidth(src_ip, size, current_time)
            self._track_bandwidth(dst_ip, size, current_time)
            
            # Create flow identifier
            flow_id = f"{src_ip}-{dst_ip}-{protocol}"
            reverse_flow_id = f"{dst_ip}-{src_ip}-{protocol}"
            
            # Check for existing flow
            existing_flow_id = None
            if flow_id in self.active_flows:
                existing_flow_id = flow_id
            elif reverse_flow_id in self.active_flows:
                existing_flow_id = reverse_flow_id
            
            if existing_flow_id:
                # Update existing flow
                flow = self.active_flows[existing_flow_id]
                flow['last_seen'] = current_time
                flow['packet_count'] += 1
                flow['total_bytes'] += size
                flow['avg_packet_size'] = flow['total_bytes'] / flow['packet_count']
                
                # Calculate flow rate
                duration = current_time - flow['start_time']
                if duration > 0:
                    flow['packets_per_second'] = flow['packet_count'] / duration
                    flow['bytes_per_second'] = flow['total_bytes'] / duration
                
                return {
                    'flow_id': existing_flow_id,
                    'status': 'existing',
                    'duration': duration,
                    'packet_count': flow['packet_count'],
                    'total_bytes': flow['total_bytes'],
                    'avg_packet_size': flow['avg_packet_size'],
                    'packets_per_second': flow.get('packets_per_second', 0),
                    'bytes_per_second': flow.get('bytes_per_second', 0)
                }
            
            else:
                # Create new flow
                new_flow = {
                    'flow_id': flow_id,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': protocol,
                    'start_time': current_time,
                    'last_seen': current_time,
                    'packet_count': 1,
                    'total_bytes': size,
                    'avg_packet_size': size,
                    'packets_per_second': 0,
                    'bytes_per_second': 0
                }
                
                self.active_flows[flow_id] = new_flow
                
                return {
                    'flow_id': flow_id,
                    'status': 'new',
                    'duration': 0,
                    'packet_count': 1,
                    'total_bytes': size,
                    'avg_packet_size': size,
                    'packets_per_second': 0,
                    'bytes_per_second': 0
                }
                
        except Exception as e:
            return {'error': str(e)}
    
    def _track_bandwidth(self, ip, size, timestamp):
        """Track bandwidth usage for an IP address."""
        self.bandwidth_tracker[ip].append((timestamp, size))
        
        # Keep only last 60 seconds of data
        cutoff_time = timestamp - 60
        while (self.bandwidth_tracker[ip] and 
               self.bandwidth_tracker[ip][0][0] < cutoff_time):
            self.bandwidth_tracker[ip].popleft()
    
    def get_bandwidth_usage(self, ip, window_seconds=60):
        """Get bandwidth usage for an IP in the specified time window."""
        current_time = time.time()
        cutoff_time = current_time - window_seconds
        
        if ip not in self.bandwidth_tracker:
            return 0
        
        total_bytes = sum(
            size for timestamp, size in self.bandwidth_tracker[ip]
            if timestamp >= cutoff_time
        )
        
        return total_bytes / window_seconds if window_seconds > 0 else 0
    
    def cleanup(self, max_age_minutes=30):
        """Remove old flow data."""
        current_time = time.time()
        cutoff_time = current_time - (max_age_minutes * 60)
        
        # Clean up flows
        expired_flows = [
            flow_id for flow_id, flow in self.active_flows.items()
            if flow['last_seen'] < cutoff_time
        ]
        
        for flow_id in expired_flows:
            del self.active_flows[flow_id]
        
        # Clean up bandwidth tracking
        for ip in list(self.bandwidth_tracker.keys()):
            while (self.bandwidth_tracker[ip] and 
                   self.bandwidth_tracker[ip][0][0] < cutoff_time):
                self.bandwidth_tracker[ip].popleft()
            
            # Remove empty deques
            if not self.bandwidth_tracker[ip]:
                del self.bandwidth_tracker[ip]


class BehaviorAnalyzer:
    """
    Analyzes network behavior patterns and anomalies.
    """
    
    def __init__(self):
        """Initialize behavior analyzer."""
        self.behavior_patterns = defaultdict(list)
        self.baseline_metrics = {}
        self.anomaly_threshold = 2.0  # Standard deviations
    
    def analyze_behavior(self, packet, packet_info):
        """
        Analyze behavioral patterns in network traffic.
        
        Args:
            packet: Scapy packet object
            packet_info (dict): Parsed packet information
            
        Returns:
            dict: Behavior analysis results
        """
        try:
            behaviors = []
            
            # Analyze timing patterns
            timing_behavior = self._analyze_timing_patterns(packet_info)
            if timing_behavior:
                behaviors.append(timing_behavior)
            
            # Analyze size patterns
            size_behavior = self._analyze_size_patterns(packet_info)
            if size_behavior:
                behaviors.append(size_behavior)
            
            # Analyze protocol patterns
            protocol_behavior = self._analyze_protocol_patterns(packet_info)
            if protocol_behavior:
                behaviors.append(protocol_behavior)
            
            return {
                'behaviors_detected': len(behaviors),
                'behaviors': behaviors,
                'analysis_timestamp': time.time()
            } if behaviors else None
            
        except Exception as e:
            return {'error': str(e)}
    
    def _analyze_timing_patterns(self, packet_info):
        """Analyze timing-based behavior patterns."""
        # This is a simplified implementation
        # In a real system, you'd implement more sophisticated timing analysis
        current_time = time.time()
        
        # Example: Detect very regular intervals (potential automation)
        src_ip = packet_info.get('src_ip')
        if src_ip:
            if src_ip not in self.behavior_patterns:
                self.behavior_patterns[src_ip] = []
            
            self.behavior_patterns[src_ip].append(current_time)
            
            # Keep only last 100 timestamps
            if len(self.behavior_patterns[src_ip]) > 100:
                self.behavior_patterns[src_ip] = self.behavior_patterns[src_ip][-100:]
            
            # Analyze for regular intervals
            if len(self.behavior_patterns[src_ip]) >= 10:
                intervals = []
                timestamps = self.behavior_patterns[src_ip][-10:]
                for i in range(1, len(timestamps)):
                    intervals.append(timestamps[i] - timestamps[i-1])
                
                # Check for very regular intervals (potential bot behavior)
                if intervals:
                    avg_interval = sum(intervals) / len(intervals)
                    variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
                    
                    if variance < 0.1 and avg_interval < 5.0:  # Very regular, fast intervals
                        return {
                            'type': 'regular_timing',
                            'description': f'Regular timing pattern detected from {src_ip}',
                            'avg_interval': avg_interval,
                            'variance': variance
                        }
        
        return None
    
    def _analyze_size_patterns(self, packet_info):
        """Analyze packet size patterns."""
        size = packet_info.get('size', 0)
        protocol = packet_info.get('protocol', 'Unknown')
        
        # Track size patterns by protocol
        pattern_key = f"size_{protocol}"
        if pattern_key not in self.behavior_patterns:
            self.behavior_patterns[pattern_key] = []
        
        self.behavior_patterns[pattern_key].append(size)
        
        # Keep only last 100 sizes
        if len(self.behavior_patterns[pattern_key]) > 100:
            self.behavior_patterns[pattern_key] = self.behavior_patterns[pattern_key][-100:]
        
        # Detect unusual sizes
        sizes = self.behavior_patterns[pattern_key]
        if len(sizes) >= 20:
            avg_size = sum(sizes) / len(sizes)
            
            # Flag unusually large packets
            if size > avg_size * 3 and size > 1500:  # Much larger than average and > MTU
                return {
                    'type': 'unusual_size',
                    'description': f'Unusually large {protocol} packet ({size} bytes)',
                    'packet_size': size,
                    'average_size': avg_size
                }
        
        return None
    
    def _analyze_protocol_patterns(self, packet_info):
        """Analyze protocol usage patterns."""
        protocol = packet_info.get('protocol', 'Unknown')
        src_ip = packet_info.get('src_ip')
        dst_ip = packet_info.get('dst_ip')
        
        if not all([protocol, src_ip, dst_ip]):
            return None
        
        # Track protocol usage by IP
        ip_key = f"protocols_{src_ip}"
        if ip_key not in self.behavior_patterns:
            self.behavior_patterns[ip_key] = set()
        
        self.behavior_patterns[ip_key].add(protocol)
        
        # Flag hosts using many different protocols
        if len(self.behavior_patterns[ip_key]) > 5:
            return {
                'type': 'protocol_diversity',
                'description': f'Host {src_ip} using many protocols: {list(self.behavior_patterns[ip_key])}',
                'protocol_count': len(self.behavior_patterns[ip_key]),
                'protocols': list(self.behavior_patterns[ip_key])
            }
        
        return None
    
    def cleanup(self, max_age_minutes=30):
        """Clean up old behavior data."""
        # For simplicity, we'll just limit the size of stored patterns
        for key in list(self.behavior_patterns.keys()):
            if isinstance(self.behavior_patterns[key], list):
                # Keep only recent entries for list-type patterns
                if len(self.behavior_patterns[key]) > 200:
                    self.behavior_patterns[key] = self.behavior_patterns[key][-100:]
            elif isinstance(self.behavior_patterns[key], set):
                # For set-type patterns, we might want to reset periodically
                if len(self.behavior_patterns[key]) > 20:
                    # Keep only the most common protocols (this is simplified)
                    self.behavior_patterns[key] = set(list(self.behavior_patterns[key])[:10])

