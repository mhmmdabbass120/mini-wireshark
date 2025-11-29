"""
Protocol Parsers for Mini Wireshark
Handles parsing of different network protocols including IP, TCP, UDP, DNS, HTTP, and ARP.
"""

from datetime import datetime
import struct

try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.l2 import ARP, Ether
except ImportError:
    print("Error: Scapy not installed. Please install with: pip install scapy")
    exit(1)


class ProtocolParser:
    """
    Protocol parser for extracting useful information from network packets.
    Supports IP, TCP, UDP, DNS, HTTP, ARP, and ICMP protocols.
    """
    
    def __init__(self):
        """Initialize the protocol parser."""
        self.tcp_flags = {
            0x01: 'F',  # FIN
            0x02: 'S',  # SYN
            0x04: 'R',  # RST
            0x08: 'P',  # PSH
            0x10: 'A',  # ACK
            0x20: 'U',  # URG
            0x40: 'E',  # ECE
            0x80: 'C'   # CWR
        }
    
    def parse_packet(self, packet):
        """
        Parse a packet and extract relevant information.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            dict: Parsed packet information or None if not parseable
        """
        try:
            packet_info = {
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
                'size': len(packet),
                'raw_packet': bytes(packet).hex()[:200]  # First 200 hex chars for reference
            }
            
            # Parse Ethernet layer
            if packet.haslayer(Ether):
                packet_info.update(self._parse_ethernet(packet[Ether]))
            
            # Parse ARP
            if packet.haslayer(ARP):
                packet_info.update(self._parse_arp(packet[ARP]))
                packet_info['protocol'] = 'ARP'
                return packet_info
            
            # Parse IP layer
            if packet.haslayer(IP):
                packet_info.update(self._parse_ip(packet[IP]))
                
                # Parse transport layer protocols
                if packet.haslayer(TCP):
                    packet_info.update(self._parse_tcp(packet[TCP]))
                    packet_info['protocol'] = 'TCP'
                    
                    # Check for HTTP
                    if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
                        packet_info.update(self._parse_http(packet))
                        packet_info['protocol'] = 'HTTP'
                    
                    # Check for HTTP on common ports (if no HTTP layer detected)
                    elif packet_info.get('dst_port') in [80, 8080, 443] or \
                         packet_info.get('src_port') in [80, 8080, 443]:
                        http_data = self._parse_http_raw(packet)
                        if http_data:
                            packet_info.update(http_data)
                            packet_info['protocol'] = 'HTTP'
                
                elif packet.haslayer(UDP):
                    packet_info.update(self._parse_udp(packet[UDP]))
                    packet_info['protocol'] = 'UDP'
                    
                    # Check for DNS
                    if packet.haslayer(DNS):
                        packet_info.update(self._parse_dns(packet[DNS]))
                        packet_info['protocol'] = 'DNS'
                
                elif packet.haslayer(ICMP):
                    packet_info.update(self._parse_icmp(packet[ICMP]))
                    packet_info['protocol'] = 'ICMP'
                
                else:
                    packet_info['protocol'] = 'IP'
            
            else:
                # Non-IP packet
                packet_info['protocol'] = 'Other'
            
            return packet_info
            
        except Exception as e:
            # Return basic info even if parsing fails
            return {
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3],
                'size': len(packet),
                'protocol': 'Unknown',
                'error': str(e)
            }
    
    def _parse_ethernet(self, eth_layer):
        """Parse Ethernet layer information."""
        return {
            'eth_src': eth_layer.src,
            'eth_dst': eth_layer.dst,
            'eth_type': hex(eth_layer.type)
        }
    
    def _parse_ip(self, ip_layer):
        """Parse IP layer information."""
        return {
            'src_ip': ip_layer.src,
            'dst_ip': ip_layer.dst,
            'ip_version': ip_layer.version,
            'ip_length': ip_layer.len,
            'ip_ttl': ip_layer.ttl,
            'ip_protocol': ip_layer.proto,
            'ip_flags': ip_layer.flags,
            'ip_id': ip_layer.id
        }
    
    def _parse_tcp(self, tcp_layer):
        """Parse TCP layer information."""
        # Decode TCP flags
        flags_int = tcp_layer.flags
        flags_str = ''.join([flag for mask, flag in self.tcp_flags.items() 
                            if flags_int & mask])
        
        return {
            'src_port': tcp_layer.sport,
            'dst_port': tcp_layer.dport,
            'tcp_seq': tcp_layer.seq,
            'tcp_ack': tcp_layer.ack,
            'tcp_window': tcp_layer.window,
            'flags': flags_str,
            'flags_int': flags_int
        }
    
    def _parse_udp(self, udp_layer):
        """Parse UDP layer information."""
        return {
            'src_port': udp_layer.sport,
            'dst_port': udp_layer.dport,
            'udp_length': udp_layer.len,
            'udp_checksum': udp_layer.chksum
        }
    
    def _parse_dns(self, dns_layer):
        """Parse DNS layer information."""
        dns_info = {
            'dns_id': dns_layer.id,
            'dns_flags': dns_layer.qr,  # 0 = query, 1 = response
            'dns_opcode': dns_layer.opcode,
            'dns_rcode': dns_layer.rcode
        }
        
        # Parse queries
        if dns_layer.qd:
            query = dns_layer.qd
            if hasattr(query, 'qname'):
                dns_info['dns_query'] = query.qname.decode('utf-8').rstrip('.')
                dns_info['dns_type'] = query.qtype
                dns_info['dns_class'] = query.qclass
        
        # Parse answers (for responses)
        if dns_layer.an:
            answers = []
            for i in range(dns_layer.ancount):
                if i < len(dns_layer.an):
                    answer = dns_layer.an[i]
                    if hasattr(answer, 'rdata'):
                        answers.append(str(answer.rdata))
            dns_info['dns_answers'] = answers
        
        return dns_info
    
    def _parse_http(self, packet):
        """Parse HTTP layer information using Scapy's HTTP layer."""
        http_info = {}
        
        if packet.haslayer(HTTPRequest):
            http_req = packet[HTTPRequest]
            http_info.update({
                'http_method': http_req.Method.decode('utf-8') if http_req.Method else '',
                'http_path': http_req.Path.decode('utf-8') if http_req.Path else '',
                'http_version': http_req.Http_Version.decode('utf-8') if http_req.Http_Version else '',
                'http_host': http_req.Host.decode('utf-8') if http_req.Host else '',
                'http_user_agent': http_req.User_Agent.decode('utf-8') if http_req.User_Agent else ''
            })
            
            # Build full URL
            if http_info.get('http_host') and http_info.get('http_path'):
                http_info['http_url'] = f"http://{http_info['http_host']}{http_info['http_path']}"
        
        elif packet.haslayer(HTTPResponse):
            http_resp = packet[HTTPResponse]
            http_info.update({
                'http_status_code': http_resp.Status_Code.decode('utf-8') if http_resp.Status_Code else '',
                'http_reason': http_resp.Reason_Phrase.decode('utf-8') if http_resp.Reason_Phrase else '',
                'http_version': http_resp.Http_Version.decode('utf-8') if http_resp.Http_Version else '',
                'http_content_type': http_resp.Content_Type.decode('utf-8') if http_resp.Content_Type else '',
                'http_content_length': http_resp.Content_Length.decode('utf-8') if http_resp.Content_Length else ''
            })
        
        return http_info
    
    def _parse_http_raw(self, packet):
        """Parse HTTP information from raw packet data when HTTP layer is not detected."""
        try:
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                payload = bytes(tcp_layer.payload)
                
                if not payload:
                    return None
                
                # Try to decode as text
                try:
                    payload_str = payload.decode('utf-8', errors='ignore')
                except:
                    return None
                
                # Check for HTTP request
                if payload_str.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ')):
                    lines = payload_str.split('\r\n')
                    if lines:
                        request_line = lines[0].split(' ')
                        if len(request_line) >= 3:
                            method = request_line[0]
                            path = request_line[1]
                            version = request_line[2]
                            
                            http_info = {
                                'http_method': method,
                                'http_path': path,
                                'http_version': version
                            }
                            
                            # Parse headers
                            for line in lines[1:]:
                                if ':' in line:
                                    header, value = line.split(':', 1)
                                    header = header.strip().lower()
                                    value = value.strip()
                                    
                                    if header == 'host':
                                        http_info['http_host'] = value
                                        http_info['http_url'] = f"http://{value}{path}"
                                    elif header == 'user-agent':
                                        http_info['http_user_agent'] = value
                            
                            return http_info
                
                # Check for HTTP response
                elif payload_str.startswith('HTTP/'):
                    lines = payload_str.split('\r\n')
                    if lines:
                        response_line = lines[0].split(' ', 2)
                        if len(response_line) >= 3:
                            version = response_line[0]
                            status_code = response_line[1]
                            reason = response_line[2] if len(response_line) > 2 else ''
                            
                            http_info = {
                                'http_version': version,
                                'http_status_code': status_code,
                                'http_reason': reason
                            }
                            
                            # Parse headers
                            for line in lines[1:]:
                                if ':' in line:
                                    header, value = line.split(':', 1)
                                    header = header.strip().lower()
                                    value = value.strip()
                                    
                                    if header == 'content-type':
                                        http_info['http_content_type'] = value
                                    elif header == 'content-length':
                                        http_info['http_content_length'] = value
                            
                            return http_info
            
            return None
            
        except Exception:
            return None
    
    def _parse_arp(self, arp_layer):
        """Parse ARP layer information."""
        operation_map = {1: 'Request', 2: 'Reply'}
        
        return {
            'arp_operation': operation_map.get(arp_layer.op, f'Unknown({arp_layer.op})'),
            'arp_hw_src': arp_layer.hwsrc,
            'arp_hw_dst': arp_layer.hwdst,
            'arp_proto_src': arp_layer.psrc,
            'arp_proto_dst': arp_layer.pdst,
            'src_ip': arp_layer.psrc,  # For consistency with other protocols
            'dst_ip': arp_layer.pdst
        }
    
    def _parse_icmp(self, icmp_layer):
        """Parse ICMP layer information."""
        icmp_types = {
            0: 'Echo Reply',
            3: 'Destination Unreachable',
            4: 'Source Quench',
            5: 'Redirect',
            8: 'Echo Request',
            11: 'Time Exceeded',
            12: 'Parameter Problem',
            13: 'Timestamp Request',
            14: 'Timestamp Reply'
        }
        
        return {
            'icmp_type': icmp_layer.type,
            'icmp_type_name': icmp_types.get(icmp_layer.type, f'Unknown({icmp_layer.type})'),
            'icmp_code': icmp_layer.code,
            'icmp_checksum': icmp_layer.chksum,
            'icmp_id': getattr(icmp_layer, 'id', None),
            'icmp_seq': getattr(icmp_layer, 'seq', None)
        }

