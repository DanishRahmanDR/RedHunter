#!/usr/bin/env python3
"""
RED HUNTER - Save & Analyze Packet Capture
Saves all packets to PCAP file, then analyze later!
"""

import os
import sys
import time
import re
from datetime import datetime
from collections import defaultdict, Counter

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Ether, Raw, wrpcap, rdpcap
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False
    print("\033[91m[!] Installing Scapy...\033[0m")
    os.system("pip install scapy --break-system-packages")
    print("\033[92m[✓] Run again!\033[0m")
    sys.exit(1)

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    MAGENTA = '\033[95m'
    WHITE = '\033[97m'
    DIM = '\033[90m'
    BOLD = '\033[1m'
    END = '\033[0m'

# The RED HUNTER Banner
RED_HUNTER_BANNER = f"""
{Colors.RED}{Colors.BOLD}
██████╗ ███████╗██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗ 
██╔══██╗██╔════╝██╔══██╗    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
██████╔╝█████╗  ██║  ██║    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
██╔══██╗██╔══╝  ██║  ██║    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
██║  ██║███████╗██████╔╝    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
╚═╝  ╚═╝╚══════╝╚═════╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
{Colors.END}
{Colors.RED}{Colors.BOLD}                    🏴‍☠️  ====================================  🏴‍☠️{Colors.END}
{Colors.CYAN}                     Capture | Save | Analyze | Extract{Colors.END}
"""

class PacketCapture:
    def __init__(self):
        self.packets = []
        self.count = 0
        self.start_time = time.time()
        self.filename = None
        
    def print_header(self, interface=None, filter_str=None):
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"{Colors.GREEN}{'═'*80}{Colors.END}")
        print(f"{Colors.BOLD}📡 Capture Configuration:{Colors.END}")
        print(f"  • Interface: {Colors.WHITE}{interface or 'default'}{Colors.END}")
        if filter_str:
            print(f"  • Filter: {Colors.WHITE}{filter_str}{Colors.END}")
        print(f"  • Mode: {Colors.YELLOW}Saving ALL packets to PCAP{Colors.END}")
        print(f"{Colors.DIM}  • Press Ctrl+C to stop capture and start analysis{Colors.END}")
        print(f"{Colors.GREEN}{'═'*80}{Colors.END}\n")
        
        print(f"{Colors.BOLD}{Colors.YELLOW}")
        print(f"{'#':>4} {'Time':<12} {'Source':<16} {'Destination':<16} {'Proto':<6} {'Info'}")
        print(f"{'─'*5} {'─'*12} {'─'*16} {'─'*16} {'─'*6} {'─'*50}")
        print(f"{Colors.END}")
    
    def analyze_packet(self, packet, num):
        """Analyze and display packet info"""
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        src = "N/A"
        dst = "N/A"
        protocol = "OTHER"
        info = ""
        
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst
            
            if TCP in packet:
                protocol = "TCP"
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                flags = packet[TCP].flags
                
                flag_str = ""
                if flags & 0x02: flag_str += "S"
                if flags & 0x10: flag_str += "A"
                if flags & 0x01: flag_str += "F"
                if flags & 0x04: flag_str += "R"
                
                info = f"{sport} → {dport} [{flag_str}]"
                
                if dport == 80 or sport == 80:
                    protocol = "HTTP"
                elif dport == 443 or sport == 443:
                    protocol = "HTTPS"
            
            elif UDP in packet:
                protocol = "UDP"
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                info = f"{sport} → {dport}"
                
                if dport == 53 or sport == 53:
                    protocol = "DNS"
                    if DNS in packet and packet[DNS].qd:
                        qname = packet[DNS].qd.qname.decode() if hasattr(packet[DNS].qd.qname, 'decode') else str(packet[DNS].qd.qname)
                        info = f"DNS: {qname}"
            
            elif ICMP in packet:
                protocol = "ICMP"
                info = f"Type: {packet[ICMP].type}"
        
        elif ARP in packet:
            protocol = "ARP"
            if packet[ARP].op == 1:
                info = f"Who has {packet[ARP].pdst}?"
            else:
                info = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc}"
        
        color = self.get_color(protocol)
        line = f"{num:>4} {timestamp:<12} {src:<16} {dst:<16} {color}{protocol:<6}{Colors.END} {info[:60]}"
        print(line)
    
    def get_color(self, protocol):
        colors = {
            'TCP': Colors.GREEN, 'UDP': Colors.YELLOW,
            'HTTP': Colors.RED, 'HTTPS': Colors.RED,
            'DNS': Colors.BLUE, 'ARP': Colors.MAGENTA,
            'ICMP': Colors.CYAN,
        }
        return colors.get(protocol, Colors.WHITE)
    
    def packet_callback(self, packet):
        self.count += 1
        self.packets.append(packet)
        self.analyze_packet(packet, self.count)
    
    def save_capture(self):
        """Save captured packets to PCAP file in captures folder"""
        # Create captures directory if it doesn't exist
        if not os.path.exists('captures'):
            os.makedirs('captures')
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.filename = os.path.join('captures', f"capture_{timestamp}.pcap")
        wrpcap(self.filename, self.packets)
        return self.filename
    
    def start_capture(self, interface=None, count=0, filter_str=None):
        """Start packet capture"""
        try:
            sniff(iface=interface, prn=self.packet_callback,
                  count=count if count > 0 else 0,
                  filter=filter_str, store=False)
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}[!] Stopping capture...{Colors.END}")
        
        # Save captured packets
        elapsed = time.time() - self.start_time
        print(f"\n{Colors.GREEN}{'═'*80}{Colors.END}")
        print(f"{Colors.GREEN}[✓] Capture Complete!{Colors.END}")
        print(f"  • Packets: {Colors.WHITE}{self.count}{Colors.END}")
        print(f"  • Duration: {Colors.WHITE}{elapsed:.2f} seconds{Colors.END}")
        
        if self.packets:
            filename = self.save_capture()
            print(f"  • Saved to: {Colors.YELLOW}{filename}{Colors.END}")
            return filename
        return None

class PacketAnalyzer:
    def __init__(self, pcap_file):
        self.pcap_file = pcap_file
        self.packets = rdpcap(pcap_file)
        self.packet_details = []
        self.analyze_all_packets()
    
    def analyze_all_packets(self):
        """Analyze all packets from PCAP file"""
        for idx, packet in enumerate(self.packets, 1):
            info = self.extract_packet_info(packet, idx)
            self.packet_details.append(info)
    
    def extract_packet_info(self, packet, num):
        """Extract detailed packet information"""
        info = {
            'number': num,
            'timestamp': datetime.now().strftime("%H:%M:%S.%f")[:-3],
            'src': 'N/A',
            'dst': 'N/A',
            'protocol': 'OTHER',
            'length': len(packet),
            'info': '',
            'raw': packet,
            'has_data': False,
            'data': None
        }
        
        if IP in packet:
            info['src'] = packet[IP].src
            info['dst'] = packet[IP].dst
            
            if TCP in packet:
                info['protocol'] = 'TCP'
                info['sport'] = packet[TCP].sport
                info['dport'] = packet[TCP].dport
                flags = packet[TCP].flags
                
                flag_str = ""
                if flags & 0x02: flag_str += "SYN"
                if flags & 0x10: flag_str += "ACK" if flag_str else "ACK"
                if flags & 0x01: flag_str += "FIN" if flag_str else "FIN"
                if flags & 0x04: flag_str += "RST" if flag_str else "RST"
                
                info['info'] = f"{info['sport']} → {info['dport']} [{flag_str}]"
                
                if info['dport'] == 80 or info['sport'] == 80:
                    info['protocol'] = 'HTTP'
                elif info['dport'] == 443 or info['sport'] == 443:
                    info['protocol'] = 'HTTPS'
            
            elif UDP in packet:
                info['protocol'] = 'UDP'
                info['sport'] = packet[UDP].sport
                info['dport'] = packet[UDP].dport
                info['info'] = f"{info['sport']} → {info['dport']}"
                
                if info['dport'] == 53 or info['sport'] == 53:
                    info['protocol'] = 'DNS'
                    if DNS in packet and packet[DNS].qd:
                        qname = packet[DNS].qd.qname.decode() if hasattr(packet[DNS].qd.qname, 'decode') else str(packet[DNS].qd.qname)
                        info['info'] = f"DNS: {qname}"
            
            elif ICMP in packet:
                info['protocol'] = 'ICMP'
                info['info'] = f"Type: {packet[ICMP].type}"
        
        elif ARP in packet:
            info['protocol'] = 'ARP'
            if packet[ARP].op == 1:
                info['info'] = f"Who has {packet[ARP].pdst}?"
            else:
                info['info'] = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc}"
        
        # Extract raw data
        if Raw in packet:
            info['has_data'] = True
            info['data'] = bytes(packet[Raw].load)
        
        return info
    
    def show_menu(self):
        """Interactive analysis menu"""
        while True:
            os.system('clear' if os.name == 'posix' else 'cls')
            print(RED_HUNTER_BANNER)
            print(f"{Colors.GREEN}{'═'*80}{Colors.END}")
            print(f"{Colors.BOLD}📊 ANALYZING: {os.path.basename(self.pcap_file)}{Colors.END}")
            print(f"   Total Packets: {Colors.WHITE}{len(self.packet_details)}{Colors.END}")
            print(f"{Colors.GREEN}{'═'*80}{Colors.END}")
            
            print(f"\n{Colors.BOLD}{Colors.CYAN}📋 ANALYSIS OPTIONS:{Colors.END}")
            print(f"  {Colors.GREEN}1.{Colors.END} 📄 Show All Packets")
            print(f"  {Colors.GREEN}2.{Colors.END} 🔌 Show TCP Packets Only")
            print(f"  {Colors.GREEN}3.{Colors.END} 📡 Show UDP Packets Only")
            print(f"  {Colors.GREEN}4.{Colors.END} 🌐 Show HTTP Packets Only")
            print(f"  {Colors.GREEN}5.{Colors.END} 🔍 Show DNS Queries Only")
            print(f"  {Colors.GREEN}6.{Colors.END} 🔗 Show ARP Packets Only")
            print(f"  {Colors.GREEN}7.{Colors.END} 💾 Show Packets with Data/Payload")
            print(f"  {Colors.GREEN}8.{Colors.END} 🔎 Search by IP Address")
            print(f"  {Colors.GREEN}9.{Colors.END} 🔐 Extract Passwords/Emails from Data")
            print(f"  {Colors.GREEN}10.{Colors.END} 🌍 Show HTTP Requests")
            print(f"  {Colors.GREEN}11.{Colors.END} 📊 Protocol Statistics")
            print(f"  {Colors.GREEN}12.{Colors.END} 💬 Top IP Conversations")
            print(f"  {Colors.GREEN}13.{Colors.END} 💾 Export Analysis to File")
            print(f"  {Colors.GREEN}14.{Colors.END} 🚪 Exit")
            
            choice = input(f"\n{Colors.YELLOW}👉 Choose option (1-14): {Colors.END}").strip()
            
            if choice == '1':
                self.show_packets()
            elif choice == '2':
                self.show_packets_by_protocol('TCP')
            elif choice == '3':
                self.show_packets_by_protocol('UDP')
            elif choice == '4':
                self.show_packets_by_protocol('HTTP')
            elif choice == '5':
                self.show_packets_by_protocol('DNS')
            elif choice == '6':
                self.show_packets_by_protocol('ARP')
            elif choice == '7':
                self.show_packets_with_data()
            elif choice == '8':
                self.search_by_ip()
            elif choice == '9':
                self.extract_sensitive_data()
            elif choice == '10':
                self.show_http_requests()
            elif choice == '11':
                self.show_statistics()
            elif choice == '12':
                self.show_conversations()
            elif choice == '13':
                self.export_analysis()
            elif choice == '14':
                print(f"{Colors.GREEN}🔴 Goodbye! Happy hunting!{Colors.END}")
                break
            else:
                print(f"{Colors.RED}Invalid option!{Colors.END}")
                time.sleep(1)
    
    def show_packets(self):
        """Display all packets"""
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}📦 ALL PACKETS ({len(self.packet_details)} total){Colors.END}\n")
        print(f"{'#':>5} {'Time':<12} {'Source':<16} {'Destination':<16} {'Proto':<8} Info")
        print(f"{'─'*5} {'─'*12} {'─'*16} {'─'*16} {'─'*8} {'─'*50}")
        
        for p in self.packet_details[:100]:
            print(f"{p['number']:>5} {p['timestamp']:<12} {p['src']:<16} {p['dst']:<16} {p['protocol']:<8} {p['info'][:50]}")
        
        if len(self.packet_details) > 100:
            print(f"{Colors.DIM}... and {len(self.packet_details) - 100} more packets{Colors.END}")
        
        self.view_packet_detail()
    
    def show_packets_by_protocol(self, protocol):
        """Show packets filtered by protocol"""
        filtered = [p for p in self.packet_details if p['protocol'] == protocol]
        
        if not filtered:
            print(f"{Colors.RED}No {protocol} packets found!{Colors.END}")
            input(f"{Colors.DIM}Press Enter...{Colors.END}")
            return
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}{protocol} PACKETS ({len(filtered)} total){Colors.END}\n")
        print(f"{'#':>5} {'Time':<12} {'Source':<16} {'Destination':<16} Info")
        print(f"{'─'*5} {'─'*12} {'─'*16} {'─'*16} {'─'*50}")
        
        for p in filtered[:50]:
            print(f"{p['number']:>5} {p['timestamp']:<12} {p['src']:<16} {p['dst']:<16} {p['info'][:50]}")
        
        self.view_packet_detail()
    
    def show_packets_with_data(self):
        """Show packets that contain payload data"""
        with_data = [p for p in self.packet_details if p['has_data']]
        
        if not with_data:
            print(f"{Colors.YELLOW}No packets with data/payload found!{Colors.END}")
            input(f"{Colors.DIM}Press Enter...{Colors.END}")
            return
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}📦 PACKETS WITH DATA ({len(with_data)} total){Colors.END}\n")
        for p in with_data[:30]:
            print(f"  [{p['number']}] {p['timestamp']} - {p['src']} → {p['dst']} [{p['protocol']}]")
            if p['data'] and len(p['data']) < 100:
                try:
                    print(f"       Data: {p['data'][:80]}")
                except:
                    pass
        
        self.view_packet_detail()
    
    def search_by_ip(self):
        """Search packets by IP address"""
        ip = input(f"{Colors.GREEN}🔎 Enter IP address to search: {Colors.END}")
        found = [p for p in self.packet_details if ip in p['src'] or ip in p['dst']]
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        if not found:
            print(f"{Colors.RED}No packets found with IP: {ip}{Colors.END}")
        else:
            print(f"\n{Colors.BOLD}{Colors.CYAN}🔎 PACKETS WITH {ip} ({len(found)} total){Colors.END}\n")
            for p in found[:30]:
                direction = f"{p['src']} → {p['dst']}"
                print(f"  [{p['number']}] {p['timestamp']} - {direction} [{p['protocol']}]")
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def extract_sensitive_data(self):
        """Extract passwords, emails, usernames from packet data"""
        passwords = []
        usernames = []
        emails = []
        
        for p in self.packet_details:
            if p['has_data'] and p['data']:
                try:
                    data_str = p['data'].decode('utf-8', errors='ignore')
                    
                    # Find passwords
                    pass_patterns = [r'password[=:]([^&\s]+)', r'pass[=:]([^&\s]+)', r'pwd[=:]([^&\s]+)']
                    for pattern in pass_patterns:
                        matches = re.findall(pattern, data_str, re.I)
                        passwords.extend(matches)
                    
                    # Find usernames
                    user_patterns = [r'username[=:]([^&\s]+)', r'user[=:]([^&\s]+)', r'email[=:]([^&\s]+)']
                    for pattern in user_patterns:
                        matches = re.findall(pattern, data_str, re.I)
                        usernames.extend(matches)
                    
                    # Find emails
                    email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
                    emails.extend(re.findall(email_pattern, data_str))
                    
                except:
                    pass
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.RED}🔐 SENSITIVE DATA EXTRACTED{Colors.END}\n")
        
        if passwords:
            print(f"{Colors.RED}🔑 Passwords Found ({len(set(passwords))}):{Colors.END}")
            for pwd in set(passwords):
                print(f"  • {pwd}")
        else:
            print(f"{Colors.YELLOW}🔑 No passwords found{Colors.END}")
        
        if usernames:
            print(f"\n{Colors.GREEN}👤 Usernames Found ({len(set(usernames))}):{Colors.END}")
            for user in set(usernames):
                print(f"  • {user}")
        
        if emails:
            print(f"\n{Colors.MAGENTA}📧 Emails Found ({len(set(emails))}):{Colors.END}")
            for email in set(emails):
                print(f"  • {email}")
        
        if not any([passwords, usernames, emails]):
            print(f"{Colors.DIM}No sensitive data found in this capture{Colors.END}")
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def show_http_requests(self):
        """Show HTTP requests"""
        http_packets = [p for p in self.packet_details if p['protocol'] == 'HTTP' and p['has_data']]
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        if not http_packets:
            print(f"{Colors.YELLOW}No HTTP requests found!{Colors.END}")
        else:
            print(f"\n{Colors.BOLD}{Colors.CYAN}🌐 HTTP REQUESTS ({len(http_packets)} total){Colors.END}\n")
            for p in http_packets[:20]:
                if p['data']:
                    try:
                        data_str = p['data'].decode('utf-8', errors='ignore')
                        lines = data_str.split('\r\n')
                        if lines:
                            print(f"  [{p['number']}] {lines[0][:80]}")
                    except:
                        pass
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def show_statistics(self):
        """Show protocol statistics"""
        stats = Counter([p['protocol'] for p in self.packet_details])
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}📊 PROTOCOL STATISTICS{Colors.END}\n")
        total = len(self.packet_details)
        
        for proto, count in stats.most_common():
            percent = (count / total) * 100
            bar = "█" * int(percent / 2)
            print(f"  {proto:<8}: {count:>5} packets ({percent:>5.1f}%) {Colors.DIM}{bar}{Colors.END}")
        
        print(f"\n{Colors.BOLD}{Colors.CYAN}📈 SUMMARY{Colors.END}")
        print(f"  Total Packets: {Colors.WHITE}{total}{Colors.END}")
        print(f"  Packets with Data: {Colors.WHITE}{len([p for p in self.packet_details if p['has_data']])}{Colors.END}")
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def show_conversations(self):
        """Show top IP conversations"""
        conv = Counter([f"{p['src']} → {p['dst']}" for p in self.packet_details if p['src'] != 'N/A'])
        
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}💬 TOP CONVERSATIONS{Colors.END}\n")
        for i, (talk, count) in enumerate(conv.most_common(15), 1):
            print(f"  {i:2}. {talk:<40} {count:>4} packets")
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def view_packet_detail(self):
        """Option to view detailed packet info"""
        choice = input(f"\n{Colors.YELLOW}🔍 View packet details? Enter packet number (or 'q'): {Colors.END}")
        if choice.isdigit():
            num = int(choice)
            packet = next((p for p in self.packet_details if p['number'] == num), None)
            if packet:
                self.show_packet_details(packet)
            else:
                print(f"{Colors.RED}Packet not found!{Colors.END}")
    
    def show_packet_details(self, packet):
        """Show detailed packet information"""
        os.system('clear' if os.name == 'posix' else 'cls')
        print(RED_HUNTER_BANNER)
        print(f"\n{Colors.BOLD}{Colors.CYAN}🔍 PACKET #{packet['number']} DETAILS{Colors.END}\n")
        print(f"  {Colors.GREEN}Time:{Colors.END} {packet['timestamp']}")
        print(f"  {Colors.GREEN}Source:{Colors.END} {packet['src']}")
        print(f"  {Colors.GREEN}Destination:{Colors.END} {packet['dst']}")
        print(f"  {Colors.GREEN}Protocol:{Colors.END} {packet['protocol']}")
        print(f"  {Colors.GREEN}Length:{Colors.END} {packet['length']} bytes")
        print(f"  {Colors.GREEN}Info:{Colors.END} {packet['info']}")
        
        if packet['has_data'] and packet['data']:
            print(f"\n{Colors.YELLOW}📝 Raw Data (first 200 bytes):{Colors.END}")
            try:
                print(f"  Hex: {packet['data'][:50].hex()}")
                print(f"  ASCII: {packet['data'][:50]}")
            except:
                print(f"  {packet['data'][:200]}")
        
        input(f"\n{Colors.DIM}Press Enter...{Colors.END}")
    
    def export_analysis(self):
        """Export analysis to text file in captures folder"""
        # Create captures directory if it doesn't exist
        if not os.path.exists('captures'):
            os.makedirs('captures')
        
        filename = os.path.join('captures', f"analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        
        with open(filename, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("RED HUNTER - Packet Analysis Report\n")
            f.write("=" * 80 + "\n\n")
            f.write(f"PCAP File: {self.pcap_file}\n")
            f.write(f"Total Packets: {len(self.packet_details)}\n\n")
            
            f.write("PROTOCOL STATISTICS:\n")
            stats = Counter([p['protocol'] for p in self.packet_details])
            for proto, count in stats.most_common():
                f.write(f"  {proto}: {count}\n")
        
        print(f"{Colors.GREEN}[✓] Analysis exported to {filename}{Colors.END}")
        input(f"{Colors.DIM}Press Enter...{Colors.END}")

def main():
    import argparse
    parser = argparse.ArgumentParser(description="RED HUNTER - Save & Analyze")
    parser.add_argument("-i", "--interface", help="Interface to capture from")
    parser.add_argument("-c", "--count", type=int, default=0)
    parser.add_argument("-f", "--filter", help="BPF filter")
    parser.add_argument("-l", "--load", help="Load existing PCAP file for analysis")
    
    args = parser.parse_args()
    
    # Load existing PCAP for analysis
    if args.load:
        if os.path.exists(args.load):
            print(f"{Colors.GREEN}[✓] Loading {args.load}...{Colors.END}")
            analyzer = PacketAnalyzer(args.load)
            analyzer.show_menu()
        else:
            print(f"{Colors.RED}[!] File not found: {args.load}{Colors.END}")
        return
    
    # Capture new packets
    if os.geteuid() != 0:
        print(f"{Colors.RED}[!] Run with sudo for packet capture!{Colors.END}")
        print(f"{Colors.YELLOW}Usage: sudo python3 {sys.argv[0]} -i eth0{Colors.END}")
        return
    
    capture = PacketCapture()
    capture.print_header(args.interface, args.filter)
    
    filename = capture.start_capture(args.interface, args.count, args.filter)
    
    if filename and os.path.exists(filename):
        print(f"\n{Colors.GREEN}[✓] Ready to analyze captured packets!{Colors.END}")
        input(f"{Colors.DIM}Press Enter to start analysis...{Colors.END}")
        analyzer = PacketAnalyzer(filename)
        analyzer.show_menu()

if __name__ == "__main__":
    main()
