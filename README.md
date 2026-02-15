############## FOR TESTING PURPUSE
# from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, Ether, conf
# from datetime import datetime
# import geoip2.database
# import pandas as pd
# from fpdf import FPDF
# import os
# # Config
# SUSPICIOUS_IPS = {"8.8.8.8", "192.168.1.100"}
# SUSPICIOUS_PORTS = {22, 3389}
# REPORT_DIR = "reports"
# os.makedirs(REPORT_DIR, exist_ok=True)
# REPORT_FILE = os.path.join(REPORT_DIR, "report.txt")
# CSV_FILE = os.path.join(REPORT_DIR, "packets.csv")
# PDF_FILE = os.path.join(REPORT_DIR, "packets_report.pdf")
# GEOIP_DB = "GeoLite2-City.mmdb"
# geo_reader = None
# if os.path.exists(GEOIP_DB):
# geo_reader = geoip2.database.Reader(GEOIP_DB)
# packet_data = []
# # Utility functions
# def log_report(message: str):
# with open(REPORT_FILE, "a") as f:
# f.write(f"{datetime.now()} - {message}\n")
# print(message)
# def get_geoip(ip):
# if geo_reader:
# try:
# response = geo_reader.city(ip)
# return f"{response.city.name}, {response.country.name}"
# except:
# return "Unknown"
# return "N/A"
# def analyze_packet(packet):
# pkt_info = {
# "Timestamp": datetime.now(),
# "Length": len(packet),
# "Layers": [layer.__name__ for layer in packet.layers()],
# "Ether Src": None,
# "Ether Dst": None,
# "IP Src": None,
# "IP Dst": None,
# "Geo Src": None,
# "Geo Dst": None,
# "Protocol": None,
# "Src Port": None,
# "Dst Port": None,
# "TCP Flags": None,
# "ICMP Type": None,
# "DNS Query": None,
# "Raw Payload": None,
# "Suspicious": False,
# "Notes": ""
# }
# log_report("\n==================== PACKET START
====================")
# log_report(f"Packet Length: {len(packet)} bytes")
# log_report(f"Layers Present: {pkt_info['Layers']}")
# if Ether in packet:
# eth = packet[Ether]
# pkt_info["Ether Src"] = eth.src
# pkt_info["Ether Dst"] = eth.dst
# log_report(f"Ethernet Src MAC: {eth.src}, Dst MAC: {eth.dst}")
# if IP in packet:
# ip_layer = packet[IP]
# pkt_info["IP Src"] = ip_layer.src
# pkt_info["IP Dst"] = ip_layer.dst
# pkt_info["Geo Src"] = get_geoip(ip_layer.src)
# pkt_info["Geo Dst"] = get_geoip(ip_layer.dst)
# pkt_info["Protocol"] = ip_layer.proto
# if ip_layer.src in SUSPICIOUS_IPS or ip_layer.dst in SUSPICIOUS_IPS:
# pkt_info["Suspicious"] = True
# pkt_info["Notes"] += "Suspicious IP; "
# if TCP in packet:
# tcp = packet[TCP]
# pkt_info["Src Port"] = tcp.sport
# pkt_info["Dst Port"] = tcp.dport
# pkt_info["TCP Flags"] = str(tcp.flags)
# if tcp.sport in SUSPICIOUS_PORTS or tcp.dport in SUSPICIOUS_PORTS:
# pkt_info["Suspicious"] = True
# pkt_info["Notes"] += "Suspicious Port; "
# if UDP in packet:
# udp = packet[UDP]
# pkt_info["Src Port"] = udp.sport
# pkt_info["Dst Port"] = udp.dport
# if DNS in packet and packet[DNS].qd:
# query_name = packet[DNS][DNSQR].qname.decode() if
packet[DNS][DNSQR].qname else "Unknown"
# pkt_info["DNS Query"] = query_name
# log_report(f"[DNS] Query: {query_name}")
# if ICMP in packet:
# pkt_info["ICMP Type"] = packet[ICMP].type
# if Raw in packet:
# raw_data = packet[Raw].load[:50]
# pkt_info["Raw Payload"] = raw_data
# log_report(f"Raw Payload (first 50 bytes): {raw_data}")
# if len(packet) > 1500:
# pkt_info["Suspicious"] = True
# pkt_info["Notes"] += "Large packet; "
# packet_data.append(pkt_info)
# log_report("==================== PACKET END ====================\n")
# def generate_pdf(packet_data, duration_seconds):
# pdf = FPDF()
# pdf.set_auto_page_break(auto=True, margin=15)

# # Cover page
# pdf.add_page()
# pdf.set_font("Arial", 'B', 20)
# pdf.cell(0, 20, "Cyber Security Packet Analysis Report", 0, 1, 'C')
# pdf.set_font("Arial", '', 14)
# pdf.ln(5)
# pdf.cell(0, 10, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
# pdf.cell(0, 10, f"Capture Duration: {duration_seconds} seconds", 0, 1)
# pdf.ln(10)
# # Table header (main info)
# pdf.set_font("Arial", 'B', 10)
# headers = ["Time", "Length", "Layers", "Suspicious"]
# col_widths = [40, 25, 80, 30]
# for i, header in enumerate(headers):
# pdf.cell(col_widths[i], 8, header, 1, 0, 'C')
# pdf.ln()
# # Table content
# pdf.set_font("Arial", '', 9)
# for pkt in packet_data:
# fill = pkt["Suspicious"]
# if fill:
# pdf.set_fill_color(255, 200, 200) # light red
# pdf.cell(col_widths[0], 6, str(pkt["Timestamp"].strftime("%H:%M:%S")), 1, 0, 'C', fill)
# pdf.cell(col_widths[1], 6, str(pkt["Length"]), 1, 0, 'C', fill)
# pdf.cell(col_widths[2], 6, str(pkt["Layers"]), 1, 0, 'C', fill)
# pdf.cell(col_widths[3], 6, str(pkt["Suspicious"]), 1, 0, 'C', fill)
# pdf.ln()
# pdf.add_page()
# pdf.set_font("Arial", 'B', 12)
# pdf.cell(0, 10, "Detailed Packet Information", 0, 1)
# pdf.set_font("Arial", '', 10)
# for idx, pkt in enumerate(packet_data, 1):
# if pkt["Suspicious"]:
# pdf.set_fill_color(255, 230, 230)
# pdf.set_font("Arial", 'B', 10)
# pdf.cell(0, 6, f"Packet {idx} (Suspicious)", 0, 1, '', 1)
# else:
# pdf.set_font("Arial", 'B', 10)
# pdf.cell(0, 6, f"Packet {idx}", 0, 1)
# pdf.set_font("Arial", '', 10)
# for key in ["Timestamp","Length","Layers","Ether Src","Ether Dst","IP Src","IP Dst",
# "Geo Src","Geo Dst","Protocol","Src Port","Dst Port","TCP Flags",
# "ICMP Type","DNS Query","Raw Payload","Notes"]:
# pdf.multi_cell(0, 5, f"{key}: {pkt[key]}")
# pdf.ln(2)
# pdf.output(PDF_FILE)
# log_report(f"PDF report generated: {PDF_FILE}")
# def start_sniffing(interface=None, duration=60):
# log_report(f"=== Packet Analysis Started for {duration} seconds ===")
# try:
# sniff(iface=interface, prn=analyze_packet, store=False, timeout=duration)
# except Exception as e:
# log_report(f"[ERROR] Sniffing failed: {e}")
# log_report(f"=== Packet Analysis Finished ===")
# # CSV
# df = pd.DataFrame(packet_data)
# df.to_csv(CSV_FILE, index=False)
# log_report(f"CSV report generated: {CSV_FILE}")
# # PDF
# generate_pdf(packet_data, duration)
# if __name__ == "__main__":
# conf.use_pcap = True
# duration = int(input("Enter duration for packet capture (in seconds): "))
# start_sniffing(interface=None, duration=duration)
################ MAIN CODE FOR SUSPISIS PACKETS
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, Ether, conf
from datetime import datetime
import geoip2.database
import pandas as pd
from fpdf import FPDF
import os
# ------------------ Config ------------------
# Replace with real threat intelligence IPs
SUSPICIOUS_IPS = {
 "45.77.165.111", # Known malware C2 server
 "185.62.188.171", # Botnet IP
 "103.216.82.18", # Suspicious hosting
 "198.51.100.23" # Example suspicious IP
}
# Commonly attacked or vulnerable ports
SUSPICIOUS_PORTS = {
 21, # FTP
 22, # SSH
 23, # Telnet
 3389, # RDP
 445, # SMB
 1433, # MS-SQL
 3306 # MySQL
}
# Reports folder
REPORT_DIR = "reports"
os.makedirs(REPORT_DIR, exist_ok=True)
REPORT_FILE = os.path.join(REPORT_DIR, "report.txt")
CSV_FILE = os.path.join(REPORT_DIR, "packets.csv")
PDF_FILE = os.path.join(REPORT_DIR, "packets_report.pdf")
# GeoIP DB (optional)
GEOIP_DB = "GeoLite2-City.mmdb"
geo_reader = None
if os.path.exists(GEOIP_DB):
 geo_reader = geoip2.database.Reader(GEOIP_DB)
packet_data = []
# ------------------ Utility Functions ------------------
def log_report(message: str):
 with open(REPORT_FILE, "a") as f:
 f.write(f"{datetime.now()} - {message}\n")
 print(message)
def get_geoip(ip):
 if geo_reader:
 try:
 response = geo_reader.city(ip)
 return f"{response.city.name}, {response.country.name}"
 except:
 return "Unknown"
 return "N/A"
# ------------------ Packet Analyzer ------------------
def analyze_packet(packet):
 pkt_info = {
 "Timestamp": datetime.now(),
 "Length": len(packet),
 "Layers": [layer.__name__ for layer in packet.layers()],
 "Ether Src": None,
 "Ether Dst": None,
 "IP Src": None,
 "IP Dst": None,
 "Geo Src": None,
 "Geo Dst": None,
 "Protocol": None,
 "Src Port": None,
 "Dst Port": None,
 "TCP Flags": None,
 "ICMP Type": None,
 "DNS Query": None,
 "Raw Payload": None,
 "Suspicious": False,
 "Notes": ""
 }
 log_report("\n==================== PACKET START ====================")
 log_report(f"Packet Length: {len(packet)} bytes")
 log_report(f"Layers Present: {pkt_info['Layers']}")
 if Ether in packet:
 eth = packet[Ether]
 pkt_info["Ether Src"] = eth.src
 pkt_info["Ether Dst"] = eth.dst
 log_report(f"Ethernet Src MAC: {eth.src}, Dst MAC: {eth.dst}")
 if IP in packet:
 ip_layer = packet[IP]
 pkt_info["IP Src"] = ip_layer.src
 pkt_info["IP Dst"] = ip_layer.dst
 pkt_info["Geo Src"] = get_geoip(ip_layer.src)
 pkt_info["Geo Dst"] = get_geoip(ip_layer.dst)
 pkt_info["Protocol"] = ip_layer.proto
 if ip_layer.src in SUSPICIOUS_IPS or ip_layer.dst in SUSPICIOUS_IPS:
 pkt_info["Suspicious"] = True
 pkt_info["Notes"] += "Suspicious IP; "
 if TCP in packet:
 tcp = packet[TCP]
 pkt_info["Src Port"] = tcp.sport
 pkt_info["Dst Port"] = tcp.dport
 pkt_info["TCP Flags"] = str(tcp.flags)
 if tcp.sport in SUSPICIOUS_PORTS or tcp.dport in SUSPICIOUS_PORTS:
 pkt_info["Suspicious"] = True
 pkt_info["Notes"] += "Suspicious Port; "
 if UDP in packet:
 udp = packet[UDP]
 pkt_info["Src Port"] = udp.sport
 pkt_info["Dst Port"] = udp.dport
 if DNS in packet and packet[DNS].qd:
 query_name = packet[DNS][DNSQR].qname.decode() if
packet[DNS][DNSQR].qname else "Unknown"
pkt_info["DNS Query"] = query_name
 log_report(f"[DNS] Query: {query_name}")
 if ICMP in packet:
 pkt_info["ICMP Type"] = packet[ICMP].type
 if Raw in packet:
 raw_data = packet[Raw].load[:50]
 pkt_info["Raw Payload"] = raw_data
 log_report(f"Raw Payload (first 50 bytes): {raw_data}")
 if len(packet) > 1500:
 pkt_info["Suspicious"] = True
 pkt_info["Notes"] += "Large packet; "
 packet_data.append(pkt_info)
 log_report("==================== PACKET END ====================\n")
# ------------------ PDF Generator ------------------
def generate_pdf(packet_data, duration_seconds):
 pdf = FPDF()
 pdf.set_auto_page_break(auto=True, margin=15)

 # Cover page
 pdf.add_page()
 pdf.set_font("Arial", 'B', 20)
 pdf.cell(0, 20, "Cyber Security Packet Analysis Report", 0, 1, 'C')
 pdf.set_font("Arial", '', 14)
 pdf.ln(5)
 pdf.cell(0, 10, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
 pdf.cell(0, 10, f"Capture Duration: {duration_seconds} seconds", 0, 1)
 pdf.ln(10)
 # Table header (main info)
 pdf.set_font("Arial", 'B', 10)
 headers = ["Time", "Length", "Layers", "Suspicious"]
 col_widths = [40, 25, 80, 30]
 for i, header in enumerate(headers):
 pdf.cell(col_widths[i], 8, header, 1, 0, 'C')
 pdf.ln()
 # Table content
 pdf.set_font("Arial", '', 9)
 for pkt in packet_data:
 fill = pkt["Suspicious"]
 if fill:
 pdf.set_fill_color(255, 200, 200) # light red
 pdf.cell(col_widths[0], 6, str(pkt["Timestamp"].strftime("%H:%M:%S")), 1, 0, 'C', fill)
 pdf.cell(col_widths[1], 6, str(pkt["Length"]), 1, 0, 'C', fill)
 pdf.cell(col_widths[2], 6, str(pkt["Layers"]), 1, 0, 'C', fill)
 pdf.cell(col_widths[3], 6, str(pkt["Suspicious"]), 1, 0, 'C', fill)
 pdf.ln()
 # Detailed per-packet info
 pdf.add_page()
 pdf.set_font("Arial", 'B', 12)
 pdf.cell(0, 10, "Detailed Packet Information", 0, 1)
 pdf.set_font("Arial", '', 10)
 for idx, pkt in enumerate(packet_data, 1):
 if pkt["Suspicious"]:
 pdf.set_fill_color(255, 230, 230)
 pdf.set_font("Arial", 'B', 10)
 pdf.cell(0, 6, f"Packet {idx} (Suspicious)", 0, 1, '', 1)
 else:
 pdf.set_font("Arial", 'B', 10)
 pdf.cell(0, 6, f"Packet {idx}", 0, 1)
 pdf.set_font("Arial", '', 10)
 for key in ["Timestamp","Length","Layers","Ether Src","Ether Dst","IP Src","IP Dst",
 "Geo Src","Geo Dst","Protocol","Src Port","Dst Port","TCP Flags",
 "ICMP Type","DNS Query","Raw Payload","Notes"]:
 pdf.multi_cell(0, 5, f"{key}: {pkt[key]}")
 pdf.ln(2)
 pdf.output(PDF_FILE)
 log_report(f"PDF report generated: {PDF_FILE}")
# ------------------ Packet Sniffer ------------------
def start_sniffing(interface=None, duration=60):
 log_report(f"=== Packet Analysis Started for {duration} seconds ===")
 try:
 sniff(iface=interface, prn=analyze_packet, store=False, timeout=duration)
 except Exception as e:
 log_report(f"[ERROR] Sniffing failed: {e}")
 log_report(f"=== Packet Analysis Finished ===")
 # CSV
 df = pd.DataFrame(packet_data)
 df.to_csv(CSV_FILE, index=False)
 log_report(f"CSV report generated: {CSV_FILE}")
 # PDF
 generate_pdf(packet_data, duration)
# ------------------ Main ------------------
if __name__ == "__main__":
conf.use_pcap = True
 duration = int(input("Enter duration for packet capture (in seconds): "))
start_sniffing(interface=None, duration=duration)
