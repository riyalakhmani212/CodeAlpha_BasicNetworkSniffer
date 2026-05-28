from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Raw

def packet_callback(packet):

    print("\n======================")

    if packet.haslayer(IP):

        ip = packet[IP]

        print(f"Source IP      : {ip.src}")
        print(f"Destination IP : {ip.dst}")

        if packet.haslayer(TCP):
            print("Protocol       : TCP")

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print(f"Protocol Number : {ip.proto}")

        if packet.haslayer(Raw):

            try:
                payload = packet[Raw].load.decode(errors='ignore')

                print(f"Payload        : {payload}")

            except:
                print("Payload could not be decoded")

sniff(prn=packet_callback, count=20)