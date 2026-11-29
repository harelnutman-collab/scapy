from scapy.all import *

def IP_FILTER(p):
    return IP in p and p[IP].dst == MY_IP and UDP in p and 36 <= p[UDP].dport%1000 <= 126

def print_char(p):
    print(p[UDP].dport//1000 ,chr(p[UDP].dport%1000))

MY_IP = "127.0.0.1"


sniff(iface="Software Loopback Interface 1", lfilter = IP_FILTER, prn = print_char)
