#git link - https://github.com/harelnutman-collab/scapy
from scapy.all import *

def IP_FILTER(p):
    """
    the func check if the packet include the valid things
    :param p: the packet
    :return: True if yes or False if not
    """
    return IP in p and p[IP].dst == MY_IP and UDP in p and 36 <= p[UDP].dport%1000 <= 126

def print_char(p):
    """
    the func print the place in the msg and the char
    :param p: the packet
    :return: None
    """

    print(p[UDP].dport//1000 ,chr(p[UDP].dport%1000))

MY_IP = "127.0.0.1"


sniff(iface="Software Loopback Interface 1", lfilter = IP_FILTER, prn = print_char)
