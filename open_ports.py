#git link - https://github.com/harelnutman-collab/scapy

from scapy.all import *

def host_exist(ip):
    """
    the func get ip and check if it real
    :param ip: the ip to check if exist
    :return: True if exist False if not
    """

    exist = True
    response = sr1(IP(dst=ip) / ICMP(), timeout=2, verbose=False)

    if response is None:
        exist = False
    return exist

def check_ports(ip, port):
    """
    the func get ip and port and check if the port in the specific ip is open
    :param ip: the ip to check on
    :param port: port to check if open
    :return: None
    """
    syn_packet = IP(dst = ip) / TCP(dport = port, flags = 'S')
    response = sr1(syn_packet, timeout=0.5, verbose=False)

    if not response is None:
        if response[TCP].flags == 'SA':
            print("port: ", port, " is open.")


ip_to_search = input("Enter ip: ")
if host_exist(ip_to_search):
    for port_number in range(20,1025):
        check_ports(ip_to_search, port_number)
else:
    print("ip not exist")
