from scapy.all import *

SERVER_IP = "127.0.0.1"

ins = "please enter msg to send: "

while True:
    msg = input(ins)



    for i, char in enumerate(msg):
        p = IP(dst = SERVER_IP) / UDP(dport = ord(char) + i * 1000)
        send(p, verbose = False)