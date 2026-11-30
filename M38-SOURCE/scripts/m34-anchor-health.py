#!/usr/bin/env python3
"""Fail-closed dual-stack tunnel health responder for a fixed public egress anchor.

The TCP health port listens *only while both public IPv4 and IPv6 upstreams
respond to independent, public-source-bound TCP probes*. The handshake itself
carries no commands, payload or sensitive information. Existing open sessions
are unaffected by closure; AEGIS will remove new client routes on health loss.
"""
import argparse
import ipaddress
import selectors
import socket
import time

DEFAULT4 = ('1.1.1.1', '9.9.9.9')
DEFAULT6 = ('2606:4700:4700::1111', '2620:fe::fe')

def outbound_ready(source, destinations, port, timeout=0.65):
    family=socket.AF_INET6 if ':' in source else socket.AF_INET
    for target in destinations:
        try:
            with socket.socket(family,socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.bind((source,0))
                sock.connect((target,port))
            return True
        except (OSError,TimeoutError):
            continue
    return False

def public_egress_ready(public4,public6,port):
    return (outbound_ready(public4,DEFAULT4,port) and
            outbound_ready(public6,DEFAULT6,port))

def bind_listeners(ip4,ip6,port,selector):
    sockets=[]
    try:
        for family,ip in ((socket.AF_INET,ip4),(socket.AF_INET6,ip6)):
            listener=socket.socket(family,socket.SOCK_STREAM)
            sockets.append(listener)
            if family==socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind((ip,port))
            listener.listen(64)
            listener.setblocking(False)
            selector.register(listener,selectors.EVENT_READ)
        return sockets
    except Exception:
        for sock in sockets:
            try: selector.unregister(sock)
            except Exception: pass
            sock.close()
        raise

def serve(ip4,ip6,public4,public6,port,probe_port=443):
    sel=selectors.DefaultSelector()
    sockets=[]
    next_sample=0.0
    try:
        while True:
            now=time.monotonic()
            if now>=next_sample:
                healthy=public_egress_ready(public4,public6,probe_port)
                # The actual listening state is derived only from verified
                # upstream reachability; never from an AI/provider assertion.
                if healthy and not sockets:
                    try: sockets=bind_listeners(ip4,ip6,port,sel)
                    except OSError: sockets=[]
                if not healthy and sockets:
                    for sock in sockets:
                        sel.unregister(sock);sock.close()
                    sockets=[]
                next_sample=time.monotonic()+3.0
            for key,_ in sel.select(timeout=max(0.0,min(1.0,next_sample-time.monotonic()))):
                try:
                    connection,_=key.fileobj.accept()
                    connection.close()
                except OSError:
                    continue
    finally:
        for sock in sockets:sock.close()
        sel.close()

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('ipv4','ipv6','public-ipv4','public-ipv6'):
        ap.add_argument('--'+name,required=True)
    ap.add_argument('--port',required=True,type=int)
    ap.add_argument('--probe-port',type=int,default=443)
    args=ap.parse_args()
    if not (0<args.port<65536 and 0<args.probe_port<65536):ap.error('Invalid TCP port')
    ip4=ipaddress.IPv4Address(args.ipv4);ip6=ipaddress.IPv6Address(args.ipv6)
    pub4=ipaddress.IPv4Address(args.public_ipv4);pub6=ipaddress.IPv6Address(args.public_ipv6)
    if ip4.is_unspecified or ip6.is_unspecified or not (pub4.is_global and pub6.is_global):
        ap.error('Requires explicitly bound tunnel IPs and independent global public IPs')
    serve(str(ip4),str(ip6),str(pub4),str(pub6),args.port,args.probe_port)

if __name__=='__main__':main()
