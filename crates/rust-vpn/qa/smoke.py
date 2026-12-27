"""Black-box smoke test. Python 3.10+, no third-party packages."""
import ipaddress
import json
from pathlib import Path
import queue
import re
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading

def require(ok, msg):
    if not ok:
        raise AssertionError(msg)

def packet(a, b, payload=b"hello-v2"):
    hdr = struct.pack("!BBHHHBBH4s4s", 69, 0, 20+len(payload), 12, 0, 64, 253, 0,
                      ipaddress.ip_address(a).packed, ipaddress.ip_address(b).packed)
    n = sum(struct.unpack("!10H", hdr))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return (hdr[:10] + struct.pack("!H", n ^ 65535) + hdr[12:] + payload).hex()

def invoke(exe, *args):
    return sp.run([exe, "vpn", *args], capture_output=True, text=True, timeout=6)

def configs(exe, root, subnet="10.77.0.", hosts=("127.0.0.1","127.0.0.1")):
    with socket.socket(type=socket.SOCK_DGRAM) as x, socket.socket(type=socket.SOCK_DGRAM) as y:
        for sock in (x,y):
            sock.bind(("127.0.0.1",0))
        addresses = [f"{h}:{s.getsockname()[1]}" for h,s in zip(hosts,(x,y))]
    pubs, files = [], []
    for i in range(2):
        folder = root / str(i)
        folder.mkdir()
        r = invoke(exe,"keygen",folder/"node.key")
        require(r.returncode == 0 and re.fullmatch(r"PUBLIC [0-9a-f]{64}\n",r.stdout),"keygen")
        pubs.append(r.stdout.split()[1])
        files.append(folder/"test.local.json")
    require(pubs[0] != pubs[1],"distinct keys")
    for i, f in enumerate(files):
        cfg = dict(name=f"rvpn{i}", local=subnet+str(i+1), peer=subnet+str(2-i),
                   bind=addresses[i],endpoint=addresses[1-i],private_key="node.key",
                   peer_public=pubs[1-i],mtu=1280)
        f.write_text(json.dumps(cfg),encoding="utf-8")
        r = invoke(exe,"check",f)
        require(r.returncode == 0 and r.stdout=="OK\n","check")
    return files

class Node:
    def __init__(self, exe, f, mode="pipe", prefix=()):
        self.lines = queue.Queue()
        self.p = sp.Popen([*prefix,exe,"vpn","run",f,mode],cwd=f.parent,
                          stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL,text=True)
        def read():
            for line in self.p.stdout:
                self.lines.put(line.rstrip("\n"))
            self.lines.put(None)
        threading.Thread(target=read,daemon=True).start()

    def send(self,s):
        self.p.stdin.write(s+"\n")
        self.p.stdin.flush()

    def get(self):
        try:
            return self.lines.get(timeout=6)
        except queue.Empty:
            raise AssertionError("timeout") from None

    def expect(self,s):
        require(self.get()==s,"expected "+s.split()[0])

    def stop(self):
        self.send("STOP")
        require(self.p.wait(timeout=3)==0,"stop exit")
        self.expect("STOPPED")

    def cleanup(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(timeout=4)
        self.p.stdin.close()
        self.p.stdout.close()

def smoke(exe):
    with tempfile.TemporaryDirectory() as d:
        files=configs(exe,Path(d))
        nodes=[]
        try:
            for f in files:
                nodes.append(Node(exe,f))
                nodes[-1].expect("READY")
            for i in (0,1):
                p=packet(f"10.77.0.{i+1}",f"10.77.0.{2-i}")
                nodes[i].send("SEND "+p)
                nodes[1-i].expect("RECV "+p)
            for n in nodes:
                n.stop()
        finally:
            for n in nodes:
                n.cleanup()
    print("PASS pipe UDP bidirectional")

if __name__=="__main__":
    smoke(Path(sys.argv[1]).resolve(strict=True))
