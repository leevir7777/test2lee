# A new, private, single-client UNIX socket per Claude Code launch.
# It never interprets a request or accepts network connections.
import json
import os
import re
import selectors
import socket
import stat
import struct
import sys
import time

client = """
import os,selectors,socket,sys
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
sel=selectors.DefaultSelector()
sel.register(0,selectors.EVENT_READ, (0,s.fileno()))
sel.register(s,selectors.EVENT_READ,(s.fileno(),1))
while True:
    for key,_ in sel.select():
        src,dst=key.data
        data=memoryview(os.read(src,65536))
        if not data:
            sys.exit(0)
        while data:
            data=data[os.write(dst,data):]
"""
base = sys.argv[1]
if not re.fullmatch(r"/tmp/lee-mcp-[0-9a-f]{40}", base) or os.geteuid()==0:
    sys.exit(1)
os.umask(0o077)
os.mkdir(base,0o700)
conf, endpoint = base+"/config.json",base+"/session.sock"
listener = socket.socket(socket.AF_UNIX)
try:
    listener.bind(endpoint)
    listener.listen(1)
    tool = {"type":"stdio","command":"/usr/bin/python3","args":["-I","-S","-u","-c",client,endpoint]}
    with open(conf,"x",encoding="utf-8") as f:
        json.dump({"mcpServers":{"lee-project":tool}},f)
    sel = selectors.DefaultSelector()
    sel.register(listener,selectors.EVENT_READ)
    sel.register(0,selectors.EVENT_READ)
    print("Lee-MCP/1",flush=True)
    # An abandoned terminal launch must not leave a live server.
    events=sel.select(180)
    if not events or any(key.fd==0 for key,_ in events):
        sys.exit(0)
    peer,_ = listener.accept()
    _,uid,_=struct.unpack("3i",peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    if uid!=os.geteuid():
        sys.exit(1)
    sel.unregister(listener)
    listener.close()
    sel.register(peer,selectors.EVENT_READ)
    while True:
        for key,_ in sel.select():
            src,dst=(0,peer.fileno()) if key.fd==0 else (peer.fileno(),1)
            data=memoryview(os.read(src,65536))
            if not data:
                sys.exit(0)
            while data:
                data=data[os.write(dst,data):]
finally:
    listener.close()
    for p in (conf,endpoint):
        try: os.unlink(p)
        except OSError: pass
    try: os.rmdir(base)
    except OSError: pass
