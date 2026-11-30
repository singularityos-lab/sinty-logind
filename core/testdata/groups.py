#!/usr/bin/env python3
# usage: groups.py <dir>   writes control group trees and user files for the session tests
import os, shutil, sys
out = sys.argv[1]
shutil.rmtree(out, ignore_errors=True)

def put(path, value):
    p = os.path.join(out, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(value)

def group(case, rel, controllers=None):
    base = f"{case}/" + (rel + "/" if rel else "")
    for name in ("cgroup.procs", "cgroup.threads", "cgroup.subtree_control"):
        put(base + name, "")
    if controllers is not None:
        put(base + "cgroup.controllers", controllers + "\n")

group("ready", "", "cpuset cpu io memory hugetlb pids rdma")
group("ready", "user.slice", "cpu memory pids")
group("ready", "user.slice/user-UID.slice", "memory")
group("ready", "user.slice/user-UID.slice/session-7.scope")
group("ready", "user.slice/user-UID.slice/app-org.example.A-1.scope")
put("ready/user.slice/user-UID.slice/app-org.example.A-1.scope/cgroup.freeze", "1\n")
group("ready", "user.slice/user-UID.slice/app-org.example.B-2.scope")
put("ready/user.slice/user-UID.slice/app-org.example.B-2.scope/cgroup.freeze", "1\n")
group("ready", "user.slice/user-UID.slice/other.scope")
group("bare", "", "cpu memory")
os.makedirs(os.path.join(out, "none"))
uid = str(os.getuid())
for root, dirs, files in os.walk(out, topdown=False):
    for d in dirs:
        if "UID" in d:
            os.rename(os.path.join(root, d), os.path.join(root, d.replace("UID", uid)))
put("etc/passwd", "root:x:0:0:root:/root:/bin/sh\nmirko:x:1000:1000:Mirko B:/home/mirko:/usr/bin/ush\ngreeter:x:990:985::/var/lib/greeter:\n"
    "broken:x:abc:1:::\nshort:x:5\ndup:x:1001:1001::/home/dup:/bin/sh\ndup:x:2002:2002::/home/dup2:/bin/zsh\nbig:x:4294967296:1::/:/bin/sh\n")
put("etc/group", "root:x:0:\nwheel:x:10:mirko,root\nvideo:x:39:greeter,mirko\nmirko:x:1000:\naudio:x:63:mirko\nbad:x:zz:mirko\naudio2:x:63:mirko\n"
    "input:x:104:greeter\nshortline\nusers:x:100:someone,mirko2\n")
print("written")
