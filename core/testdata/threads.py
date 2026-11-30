#!/usr/bin/env python3
# usage: threads.py <dir>   writes a process table for the realtime tests
import os, shutil, sys
out = sys.argv[1]
shutil.rmtree(out, ignore_errors=True)

def thread(pid, tid, uid, start, comm="app"):
    d = os.path.join(out, str(pid), "task", str(tid))
    os.makedirs(d, exist_ok=True)
    fields = ["S"] + ["1"] * 18 + [str(start), "1000", "100"]
    open(os.path.join(d, "stat"), "w").write(f"{tid} ({comm}) " + " ".join(fields) + "\n")
    open(os.path.join(d, "status"), "w").write(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t5\n")

def limits(pid, value):
    line = "Max realtime timeout      %-20s %-20s us\n" % (value, value)
    open(os.path.join(out, str(pid), "limits"), "w").write("Limit Soft Hard Units\nMax cpu time unlimited unlimited seconds\n" + line)

thread(40, 40, 1000, 100); thread(40, 41, 1000, 150, "audio (rt) x"); limits(40, "200000")
thread(50, 50, 1001, 100); limits(50, "200000")
thread(60, 60, 0, 100); limits(60, "200000")
thread(70, 70, 1000, 100); limits(70, "unlimited")
thread(80, 80, 1000, 100); limits(80, "500000")
thread(90, 90, 1000, 100)
thread(91, 91, 1000, 100); open(os.path.join(out, "91", "limits"), "w").write("Max cpu time unlimited\n")
thread(95, 95, 1000, 100); open(os.path.join(out, "95/task/95/stat"), "w").write("95 broken\n"); limits(95, "1000")
thread(96, 96, 1000, 100); open(os.path.join(out, "96/task/96/status"), "w").write("Name:\tx\n"); limits(96, "1000")
thread(97, 97, 1002, 100); limits(97, "1")
print("written")
