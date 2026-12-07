#!/usr/bin/env python3
"""scan.py - run the Zeus YARA rule set over the lab evidence and print a table."""
import yara, glob, os, sys
rules = yara.compile(os.path.join(os.path.dirname(__file__), "zeus_rules.yar"), externals={"filename": ""})
base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
targets = sorted(glob.glob(os.path.join(base, "evidence", "*")) + glob.glob(os.path.join(base, "lab", "evidence", "*.dmp")))
hdr = "{:<30}{}".format("TARGET", "MATCHED YARA RULES")
print(hdr); print("-" * 86)
out = [hdr, "-" * 86]
for t in targets:
    if not os.path.isfile(t): continue
    bn = os.path.basename(t)
    ms = rules.match(t, externals={"filename": bn}, timeout=60)
    names = ", ".join(m.rule for m in ms) if ms else "(no match)"
    line = "{:<30}{}".format(bn, names)
    print(line); out.append(line)
open(os.path.join(os.path.dirname(__file__), "yara_scan_results.txt"), "w").write("Zeus YARA scan results\n" + "\n".join(out) + "\n")
