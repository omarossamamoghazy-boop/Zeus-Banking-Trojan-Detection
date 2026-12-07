#!/usr/bin/env python3
"""
acquire_memory.py  -  process-memory acquisition for the Zeus victim (Phase 4).

The lab victim is a container (the safe simulation deliberately avoids a real Windows VM),
so a full Windows RAM image + Volatility pslist/malfind is not available. The equivalent
forensic acquisition here reads the live process address space from /proc/<pid>/mem using
the /proc/<pid>/maps layout - the same artefacts Volatility's windows.memmap / malfind /
yarascan would extract from a RAM image:

  * process list + parent/child  (== windows.pslist / pstree)
  * network connections          (== windows.netscan)
  * executable+writable regions  (== windows.malfind  -> injected RWX memory)
  * carved region bytes -> YARA  (== windows.vadyarascan / yarascan)

It writes:  sdra64_<pid>.dmp   (concatenated readable regions, the "memory image")
            mem_report.txt     (pslist / netscan / malfind-style findings)
"""
import os, sys, re, json, socket, struct, time

OUTDIR = "/evidence"
os.makedirs(OUTDIR, exist_ok=True)


def read_comm(pid):
    try: return open(f"/proc/{pid}/comm").read().strip()
    except Exception: return "?"


def read_cmdline(pid):
    try: return open(f"/proc/{pid}/cmdline","rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
    except Exception: return ""


def ppid_of(pid):
    try:
        st = open(f"/proc/{pid}/stat").read(); return int(st[st.rfind(")")+2:].split()[1])
    except Exception: return 0


def pslist():
    rows = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            rows.append((int(p), read_comm(p), ppid_of(p), read_cmdline(p)))
    return sorted(rows)


def netscan():
    out = []
    try:
        for line in open("/proc/net/tcp").readlines()[1:]:
            f = line.split()
            def dec(x):
                ip, port = x.split(":"); return socket.inet_ntoa(bytes.fromhex(ip)[::-1]), int(port, 16)
            st = {"01":"ESTABLISHED","02":"SYN_SENT","06":"TIME_WAIT","0A":"LISTEN"}.get(f[3].upper(), f[3])
            (lip, lp), (rip, rp) = dec(f[1]), dec(f[2]); out.append((lip, lp, rip, rp, st, int(f[9])))
    except Exception as e:
        out.append(("err", 0, str(e), 0, "", 0))
    return out


def sock_inode_to_pid():
    m = {}
    for p in os.listdir("/proc"):
        if not p.isdigit(): continue
        try:
            for fd in os.listdir(f"/proc/{p}/fd"):
                l = os.readlink(f"/proc/{p}/fd/{fd}")
                if l.startswith("socket:["): m[int(l[8:-1])] = int(p)
        except Exception: pass
    return m


def dump_process(pid):
    maps = open(f"/proc/{pid}/maps").read().splitlines()
    dmp = os.path.join(OUTDIR, f"sdra64_{pid}.dmp")
    regions, rwx = [], []
    with open(f"/proc/{pid}/mem", "rb", 0) as mem, open(dmp, "wb") as out:
        off = 0
        for ln in maps:
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S{4})", ln)
            if not m: continue
            start, end, perms = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
            if perms[0] != "r": continue
            size = end - start
            if size > 64*1024*1024: continue
            try:
                mem.seek(start); data = mem.read(size)
            except Exception:
                continue
            out.write(data)
            regions.append((start, end, perms, off, len(data), ln.split()[-1] if len(ln.split())>5 else ""))
            if perms[0:3] == "rwx" or ("x" in perms and "w" in perms):
                rwx.append((start, end, perms, ln))
            off += len(data)
    return dmp, regions, rwx


def main():
    rows = pslist()
    target = None
    for pid, comm, ppid, cmd in rows:
        if comm == "sdra64.exe":
            target = pid; break
    report = []
    report.append("="*78)
    report.append("MEMORY FORENSICS REPORT - Zeus victim WKS-FIN-07  (Phase 4)")
    report.append("acquired: " + time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    report.append("="*78)
    report.append("\n[1] PROCESS LIST  (Volatility windows.pslist equivalent)")
    report.append(f"{'PID':>6}  {'PPID':>6}  {'NAME':<16}  CMDLINE")
    for pid, comm, ppid, cmd in rows:
        flag = "  <== Zeus dropper (masquerade)" if comm == "sdra64.exe" else ("  <== injected host" if comm == "svchost.exe" else "")
        report.append(f"{pid:>6}  {ppid:>6}  {comm:<16}  {cmd[:70]}{flag}")

    report.append("\n[2] NETWORK CONNECTIONS  (Volatility windows.netscan equivalent)")
    owners = sock_inode_to_pid()
    report.append(f"{'LOCAL':<22}{'REMOTE':<22}{'STATE':<13}{'PID/PROC'}")
    for lip, lp, rip, rp, st, ino in netscan():
        pid = owners.get(ino); proc = read_comm(pid) if pid else "-"
        mark = "  <== C2 channel" if rp in (80, 443) and rip != "127.0.0.1" else ""
        report.append(f"{lip+':'+str(lp):<22}{rip+':'+str(rp):<22}{st:<13}{str(pid)+'/'+proc}{mark}")

    if target:
        report.append(f"\n[3] ACQUIRING PROCESS MEMORY  pid={target} (sdra64.exe)")
        dmp, regions, rwx = dump_process(target)
        sz = os.path.getsize(dmp)
        report.append(f"    dumped {len(regions)} readable regions -> {dmp}  ({sz:,} bytes)")
        report.append("\n[4] SUSPICIOUS RWX / W+X REGIONS  (Volatility windows.malfind equivalent)")
        if rwx:
            for start, end, perms, ln in rwx:
                report.append(f"    {start:#014x}-{end:#014x}  {perms}  (writable+executable - classic code-injection marker)")
        else:
            report.append("    (none flagged by perms; see injected svchost.exe below)")
        # also dump svchost injected host
        for pid, comm, ppid, cmd in rows:
            if comm == "svchost.exe":
                d2, r2, rwx2 = dump_process(pid)
                report.append(f"    injected host svchost.exe pid={pid}: {len(rwx2)} W+X region(s), dump -> {d2}")
        # carve the decrypted config / bot report strings from the dump
        report.append("\n[5] STRINGS CARVED FROM MEMORY  (Volatility yarascan / strings equivalent)")
        blob = open(dmp, "rb").read()
        for pat, label in [(rb"ZEUS_CONFIG botnet=[^\x00\n]{0,80}", "decrypted config header"),
                           (rb"gate=http://[a-z0-9.\-]+/gate\.php", "C2 gate URL"),
                           (rb"botid=[A-Z0-9_]+&botnet=[^\x00&]{0,40}", "bot report"),
                           (rb"webinject=https://[^\x00 ]{0,60}", "webinject target"),
                           (rb"key=Zeus-Lab-RC4-Key-2026", "RC4 key material"),
                           (rb"NOT_A_REAL_PASSWORD", "form-grab (test) credential")]:
            for mm in re.finditer(pat, blob)[:1] if False else list(re.finditer(pat, blob))[:1]:
                report.append(f"    [{label:24s}] {mm.group(0)[:90].decode(errors='replace')}")
    else:
        report.append("\n[!] sdra64.exe not resident - detonate the emulator first.")

    txt = "\n".join(report)
    open(os.path.join(OUTDIR, "mem_report.txt"), "w").write(txt)
    print(txt)


if __name__ == "__main__":
    main()
