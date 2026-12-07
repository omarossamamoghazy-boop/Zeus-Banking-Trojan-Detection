#!/usr/bin/env python3
"""Fake Zeus C2 panel for the isolated lab. Serves an RC4-encrypted config and accepts gate.php reports.
It never sends any real command - every reply is the string 'NOP' (no operation)."""
import http.server, time, json, os
RC4_KEY = b"Zeus-Lab-RC4-Key-2026"
def rc4(key, data):
    S=list(range(256)); j=0
    for i in range(256):
        j=(j+S[i]+key[i%len(key)])%256; S[i],S[j]=S[j],S[i]
    i=j=0; out=bytearray()
    for b in data:
        i=(i+1)%256; j=(j+S[i])%256; S[i],S[j]=S[j],S[i]; out.append(b^S[(S[i]+S[j])%256])
    return bytes(out)
CONFIG = json.dumps({"botnet":"lab_botnet_01","timer_config":60,"timer_logs":10,
    "url_server":"http://update-microsoft-secure.biz/gate.php",
    "webinjects":[{"set_url":"https://online.examplebank.lab/*","data_before":"<form","data_inject":"<!-- lab inject marker -->"}]}).encode()
class H(http.server.BaseHTTPRequestHandler):
    server_version = "nginx/1.0.4"; sys_version = ""
    def _log(self, extra=""):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "src": self.client_address[0], "method": self.command,
               "path": self.path, "ua": self.headers.get("User-Agent"), "extra": extra}
        print(json.dumps(rec), flush=True)
        with open("/logs/c2_panel.log", "a") as f: f.write(json.dumps(rec) + "\n")
    def do_GET(self):
        if self.path.startswith("/cfg/config.bin"):
            body = rc4(RC4_KEY, CONFIG); self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
        else:
            body = b"<html><body>404</body></html>"; self.send_response(404)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); self._log()
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); data = self.rfile.read(n)
        plain = rc4(RC4_KEY, data)
        body = rc4(RC4_KEY, b"NOP")
        self.send_response(200); self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        self._log(plain[4:120].decode(errors="replace"))
    def log_message(self, *a): pass
os.makedirs("/logs", exist_ok=True)
http.server.ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
