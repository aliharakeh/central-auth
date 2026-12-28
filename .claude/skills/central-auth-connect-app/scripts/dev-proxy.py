#!/usr/bin/env python3
"""Stands in for NGINX and central-auth while you develop an app.

Forwards requests to the app and adds the identity headers of a pretend user.
There is no login, so it only listens on this computer. Never run it on a server.
"""
import argparse
import http.client
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--app", required=True, help="address of the app, such as http://127.0.0.1:8770")
p.add_argument("--port", type=int, default=9200)
p.add_argument("--key", default="dev", help="the app's key")
p.add_argument("--user", default="test")
p.add_argument("--app-roles", default="", help="comma-separated roles of this app only, such as librarian")
p.add_argument("--general-roles", default="", help="comma-separated, such as editor")
args = p.parse_args()
target = urllib.parse.urlsplit(args.app)
# Like central-auth, the app roles header also has the general roles.
identity = {"X-Auth-User": args.user, "X-Auth-App": args.key,
            "X-Auth-App-Roles": ",".join(filter(None, [args.general_roles, args.app_roles])),
            "X-Auth-General-Roles": args.general_roles}
# Set here or by the connection itself, so not copied.
SKIP = {"connection", "keep-alive", "transfer-encoding", "upgrade", "x-auth-require"} | {k.lower() for k in identity}


class Proxy(BaseHTTPRequestHandler):
    def forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in SKIP}
        headers.update({k: v for k, v in identity.items() if v})
        conn = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=300)
        try:
            conn.request(self.command, self.path, self.rfile.read(length), headers)
            res = conn.getresponse()
        except OSError as e:
            self.send_error(502, f"The app does not answer at {args.app}: {e}")
            return
        self.send_response_only(res.status, res.reason)
        for k, v in res.getheaders():
            if k.lower() not in SKIP:
                self.send_header(k, v)
        self.end_headers()
        while chunk := res.read1(65536):
            self.wfile.write(chunk)
        conn.close()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward


print(f"http://127.0.0.1:{args.port} -> {args.app} as {args.user}", flush=True)
try:
    ThreadingHTTPServer(("127.0.0.1", args.port), Proxy).serve_forever()
except KeyboardInterrupt:
    pass
