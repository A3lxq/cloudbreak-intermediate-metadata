"""
Nimbus Freight -- internal "vendor invoice" portal. Flask app, port 5000
(published). The SSRF-vulnerable /fetch endpoint is this box's headline
bug: it's used to pivot to the cloud instance metadata service (IMDS),
steal a role's temporary credentials, then use those credentials against
a small fake Secrets Manager -- a different objective from
intermediate-portside's own SSRF (which targets an internal diagnostics
API, not cloud credentials).
"""
import os
import requests
from flask import Flask, request, Response, render_template

from generate_flags import flag_for

SECRET = os.environ["CTF_SECRET"]

app = Flask(__name__)


def flag(n):
    return flag_for(SECRET, n)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/docs")
def docs():
    # flag1: left in a comment by whoever wrote this page, same as every
    # other "temporary" internal docs page nobody ever cleans up.
    return render_template("docs.html", flag1=flag(1))


@app.route("/changelog")
def changelog():
    # flag2: an ops aside, left in by whoever wrote this changelog entry,
    # that also doubles as the hint toward where this box's real target
    # is -- the instance metadata service at 169.254.169.254.
    return render_template("changelog.html", flag2=flag(2))


@app.route("/fetch")
def fetch():
    # INTENTIONALLY VULNERABLE: SSRF. The only "filter" is a weak,
    # trivially-bypassed substring block on the literal word "localhost"
    # -- 127.0.0.1 and the cloud metadata address 169.254.169.254 both
    # sail straight through untouched.
    url = request.args.get("url", "")
    if "localhost" in url.lower():
        return Response("Blocked: internal URLs are not allowed.", status=400)
    try:
        resp = requests.get(url, timeout=10)
        return Response(resp.text[:4000], mimetype="text/plain")
    except Exception as e:
        return Response(f"Fetch failed: {e}", status=502, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
