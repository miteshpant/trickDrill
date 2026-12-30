#!/usr/bin/env python3
"""Writes the demo (trickdrill-server --demo) as plain files, for a web space
without a program, such as GitHub Pages.

    scripts/demo-site.py ./trickdrill-server FOLDER [https://address.of/the/site/]

It fails if a page has a link that leads nowhere or a form that would do nothing.
"""
import html, os, re, socket, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

program, out = sys.argv[1], sys.argv[2]
site = sys.argv[3] if len(sys.argv) > 3 else ""
if os.path.exists(out) and os.listdir(out):
    sys.exit(f"{out} is not empty")
os.makedirs(out + "/files", exist_ok=True)
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    base = f"http://127.0.0.1:{s.getsockname()[1]}"
server = subprocess.Popen([program, "--demo", "--listen", base[7:]] + (["--url", "/".join(site.split("/")[:3])] if site else []), stdout=subprocess.DEVNULL)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(address):
    try:
        return opener.open(address)
    except urllib.error.HTTPError as e:
        sys.exit(f"a link leads nowhere: {address} ({e.code})")


CSP = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'"
ABOUT = "See what your AI coding agents do with fake keys. A made-up company to click through."
FORMATS = [("pdf", "a report to hand over"), ("html", "the same as a page"), ("csv", "for a spreadsheet"), ("jsonl", "for a program"),
           ("ocsf", "for a security data lake"), ("cef", "for a SIEM"), ("tdz", "signed evidence; check it with: trickdrill verify FILE")]


def name_of(link):
    """The file for a page: / is index.html, /incidents/ab?steps=2 is incidents-ab-steps-2.html."""
    path, _, query = link.partition("?")
    plain = "-".join(x for x in re.split(r"[^A-Za-z0-9]+", path + " " + query) if x)
    return (plain or "index") + ".html"


names, todo = {}, ["/"]


def place(link):
    """Where a link of the server is in the folder. New ones are fetched later."""
    link = html.unescape(link)
    link, _, part = link.partition("#")
    link = link.removesuffix("?")
    if link == "/style.css":
        return "style.css"
    if link not in names:
        if link == "/checkpoint" or link.startswith("/download?"):
            with fetch(base + link) as r:
                kind = re.search(r'filename="[^".]+([^"]+)"', r.headers["Content-Disposition"]).group(1)
                what = ["checkpoint"] if link == "/checkpoint" else urllib.parse.parse_qs(link.partition("?")[2]).get("incident", [])
                names[link] = "files/" + "-".join(["trickdrill-demo"] + what) + kind
                if names[link] in list(names.values())[:-1]:
                    sys.exit(f"two files would be {names[link]}")
                with open(f"{out}/{names[link]}", "wb") as f:
                    f.write(r.read())
        else:
            names[link] = name_of(link)
            todo.append(link)
    return names[link] + ("#" + part if part else "")


def page(text, name):
    links = "".join(f'<p><a href="/download?format={f}">{f}</a>: {what}</p>' for f, what in FORMATS)
    text = re.sub(r'<form method="get" action="/download".*?</form>', f'<div class="card"><h2>Download</h2>{links}</div>', text, flags=re.S)
    if "<form" in text or "<script" in text:
        sys.exit(f"{name} has a form or a script, which would not work")
    text = re.sub(r'href="(/[^"]*)"', lambda m: f'href="{html.escape(place(m.group(1)))}"', text)
    more = f'<meta http-equiv="Content-Security-Policy" content="{CSP}"><meta name="referrer" content="no-referrer">'
    if name == "index.html":
        more += f'<meta name="description" content="{ABOUT}"><meta property="og:title" content="TrickDrill: a demo"><meta property="og:description" content="{ABOUT}">'
        if site:
            more += f'<meta property="og:url" content="{html.escape(site)}">'
    return text.replace('<meta charset="utf-8">', '<meta charset="utf-8">' + more, 1)


try:
    for _ in range(100):
        if server.poll() is not None:
            sys.exit("the server did not start")
        try:
            fetch(base + "/style.css").close()
            break
        except OSError:
            time.sleep(0.1)
    with fetch(base + "/style.css") as r, open(out + "/style.css", "wb") as f:
        f.write(r.read())
    names["/"] = "index.html"
    written = set()
    while todo:
        link = todo.pop()
        name = names[link]
        if name in written or len(written) > 500:
            sys.exit(f"two pages would be {name}, or there are too many")
        written.add(name)
        with fetch(base + link) as r:
            text = page(r.read().decode(), name)
        with open(f"{out}/{name}", "w", encoding="utf-8") as f:
            f.write(text)
    # An incident has a new address each day, when the demo is made anew.
    with open(out + "/404.html", "w", encoding="utf-8") as f:
        f.write('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>TrickDrill demo</title></head><body>'
                f'<p>This page is gone: the demo is made anew each day. <a href="{html.escape(site or "/")}">Start at the beginning</a>.</p></body></html>')
    open(out + "/.nojekyll", "w").close()
finally:
    server.terminate()
    server.wait()
print(f"{len(written)} pages and {len(os.listdir(out + '/files'))} files in {out}")
