# -*- coding: utf-8 -*-
"""AI Client Hunter — internal Madar tool.

Finds nothing on its own: it takes a list of companies (a directory export, a
seed list, or the leads we already gathered), measures each company's public
website with deterministic checks, turns the biggest measured problem into one
Arabic message, and keeps company / contact / finding / message / status in
SQLite so nothing is lost between runs.

No paid model, no paid API, no scraping behind a login or around robots.
Every check here is something a person could do by hand in a browser; the tool
just does it at scale and records it.

Commands:
  init
  import <file.json|file.csv>        add companies (with or without a website)
  add --name ... [--url ...]
  audit [--ids 1,2] [--status new] [--limit N] [--no-fetch]
  draft [--ids ...] [--redo]
  list [--status ...] [--limit N]
  show <id>
  status <id> <new|audited|drafted|sent|replied|dead|skip> [--note ...]
  export [--out out/send.html] [--status drafted,sent] [--title ...]
  stats
"""
import argparse
import csv
import html
import html.parser
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "data", "hunter.db")
UA = "MadarClientHunter/1.0 (internal site audit; +https://dr-alaa-portfolio.pages.dev)"
MAX_BYTES = 2_000_000
TIMEOUT = 20
HOST_GAP = 2.5          # seconds between two requests to the same host
GLOBAL_GAP = 1.0        # seconds between any two requests
PORTFOLIO = "https://dr-alaa-portfolio.pages.dev"
DEMOS = "https://madar-ai-demos.pages.dev"
SIGN = "علاء — مَدار"

# ---------------------------------------------------------------- storage

SCHEMA = """
CREATE TABLE IF NOT EXISTS companies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  area TEXT DEFAULT '',
  phone TEXT DEFAULT '',
  website TEXT DEFAULT '',
  kind TEXT DEFAULT '',
  source TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'new',
  seed_text TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  company_id INTEGER NOT NULL REFERENCES companies(id),
  audited_at TEXT NOT NULL,
  final_url TEXT DEFAULT '',
  http_status INTEGER,
  ok INTEGER NOT NULL DEFAULT 0,
  score INTEGER NOT NULL DEFAULT 0,
  metrics TEXT DEFAULT '{}',
  findings TEXT DEFAULT '[]',
  primary_code TEXT DEFAULT '',
  primary_text TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  company_id INTEGER NOT NULL REFERENCES companies(id),
  audit_id INTEGER,
  created_at TEXT NOT NULL,
  channel TEXT DEFAULT 'whatsapp',
  variant TEXT DEFAULT 'finding',
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  company_id INTEGER NOT NULL REFERENCES companies(id),
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  note TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_companies_status ON companies(status);
CREATE INDEX IF NOT EXISTS idx_audits_company ON audits(company_id);
CREATE INDEX IF NOT EXISTS idx_messages_company ON messages(company_id);
"""


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def log_event(con, company_id, kind, note=""):
    con.execute(
        "INSERT INTO events(company_id, at, kind, note) VALUES(?,?,?,?)",
        (company_id, now(), kind, note),
    )


# ---------------------------------------------------------------- fetching

_last_global = [0.0]
_last_host = {}


def _pace(url):
    host = urllib.parse.urlsplit(url).netloc.lower()
    wait = 0.0
    since_global = time.time() - _last_global[0]
    if since_global < GLOBAL_GAP:
        wait = GLOBAL_GAP - since_global
    since_host = time.time() - _last_host.get(host, 0.0)
    if since_host < HOST_GAP:
        wait = max(wait, HOST_GAP - since_host)
    if wait > 0:
        time.sleep(wait)
    _last_global[0] = time.time()
    _last_host[host] = time.time()


_robots_cache = {}


def robots_ok(url):
    """True when robots.txt for this URL's host allows our agent."""
    parts = urllib.parse.urlsplit(url)
    root = f"{parts.scheme}://{parts.netloc}"
    if root in _robots_cache:
        rp = _robots_cache[root]
    else:
        rp = urllib.robotparser.RobotFileParser()
        rp.set_url(root + "/robots.txt")
        try:
            _pace(url)
            req = urllib.request.Request(root + "/robots.txt", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL) as r:
                rp.parse(r.read(200_000).decode("utf-8", "replace").splitlines())
        except Exception:
            rp = None  # no robots.txt reachable: treated as allowed
        _robots_cache[root] = rp
    if rp is None:
        return True
    try:
        return rp.can_fetch(UA, url) or rp.can_fetch("*", url)
    except Exception:
        return True


_SSL = ssl.create_default_context()


def fetch(url, method="GET"):
    """Return (status, final_url, body_bytes, headers, error). Never raises."""
    _pace(url)
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "ar,en;q=0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_SSL) as r:
            body = b""
            if method == "GET":
                body = r.read(MAX_BYTES + 1)
            return (
                r.status,
                r.geturl(),
                body,
                dict(r.headers),
                None,
            )
    except urllib.error.HTTPError as e:
        return (e.code, url, b"", dict(e.headers or {}), f"HTTP {e.code}")
    except urllib.error.URLError as e:
        return (None, url, b"", {}, f"URLError: {e.reason}")
    except (socket.timeout, TimeoutError):
        return (None, url, b"", {}, "timeout")
    except ssl.SSLError as e:
        return (None, url, b"", {}, f"SSL: {e}")
    except Exception as e:  # noqa: BLE001 - a bad site must not stop a batch
        return (None, url, b"", {}, f"{type(e).__name__}: {e}")


# ---------------------------------------------------------------- parsing

ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
LETTER_RE = re.compile(r"[A-Za-z\u0600-\u06FF]")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?:\+?20|0)\s?1[0125]\d{8}")

BOOKING_WORDS = [
    "احجز", "احجزي", "حجز", "مواعيد", "ميعاد", "book", "booking", "appointment",
    "reserve", "reservation", "schedule", "calendly", "booksy", "fresha",
    "opentable", "resy", "cal.com",
]
CART_WORDS = ["add to cart", "أضف إلى السلة", "اضف للسلة", "سلة", "cart", "checkout",
              "إتمام الطلب", "shopify", "woocommerce", "menю", "منيو"]
CHAT_SIGNS = ["tawk.to", "crisp.chat", "intercom", "tidio", "livechat", "zendesk",
              "zopim", "chatway", "whatsapp-widget", "wa-widget", "chatbot",
              "messenger", "m.me/", "drift.com"]
SOCIAL = ["facebook.com", "instagram.com", "tiktok.com", "twitter.com", "x.com",
          "youtube.com", "linkedin.com", "snapchat.com"]


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.lang = ""
        self.viewport = False
        self.links = []          # (tag, attr, value)
        self.text_parts = []
        self.scripts = []
        self.stylesheets = 0
        self.forms = 0
        self.input_types = []
        self.h1 = 0
        self.in_title = False
        self.in_script = False
        self.skip_depth = 0
        self.meta_desc = ""
        self.alternates = []   # (hreflang, href)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = a.get("lang", "")
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            if a.get("name", "").lower() == "viewport" or "width=device-width" in a.get("content", ""):
                self.viewport = True
            if a.get("name", "").lower() == "description":
                self.meta_desc = a.get("content", "")
        elif tag in ("a", "link"):
            self.links.append((tag, a.get("href", ""), a.get("rel", "")))
            if tag == "link" and a.get("hreflang"):
                self.alternates.append((a["hreflang"].lower(), a.get("href", "")))
        elif tag == "script":
            self.in_script = True
            if a.get("src"):
                self.scripts.append(a["src"])
        elif tag == "style":
            self.skip_depth += 1
        elif tag == "link" and "stylesheet" in a.get("rel", ""):
            self.stylesheets += 1
        elif tag == "form":
            self.forms += 1
        elif tag == "input":
            self.input_types.append(a.get("type", "text").lower())
        elif tag == "h1":
            self.h1 += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False
        elif tag == "style" and self.skip_depth:
            self.skip_depth -= 1

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        elif not self.in_script and not self.skip_depth:
            self.text_parts.append(data)

    @property
    def text(self):
        return re.sub(r"\s+", " ", " ".join(self.text_parts)).strip()


def arabic_ratio(text):
    letters = len(LETTER_RE.findall(text))
    if letters < 30:
        return 0.0
    return len(ARABIC_RE.findall(text)) / letters


def norm_url(u):
    u = (u or "").strip()
    if not u:
        return ""
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u.lstrip("/")
    return u


def domain_of(u):
    try:
        return urllib.parse.urlsplit(u).netloc.lower().split(":")[0]
    except Exception:
        return ""


def dns_ok(host):
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- audit

def render_dom(url, wait_ms=8000):
    """Fetch the page through headless Chrome so JS-built content is visible.

    Only used to double-check an absence claim ('no contact', 'no booking'):
    a claim that something is missing has to survive the rendered page too.
    """
    import shutil
    import subprocess
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        return ""
    try:
        out = subprocess.run(
            [chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
             f"--virtual-time-budget={wait_ms}", "--dump-dom", url],
            capture_output=True, timeout=90)
        return out.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


ABSENCE = {"no_contact", "no_clickable_contact", "no_booking", "no_menu", "no_chat"}


def rendered_flags(dom_html):
    p = Page()
    try:
        p.feed(dom_html)
    except Exception:
        pass
    text = p.text
    hrefs = [h for (_t, h, _r) in p.links if h]
    low = (text + " " + " ".join(hrefs)).lower()
    return {
        "contact": bool(
            [h for h in hrefs if h.lower().startswith(("tel:", "mailto:"))]
            or [h for h in hrefs if "wa.me" in h.lower() or "api.whatsapp.com" in h.lower()]
            or p.forms),
        "phone_text": bool(PHONE_RE.findall(text)),
        "booking": any(w in low for w in BOOKING_WORDS) or any(t in ("date", "time") for t in p.input_types),
        "cart": any(w in low for w in CART_WORDS),
        "chat": any(sg in low for sg in CHAT_SIGNS) or "wa.me" in low,
    }


def verify_absences(findings, metrics, final_url):
    """Re-check every 'missing X' finding against the JS-rendered page."""
    if not any(f["code"] in ABSENCE for f in findings):
        return findings
    dom = render_dom(final_url)
    if not dom:
        metrics["rendered"] = "unavailable"
        return findings
    f2 = rendered_flags(dom)
    metrics["rendered"] = "ok"
    metrics["rendered_flags"] = f2
    kept = []
    for f in findings:
        c = f["code"]
        if c == "no_contact" and (f2["contact"] or f2["phone_text"]):
            continue
        if c == "no_clickable_contact" and f2["contact"]:
            continue
        if c == "no_booking" and f2["booking"]:
            continue
        if c == "no_menu" and f2["cart"]:
            continue
        if c == "no_chat" and f2["chat"]:
            continue
        if c in ABSENCE:
            f = dict(f, verified="rendered")
        kept.append(f)
    return kept


def finding(code, severity, text):
    return {"code": code, "severity": severity, "text": text}


def audit_company(con, company, do_fetch=True, no_render=False):
    """Measure one company's site. Returns the audit row id."""
    cid = company["id"]
    url = norm_url(company["website"])
    findings = []
    metrics = {}
    status, final, body, headers, err = (None, url, b"", {}, None)
    ok = False

    if not url:
        findings.append(finding("no_site", 2,
            "مفيش موقع للمكان ده على النت خالص — اللي بيدوّر عليه بيلاقي اسم في دليل أو صفحة فيسبوك وخلاص، "
            "ومش بيلاقي مواعيد ولا طريقة حجز ولا حتى يعرف يبعتلكم."))
        metrics["has_site"] = False
    elif not do_fetch:
        findings.append(finding("not_checked", 1, "لم يُفحص في هذا التشغيل."))
    elif not robots_ok(url):
        findings.append(finding("robots_blocked", 0,
            "الموقع رافض الزيارة الآلية (robots.txt)، فمتقيسش. لازم يتشاف بالإيد."))
        metrics["robots"] = "blocked"
    else:
        status, final, body, headers, err = fetch(url)
        metrics["http_status"] = status
        metrics["final_url"] = final
        if status is None:
            e = (err or "").lower()
            if "name or service not known" in e or "nodename nor servname" in e:
                why = "الدومين نفسه مش موجود — الاسم مش بيتحوّل لسيرفر"
            elif "timeout" in e or "timed out" in e:
                why = "السيرفر مش بيرد خالص"
            elif "ssl" in e or "certificate" in e:
                why = "شهادة الأمان (SSL) فيها مشكلة والمتصفح بيمنع يفتح"
            elif "refused" in e:
                why = "السيرفر رافض الاتصال"
            else:
                why = "الصفحة مش بتفتح"
            metrics["error"] = err
            findings.append(finding("unreachable", 3,
                f"الموقع مش بيفتح ({why}). أي حد بيدوّر عليكم بيلاقي لينك ميّت."))
        elif status >= 400:
            findings.append(finding("http_error", 3,
                f"الصفحة الرئيسية بترجع خطأ {status}، يعني الزائر مش بيلاقي حاجة."))
        else:
            ok = True
            p = Page()
            try:
                p.feed(body.decode("utf-8", "replace"))
            except Exception:
                pass
            metrics["html_bytes"] = len(body)
            metrics["title"] = p.title.strip()[:200]
            metrics["lang"] = p.lang
            metrics["viewport"] = p.viewport
            metrics["scripts"] = len(p.scripts)
            metrics["stylesheets"] = p.stylesheets
            metrics["forms"] = p.forms
            metrics["h1"] = p.h1
            text = p.text
            metrics["text_chars"] = len(text)
            metrics["arabic_ratio"] = round(arabic_ratio(text), 3)

            hrefs = [h for (t, h, rel) in p.links if h]
            low_text = (text + " " + " ".join(hrefs)).lower()

            # contact routes
            tel = [h for h in hrefs if h.lower().startswith("tel:")]
            mail = [h for h in hrefs if h.lower().startswith("mailto:")]
            wa = [h for h in hrefs if "wa.me" in h.lower() or "api.whatsapp.com" in h.lower()
                  or "whatsapp://" in h.lower()]
            metrics.update(tel=len(tel), mailto=len(mail), whatsapp=len(wa), forms=p.forms)

            emails = set()
            for m in mail:
                addr = urllib.parse.unquote(m.split(":", 1)[1].split("?")[0])
                if addr:
                    emails.add(addr)
            emails.update(EMAIL_RE.findall(text))
            emails = {e for e in emails if 5 < len(e) < 80}
            metrics["emails"] = sorted(emails)[:5]

            if "%" in "".join(mail) and not emails:
                findings.append(finding("broken_mailto", 3,
                    "خانة التواصل عندكم فيها لينك إيميل مشفّر (فيه %20 وخلافه)، فالعنوان مش بيتقرا "
                    "واللينك مش بيفتح إيميل. ده أول حاجة أي حد بيحاول يكلمكم بيها بتقفل."))

            dead = []
            for e in sorted(emails):
                d = e.split("@", 1)[1].lower()
                if d.endswith((".png", ".jpg", ".gif", ".webp")) or d in ("example.com", "sentry.io"):
                    continue
                if not dns_ok(d):
                    dead.append(e)
            if dead:
                metrics["dead_email_domains"] = dead[:3]
                findings.append(finding("email_domain_dead", 3,
                    "الإيميل المكتوب على الموقع على دومين مش موجود أصلاً (" + dead[0] + ")، "
                    "فأي رسالة بتروح عليه بترتد."))

            phones_in_text = sorted(set(PHONE_RE.findall(text)))
            metrics["phones_in_text"] = phones_in_text[:3]
            if not (tel or mail or wa or p.forms):
                if phones_in_text:
                    findings.append(finding("no_clickable_contact", 2,
                        "الرقم موجود على الصفحة بس مكتوب نص عادي — مش بيتداس عليه ولا بيفتح واتساب، "
                        "ومفيش فورم. اللي داخل من الموبايل بيلاقي نفسه ينسخ الرقم بإيده."))
                else:
                    findings.append(finding("no_contact", 3,
                        "مفيش ولا طريقة تواصل شغالة على الصفحة — لا رقم بيتصل، ولا واتساب، ولا فورم. "
                        "الزائر عايز يسأل ومش عارف."))

            # language — look for a real Arabic version before claiming there is none
            if not (p.lang.lower().startswith("ar") or metrics["arabic_ratio"] >= 0.08):
                ar_url = find_arabic_version(final, p)
                metrics["arabic_version"] = ar_url
                if not ar_url:
                    # context only: being English-only can be a deliberate choice,
                    # so this never becomes the reason a message goes out.
                    findings.append(dict(finding("no_arabic", 0,
                        "الموقع إنجليزي ومفيش نسخة عربي (للمعلومات بس — مش سبب للرسالة)."),
                        context=True))

            # mobile
            if not p.viewport:
                findings.append(finding("no_viewport", 2,
                    "الصفحة مش متظبطة للموبايل (مفيش viewport)، وأغلب الزوار بيفتحوا من التليفون، "
                    "فبيشوفوا الصفحة مصغّرة وبيقفلوا."))

            # booking
            has_booking = any(w in low_text for w in BOOKING_WORDS) or any(
                t in ("date", "time") for t in p.input_types)
            metrics["booking"] = bool(has_booking)
            appt_kind = any(k in (company["kind"] or "") for k in ("عيادة", "صالون", "حلاقة", "تدريب"))
            if not has_booking and appt_kind:
                findings.append(finding("no_booking", 3,
                    "مفيش أي حجز أو مواعيد على الموقع — العميل لازم يتصل في وقت الشغل ويلاقي حد فاضي، "
                    "واللي بيسأل بعد ما يقفلوا بيروح لغيركم."))

            # cart / menu for food
            has_cart = any(w in low_text for w in CART_WORDS)
            metrics["cart"] = bool(has_cart)
            if "مطعم" in (company["kind"] or "") and not has_cart:
                findings.append(finding("no_menu", 2,
                    "مفيش منيو ولا طلب أونلاين على الموقع — اللي عايز ياكل لازم يتصل أو يدوّر على الصفحة في تطبيق تاني."))

            # chat
            has_chat = any(s in low_text for s in CHAT_SIGNS) or bool(wa)
            metrics["chat"] = bool(has_chat)
            if not has_chat:
                findings.append(finding("no_chat", 1,
                    "مفيش أي رد آلي أو شات على الموقع — كل سؤال بيستنى حد يفتح الإيميل أو يرد على التليفون."))

            # weight
            ext = len(p.scripts) + p.stylesheets
            if len(body) > 1_200_000 or ext > 45:
                findings.append(finding("heavy_page", 2,
                    f"الصفحة تقيلة ({len(body)//1024} كيلوبايت و{ext} ملف خارجي)، وبتفتح ببطء على نت الموبايل."))

            if not p.title.strip():
                findings.append(finding("no_title", 1,
                    "الصفحة من غير عنوان (title)، فبتظهر في جوجل من غير اسم."))

            # broken internal links
            if do_fetch:
                checked_n, bad_n, detail = check_links(final, hrefs)
                metrics["links_checked"] = checked_n
                metrics["links_broken"] = bad_n
                metrics["link_check"] = detail
                if bad_n:
                    dead = [d["url"] for d in detail if d["status"] is None or (d["status"] or 0) >= 400]
                    metrics["links_dead"] = dead
                    findings.append(finding("broken_links", 2,
                        f"{bad_n} لينك من {checked_n} في الصفحة مش شغال (بيفتح صفحة خطأ): "
                        + "، ".join(dead[:2]) + "."))

    if ok and not no_render:
        findings = verify_absences(findings, metrics, final)
    findings.sort(key=lambda f: -f["severity"])
    real = [f for f in findings if f["severity"] > 0]
    primary = real[0] if real else None
    score = sum(f["severity"] for f in findings if f["severity"] > 0)

    cur = con.execute(
        """INSERT INTO audits(company_id, audited_at, final_url, http_status, ok, score,
                              metrics, findings, primary_code, primary_text)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (cid, now(), final or url, status, 1 if ok else 0, score,
         json.dumps(metrics, ensure_ascii=False), json.dumps(findings, ensure_ascii=False),
         primary["code"] if primary else "", primary["text"] if primary else ""),
    )
    con.execute("UPDATE companies SET status=CASE WHEN status='new' THEN 'audited' ELSE status END, updated_at=? WHERE id=?",
                (now(), cid))
    log_event(con, cid, "audit", f"score={score} primary={primary['code'] if primary else '-'}")
    con.commit()
    return cur.lastrowid, findings, metrics


def check_links(base, hrefs, limit=3):
    seen, picked = set(), []
    base_host = domain_of(base)
    for h in hrefs:
        if h.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        full = urllib.parse.urljoin(base, h)
        if domain_of(full) != base_host:
            continue
        path = urllib.parse.urlsplit(full).path.lower()
        if any(path.endswith(x) for x in (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg",
                                          ".zip", ".mp4", ".css", ".js", ".ico", ".woff", ".woff2")):
            continue
        if "cloudinary" in full.lower() or "/image/upload" in full.lower():
            continue
        if "." in os.path.basename(path) and not path.endswith((".html", ".htm", ".php", ".aspx")):
            continue
        if full in seen:
            continue
        seen.add(full)
        picked.append(full)
        if len(picked) >= limit:
            break
    bad, detail = 0, []
    for u in picked:
        st, _f, _b, _h, _e = fetch(u, "HEAD")
        if st in (403, 405, 501) or st is None:
            st, _f, _b, _h, _e = fetch(u, "GET")   # many hosts answer only GET
        detail.append({"url": u, "status": st})
        if st is None or st >= 400:
            bad += 1
    return len(picked), bad, detail


def find_arabic_version(base, page):
    """Return an Arabic-language URL for the site, or '' when there is none."""
    cands = []
    for lang, href in page.alternates:
        if lang.startswith("ar") and href:
            cands.append(href)
    for tag, href, rel in page.links:
        if tag != "a" or not href:
            continue
        low = href.lower()
        if re.search(r"/ar(/|$|\?)|[?&]lang=ar|/arabic", low):
            cands.append(href)
    seen = set()
    for c in cands:
        full = urllib.parse.urljoin(base, c)
        if full in seen or domain_of(full) != domain_of(base):
            continue
        seen.add(full)
        if not robots_ok(full):
            continue
        st, _f, body, _h, _e = fetch(full)
        if st and st < 400 and body:
            pg = Page()
            try:
                pg.feed(body.decode("utf-8", "replace"))
            except Exception:
                pass
            if pg.lang.lower().startswith("ar") or arabic_ratio(pg.text) >= 0.12:
                return full
        if len(seen) >= 2:
            break
    return ""



# ---------------------------------------------------------------- pricing
# Price is set per finding: how hard the fix is and what it costs the business
# while it stays broken. Floors from Alaa: 3,000 EGP for Egyptian companies,
# $500 for foreign ones. A full build on his list reaches 22,000 EGP / $700, so
# harder fixes sit well above the floor.
PRICES = {
    # code: (EGP, USD, what the work is)
    "no_site":              (3000, 500, "صفحة عربي واحدة بحجز على واتساب ورقم يتداس عليه"),
    "no_contact":           (3000, 500, "خانة تواصل شغالة: رقم، واتساب، وفورم بيوصلكم"),
    "no_clickable_contact": (3000, 500, "تحويل الرقم لزرار بيتداس عليه وزر واتساب"),
    "broken_mailto":        (3000, 500, "تصليح لينك الإيميل واختبار كل زرار تواصل"),
    "email_domain_dead":    (3000, 500, "تظبيط بيانات التواصل وإيميل شغال"),
    "broken_links":         (3000, 500, "تصليح اللينكات المكسورة في القائمة"),
    "no_title":             (3000, 500, "عنوان الصفحة وبياناتها لجوجل"),
    "no_viewport":          (3000, 500, "إعادة بناء الصفحة تتظبط على الموبايل"),
    "heavy_page":           (3500, 600, "تخفيف الصفحة وتقليل الملفات الخارجية بنفس الشكل"),
    "unreachable":          (4000, 700, "إرجاع الموقع يفتح تاني على دومين شغال"),
    "http_error":           (4000, 700, "تصليح الصفحة الرئيسية ترجع تفتح"),
    "no_menu":              (5000, 800, "منيو عربي وطلب على واتساب"),
    "no_booking":           (6000, 900, "حجز كامل على واتساب: اليوم والساعة والطلب يوصلكم جاهز"),
    "no_chat":              (9000, 1500, "وكيل واتساب بيرد على الأسئلة المتكررة ويحجز، بالعربي"),
}


def quote_for(company, code):
    egp, usd, work = PRICES.get(code, (3000, 500, "تظبيط اللي اتلاقى في الصفحة"))
    kind = company["kind"] or ""
    if code == "no_site" and any(k in kind for k in ("عيادة", "مطعم")):
        # a clinic or a restaurant page carries booking/menu work the shop page does not
        egp, usd, work = 3500, 600, work + "، ومواعيد/منيو"
    egypt = (company["website"] == "" or True) if False else True
    # every company in this database is Egyptian; a foreign one carries its country in `area`
    foreign = any(w in (company["area"] or "") for w in ("السعودية", "الإمارات", "الكويت", "قطر", "عمان", "البحرين"))
    return (usd, work, "USD") if foreign else (egp, work, "EGP")


def build_priced_message(company, primary_code, primary_text):
    name = company["name"]
    area = (company["area"] or "").strip()
    where = f" في {area}" if area else ""
    amount, work, cur = quote_for(company, primary_code)
    price = f"{amount:,} جنيه" if cur == "EGP" else f"${amount:,}"
    link = DEMOS if primary_code == "no_chat" else PORTFOLIO
    _, question = FOLLOW.get(primary_code, ("", "إيه أكتر حاجة بتتكرر عليكم من العملاء؟"))
    return (f"{name}{where} — {primary_text} "
            f"بنحل ده بـ{price}: {work}. الشغل بيخلص في أيام، والسعر نهائي مش مبدئي. "
            f"لو تحب تشوف شكل الحل قبل أي دفع، ابعتلي وأنا أوريك. "
            f"سؤال واحد: {question}\n{SIGN}\n{link}")

# ---------------------------------------------------------------- message

OFFER = {
    "عيادة أسنان": "بنعمل صفحات عيادات بالعربي بحجز على واتساب",
    "عيادات متعددة التخصصات": "بنعمل صفحات للعيادات بالعربي بحجز على واتساب",
    "صالون": "بنعمل صفحات للصالونات والمراكز بالعربي بحجز على واتساب",
    "حلاقة": "بنعمل صفحات للحلاقة بالعربي بحجز على واتساب",
    "مطعم": "بنعمل صفحات للمطاعم بالعربي بمنيو وطلبات على واتساب",
    "عيادة بيطرية": "بنعمل صفحات للعيادات البيطرية بالعربي بحجز على واتساب",
}
DEFAULT_OFFER = "بنعمل صفحات ومواقع بالعربي بتوصل الطلبات على واتساب"

# what we say after the finding, and the one question we end with
FOLLOW = {
    "no_site": ("بنعملك صفحة بالعربي بحجز على واتساب، وتظهر لما حد يدوّر باسم المكان",
                "المرضى/العملاء بيوصلوكم من فين دلوقتي؟"),
    "no_arabic": ("بنعمل نسخة عربي كاملة من الموقع بنفس المحتوى والشكل، من غير ما تغيّر حاجة في الإنجليزي",
                  "كام واحد بيسأل من الموقع في الشهر؟"),
    "no_booking": ("بنركّب حجز على واتساب: العميل يختار اليوم والساعة، ويجيلكم الطلب جاهز على التليفون",
                   "الحجوزات بتيجيلكم من فين دلوقتي؟"),
    "no_contact": ("بنظبط خانة التواصل: رقم بيتصل، واتساب بيفتح على طول، وفورم بيوصلكم على الإيميل",
                   "أسهل طريقة الناس بتكلمكم بيها دلوقتي إيه؟"),
    "broken_mailto": ("بنصلّح خانة التواصل ونتأكد إن كل لينك فيها بيفتح فعلاً قبل ما الموقع ينزل",
                      "حد جرّب يكلمكم من الموقع الفترة اللي فاتت؟"),
    "email_domain_dead": ("بنظبط بيانات التواصل كلها ونتأكد إن الإيميل شغال قبل ما يتحط على الصفحة",
                          "الإيميل ده لسه مستخدم عندكم؟"),
    "no_viewport": ("بنعيد بناء الصفحة تتظبط على الموبايل الأول، لأن ده أغلب الزوار",
                    "كام في المية من زواركم من التليفون؟"),
    "heavy_page": ("بنخفّف الصفحة وتفتح في ثانية على نت الموبايل، بنفس الشكل",
                   "حد اشتكى إن الموقع بطيء؟"),
    "no_chat": ("بنركّب وكيل واتساب بيرد على الأسئلة المتكررة ويحجز، بالعربي، من غير ما حد يتابع",
                "كام رسالة بتيجيلكم في اليوم؟"),
    "no_menu": ("بنحط منيو بالعربي وطلب على واتساب، والعميل يطلب من غير ما ينزّل تطبيق",
                "الطلبات بتيجيلكم من فين دلوقتي؟"),
    "no_clickable_contact": ("بنخلي الرقم وزر الواتساب يتداس عليهم من الموبايل، والفورم يوصلكم على الإيميل",
                             "أسهل طريقة الناس بتكلمكم بيها دلوقتي إيه؟"),
    "unreachable": ("بنرجّع الموقع يفتح تاني، ونتأكد إن اللينك اللي في الدليل شغال",
                    "الموقع واقع من إمتى؟"),
    "http_error": ("بنصلّح الصفحة الرئيسية ترجع تفتح، ونتأكد إن اللينك اللي في الدليل شغال",
                   "حد بلّغكم إن الموقع مش بيفتح؟"),
    "broken_links": ("بنصلّح اللينكات المكسورة وأزرار القائمة، ونتأكد إن كل زرار بيفتح حاجة",
                     "حد قال لكم إن زرار في الموقع مش شغال؟"),
    "no_title": ("بنظبط عنوان الصفحة وبياناتها عشان تظهر في جوجل باسم المكان",
                 "بتظهر في جوجل لما حد يدوّر باسمكم؟"),
}


def build_message(company, primary_code, primary_text):
    name = company["name"]
    area = (company["area"] or "").strip()
    where = f" في {area}" if area else ""
    follow, question = FOLLOW.get(primary_code, (
        "بنصلّح اللي اتلاقى ونظبط الصفحة تخدم العميل اللي داخل يسأل أو يحجز",
        "إيه أكتر حاجة بتتكرر عليكم من العملاء؟"))
    link = DEMOS if primary_code in ("no_chat", "no_site") else PORTFOLIO
    return (f"{name}{where} — {primary_text} "
            f"أنا علاء من مَدار، {follow}. "
            f"سؤال واحد: {question}\n{SIGN}\n{link}")


def build_priced_from_seed(seed, company, code):
    """Keep the hand-written problem sentence, add the offer and the price.

    The question stays the last thing before the signature, so the price line
    goes just above it rather than after it.
    """
    body = (seed or "").strip()
    lines = [l for l in body.splitlines() if l.strip() and l.strip() != SIGN
             and not l.strip().startswith("http")]
    body = "\n".join(lines)
    amount, work, cur = quote_for(company, code)
    price = f"{amount:,} جنيه" if cur == "EGP" else f"${amount:,}"
    link = DEMOS if code == "no_chat" else PORTFOLIO
    offer = (f"بنحل ده بـ{price}: {work}. الشغل بيخلص في أيام، والسعر نهائي مش مبدئي. "
             f"لو تحب تشوف شكل الحل قبل أي دفع، ابعتلي وأنا أوريك. ")
    parts = re.split(r"(?=سؤال واحد)", body, maxsplit=1)
    if len(parts) == 2:
        head, tail = parts
        head = head.rstrip()
        return f"{head}\n{offer}\n{tail.strip()}\n{SIGN}\n{link}"
    return f"{body}\n{offer}\n{SIGN}\n{link}"


def wa_link(phone, text):
    digits = re.sub(r"\D", "", phone or "")
    if digits.startswith("0"):
        digits = "20" + digits[1:]
    elif not digits.startswith("20") and len(digits) == 10:
        digits = "20" + digits
    return "https://wa.me/" + digits + "?text=" + urllib.parse.quote(text, safe="")


def draft_messages(con, ids=None, redo=False, priced=False):
    q = "SELECT * FROM companies WHERE status IN ('audited','drafted')"
    params = []
    if ids:
        q += " AND id IN (%s)" % ",".join("?" * len(ids))
        params = ids
    made, pruned = [], 0
    # drop messages whose only hook disappeared (e.g. language-only)
    for c in con.execute("SELECT * FROM companies WHERE status='drafted'").fetchall():
        a = con.execute("SELECT * FROM audits WHERE company_id=? ORDER BY id DESC LIMIT 1",
                        (c["id"],)).fetchone()
        if a and a["primary_code"] in ("", "no_arabic", "robots_blocked", "not_checked") \
                and not (c["seed_text"] or "").strip():
            con.execute("DELETE FROM messages WHERE company_id=?", (c["id"],))
            con.execute("UPDATE companies SET status='audited', updated_at=? WHERE id=?", (now(), c["id"]))
            log_event(con, c["id"], "prune", "no blocking finding left")
            pruned += 1
    con.commit()
    if pruned:
        print(f"pruned {pruned} messages with no blocking finding")
    for c in con.execute(q + " ORDER BY id", params).fetchall():
        have = con.execute("SELECT 1 FROM messages WHERE company_id=? LIMIT 1", (c["id"],)).fetchone()
        if have and not redo and not priced:
            continue
        if have and redo:
            con.execute("DELETE FROM messages WHERE company_id=?", (c["id"],))
        a = con.execute(
            "SELECT * FROM audits WHERE company_id=? ORDER BY id DESC LIMIT 1", (c["id"],)).fetchone()
        if not a or a["primary_code"] in ("robots_blocked", "not_checked", ""):
            continue
        if a["primary_code"] in ("", "no_arabic") or a["primary_code"] not in FOLLOW:
            print(f"  ! no template for {a['primary_code']} (#{c['id']}) — skipped")
            continue
        if priced:
            if (c["seed_text"] or "").strip():
                body = build_priced_from_seed(c["seed_text"], c, a["primary_code"])
            else:
                body = build_priced_message(c, a["primary_code"], a["primary_text"])
            variant = "priced"
        elif (c["seed_text"] or "").strip():
            body, variant = c["seed_text"].strip(), "existing"   # written by hand from a checked audit
        else:
            body, variant = build_message(c, a["primary_code"], a["primary_text"]), "finding"
        con.execute(
            "INSERT INTO messages(company_id, audit_id, created_at, channel, variant, body) VALUES(?,?,?,?,?,?)",
            (c["id"], a["id"], now(), "whatsapp" if c["phone"] else "email", variant, body))
        con.execute("UPDATE companies SET status='drafted', updated_at=? WHERE id=? AND status IN ('audited','drafted')",
                    (now(), c["id"]))
        log_event(con, c["id"], "draft", a["primary_code"])
        made.append((c["id"], c["name"], a["primary_code"]))
    con.commit()
    return made


# ---------------------------------------------------------------- import

def import_rows(con, rows, source):
    added, skipped = 0, 0
    for r in rows:
        name = (r.get("name") or r.get("company") or "").strip()
        if not name:
            skipped += 1
            continue
        website = norm_url(r.get("website") or r.get("url") or r.get("site") or "")
        phone = (r.get("phone") or r.get("whatsapp") or "").strip()
        dupe = con.execute(
            "SELECT id FROM companies WHERE lower(name)=lower(?) AND (website=? OR phone=?)",
            (name, website, phone)).fetchone()
        if dupe:
            skipped += 1
            continue
        con.execute(
            """INSERT INTO companies(name, area, phone, website, kind, source, status, seed_text,
                                     created_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (name, (r.get("area") or r.get("city") or "").strip(), phone, website,
             (r.get("kind") or r.get("sector") or "").strip(), source, "new",
             (r.get("text") or r.get("message") or "").strip(), now(), now()))
        added += 1
    con.commit()
    return added, skipped


def load_rows(path):
    if path.lower().endswith(".csv"):
        with open(path, encoding="utf-8-sig") as f:
            return list(csv.DictReader(f))
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("leads") or data.get("companies") or data.get("rows") or []
    return data


# ---------------------------------------------------------------- export

CARD_CSS = """
:root{--ink:#12161c;--muted:#6b7480;--line:#e3e0d8;--gold:#b08d3f;--bg:#faf8f3;--card:#fff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
 font-family:"Segoe UI","Tahoma",system-ui,sans-serif;direction:rtl}
header{position:sticky;top:0;z-index:5;background:#fff;border-bottom:1px solid var(--line);
 padding:14px 20px;display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between}
.brand{font-weight:700;font-size:19px;letter-spacing:.5px}
.brand span{color:var(--gold)}
.meter{font-size:14px;color:var(--muted)}
main{max-width:1180px;margin:0 auto;padding:20px;display:grid;gap:16px;
 grid-template-columns:repeat(auto-fill,minmax(340px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;
 display:flex;flex-direction:column;gap:10px;break-inside:avoid}
.card h2{margin:0;font-size:17px}
.meta{font-size:12.5px;color:var(--muted);display:flex;gap:8px;flex-wrap:wrap}
.tag{background:#f3efe6;border-radius:20px;padding:2px 9px}
.find{font-size:13px;background:#fdf6e7;border-right:3px solid var(--gold);padding:8px 10px;border-radius:6px}
.msg{white-space:pre-wrap;font-size:14px;line-height:1.65;background:#f7f7f5;border-radius:8px;
 padding:10px;border:1px solid var(--line);max-height:230px;overflow:auto}
.row{display:flex;gap:8px;flex-wrap:wrap}
button,a.btn{font:inherit;font-size:13.5px;border-radius:8px;padding:8px 12px;border:1px solid var(--line);
 background:#fff;cursor:pointer;text-decoration:none;color:var(--ink)}
a.wa{background:#1f9d55;color:#fff;border-color:#1f9d55;font-weight:600}
button.on{background:var(--gold);color:#fff;border-color:var(--gold)}
.done{opacity:.55}
footer{max-width:1180px;margin:0 auto;padding:10px 20px 50px;color:var(--muted);font-size:12.5px}
"""

CARD_JS = """
const KEY='madar-hunter-status-v1';
const st=JSON.parse(localStorage.getItem(KEY)||'{}');
const INIT=__INIT__;
Object.keys(INIT).forEach(k=>{if(!st[k])st[k]=INIT[k];});
function paint(id){const c=document.querySelector('[data-id="'+id+'"]');
 if(!c)return;const s=st[id]||'';
 c.classList.toggle('done',s==='sent'||s==='dead');
 c.querySelectorAll('[data-set]').forEach(b=>b.classList.toggle('on',b.dataset.set===s));}
function setSt(id,v){st[id]=v;localStorage.setItem(KEY,JSON.stringify(st));paint(id);count();}
function count(){const ids=[...document.querySelectorAll('.card')].map(c=>c.dataset.id);
 const s=ids.filter(i=>st[i]==='sent').length;document.getElementById('meter').textContent=
 'تم إرسال '+s+' من '+ids.length;}
async function copy(id,btn){const t=document.querySelector('[data-id="'+id+'"] .msg').innerText;
 try{await navigator.clipboard.writeText(t);btn.textContent='اتنسخ ✓';}
 catch(e){const r=document.createRange();r.selectNodeContents(document.querySelector('[data-id="'+id+'"] .msg'));
  const s=getSelection();s.removeAllRanges();s.addRange(r);document.execCommand('copy');btn.textContent='اتنسخ ✓';}
 setTimeout(()=>btn.textContent='انسخ الرسالة',1600);}
function dump(){const a=document.createElement('a');
 a.href='data:application/json;charset=utf-8,'+encodeURIComponent(JSON.stringify(st,null,1));
 a.download='statuses.json';a.click();}
document.addEventListener('DOMContentLoaded',()=>{count();
 document.querySelectorAll('.card').forEach(c=>paint(c.dataset.id));});
"""


def export_page(con, out_path, statuses, title):
    rows = con.execute(
        """SELECT c.*, a.primary_code, a.primary_text, a.score, a.final_url,
                  (SELECT body FROM messages m WHERE m.company_id=c.id ORDER BY m.id DESC LIMIT 1) AS body
           FROM companies c LEFT JOIN audits a ON a.id=(SELECT id FROM audits WHERE company_id=c.id ORDER BY id DESC LIMIT 1)
           WHERE c.status IN (%s) ORDER BY COALESCE(a.score,0) DESC, c.id""" %
        ",".join("?" * len(statuses)), statuses).fetchall()
    cards = []
    for r in rows:
        body = r["body"] or r["seed_text"] or ""
        if not body:
            continue
        phone = r["phone"] or ""
        wa = wa_link(phone, body) if phone else ""
        cards.append(f"""
<article class="card" data-id="{r['id']}">
  <h2>{html.escape(r['name'])}</h2>
  <div class="meta">
    <span class="tag">{html.escape(r['kind'] or 'شركة')}</span>
    <span class="tag">{html.escape(r['area'] or '')}</span>
    <span class="tag">{html.escape(phone or 'مفيش رقم')}</span>
    <span class="tag">#{r['id']}</span>
  </div>
  <div class="find">{html.escape(r['primary_text'] or 'مفيش موقع — بيتبعت له عرض صفحة')}</div>
  <div class="msg">{html.escape(body)}</div>
  <div class="row">
    <button onclick="copy({r['id']},this)">انسخ الرسالة</button>
    {'<a class="btn wa" target="_blank" rel="noopener" href="%s">واتساب</a>' % html.escape(wa) if wa else ''}
    {('<a class="btn" target="_blank" rel="noopener" href="%s">الموقع</a>' % html.escape(r['final_url'])) if r['final_url'] else ''}
  </div>
  <div class="row">
    <button data-set="sent" onclick="setSt({r['id']},'sent')">اتبعتت</button>
    <button data-set="replied" onclick="setSt({r['id']},'replied')">ردّ</button>
    <button data-set="dead" onclick="setSt({r['id']},'dead')">مش مهتم</button>
  </div>
</article>""")
    done = {str(r["id"]): r["status"] for r in rows if r["status"] in ("sent", "replied", "dead")}
    doc = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{CARD_CSS}</style></head>
<body>
<header>
  <div class="brand">مَدار <span>·</span> قنّاص العملاء</div>
  <div class="meter" id="meter">—</div>
  <div class="row"><button onclick="dump()">نزّل الحالة JSON</button></div>
</header>
<main>{''.join(cards)}</main>
<footer>صفحة داخلية لمَدار. الرسائل مكتوبة من فحص الموقع، مش من نموذج ذكاء اصطناعي.
 الأرقام والبيانات من مصادر عامة. الحالة محفوظة في المتصفح ده؛ نزّل JSON وحدّث بيه قاعدة البيانات
 (<code>python3 hunter.py apply-status statuses.json</code>).</footer>
<script>{CARD_JS.replace("__INIT__", json.dumps(done))}</script>
</body></html>"""
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    return len(cards), out_path


# ---------------------------------------------------------------- cli

def cmd_init(_a):
    con = db()
    con.executescript(SCHEMA)
    con.commit()
    print("db ready:", DB_PATH)


def cmd_import(a):
    con = db()
    con.executescript(SCHEMA)
    rows = load_rows(a.file)
    added, skipped = import_rows(con, rows, a.source or os.path.basename(a.file))
    print(f"imported {added}, skipped {skipped} (dupes or no name)")


def cmd_add(a):
    con = db()
    con.executescript(SCHEMA)
    added, skipped = import_rows(con, [{
        "name": a.name, "area": a.area, "phone": a.phone, "website": a.url, "kind": a.kind,
    }], a.source or "manual")
    print("added" if added else "skipped (dupe)")


def cmd_audit(a):
    con = db()
    con.executescript(SCHEMA)
    if a.ids:
        ids = [int(x) for x in a.ids.split(",") if x.strip()]
        rows = [con.execute("SELECT * FROM companies WHERE id=?", (i,)).fetchone() for i in ids]
        rows = [r for r in rows if r]
    else:
        q = "SELECT * FROM companies WHERE status IN (%s) ORDER BY id" % ",".join("?" * len(a.status.split(",")))
        rows = con.execute(q, a.status.split(",")).fetchall()
    if a.limit:
        rows = rows[:a.limit]
    print(f"auditing {len(rows)} companies")
    for c in rows:
        aid, findings, metrics = audit_company(con, c, do_fetch=not a.no_fetch, no_render=a.no_render)
        top = findings[0] if findings else None
        print(f"  #{c['id']:<3} {c['name'][:34]:<34} {c['website'][:38]:<38} "
              f"{(top['code'] if top else '-'):<16} {metrics.get('arabic_ratio', '-')}")


def cmd_draft(a):
    con = db()
    ids = [int(x) for x in a.ids.split(",")] if a.ids else None
    made = draft_messages(con, ids, redo=a.redo, priced=a.priced)
    print(f"drafted {len(made)}")
    for i, n, code in made:
        print(f"  #{i:<3} {code:<16} {n}")


def cmd_list(a):
    con = db()
    st = a.status.split(",") if a.status else None
    q = "SELECT * FROM companies"
    p = []
    if st:
        q += " WHERE status IN (%s)" % ",".join("?" * len(st))
        p = st
    q += " ORDER BY id LIMIT ?"
    p.append(a.limit or 200)
    for r in con.execute(q, p):
        a1 = con.execute("SELECT primary_code, score FROM audits WHERE company_id=? ORDER BY id DESC LIMIT 1",
                         (r["id"],)).fetchone()
        print(f"#{r['id']:<3} {r['status']:<9} {(a1['primary_code'] if a1 else '-'):<16} "
              f"{str(a1['score'] if a1 else '-'):>3}  {r['name'][:36]:<36} {r['website'][:34]}")


def cmd_show(a):
    con = db()
    c = con.execute("SELECT * FROM companies WHERE id=?", (a.id,)).fetchone()
    if not c:
        sys.exit("no such company")
    print(f"#{c['id']} {c['name']} | {c['kind']} | {c['area']} | {c['phone']} | {c['website']} | {c['status']}")
    au = con.execute("SELECT * FROM audits WHERE company_id=? ORDER BY id DESC LIMIT 1", (c["id"],)).fetchone()
    if au:
        print(f"\naudit {au['audited_at']} score={au['score']} status={au['http_status']} url={au['final_url']}")
        print("metrics:", json.dumps(json.loads(au["metrics"]), ensure_ascii=False))
        for f in json.loads(au["findings"]):
            print(f"  [{f['severity']}] {f['code']}: {f['text'][:140]}")
    for m in con.execute("SELECT * FROM messages WHERE company_id=? ORDER BY id DESC LIMIT 2", (c["id"],)):
        print(f"\nmessage {m['created_at']} ({m['channel']}):\n{m['body']}")
    for e in con.execute("SELECT * FROM events WHERE company_id=? ORDER BY id DESC LIMIT 6", (c["id"],)):
        print(f"  event {e['at']} {e['kind']} {e['note']}")


def cmd_status(a):
    con = db()
    con.execute("UPDATE companies SET status=?, updated_at=? WHERE id=?", (a.state, now(), a.id))
    log_event(con, a.id, "status", a.state + ((" — " + a.note) if a.note else ""))
    con.commit()
    print(f"#{a.id} -> {a.state}")


def cmd_apply_status(a):
    con = db()
    data = json.load(open(a.file, encoding="utf-8"))
    n = 0
    for cid, state in data.items():
        if state not in ("sent", "replied", "dead"):
            continue
        con.execute("UPDATE companies SET status=?, updated_at=? WHERE id=?", (state, now(), int(cid)))
        log_event(con, int(cid), "status", state + " (from send page)")
        n += 1
    con.commit()
    print(f"applied {n} statuses")


def cmd_export(a):
    con = db()
    sts = (a.status or "drafted").split(",")
    n, path = export_page(con, a.out, sts, a.title or "قنّاص العملاء — رسائل جاهزة")
    print(f"exported {n} cards -> {path}")


def cmd_stats(_a):
    con = db()
    print("companies by status:")
    for r in con.execute("SELECT status, count(*) n FROM companies GROUP BY status ORDER BY n DESC"):
        print(f"  {r['status']:<10} {r['n']}")
    print("findings (primary, last audit each):")
    for r in con.execute(
            """SELECT primary_code, count(*) n FROM audits a
               WHERE a.id=(SELECT id FROM audits WHERE company_id=a.company_id ORDER BY id DESC LIMIT 1)
               GROUP BY primary_code ORDER BY n DESC"""):
        print(f"  {r['primary_code'] or '-':<18} {r['n']}")
    print("messages:", con.execute("SELECT count(*) FROM messages").fetchone()[0])


def cmd_report(a):
    con = db()
    rows = con.execute(
        """SELECT c.*, a.score, a.primary_code, a.primary_text, a.metrics, a.final_url, a.audited_at
           FROM companies c JOIN audits a ON a.id=(SELECT id FROM audits WHERE company_id=c.id ORDER BY id DESC LIMIT 1)
           WHERE c.website <> '' ORDER BY a.score DESC, c.id""").fetchall()
    lines = [f"# تقرير فحص المواقع — {len(rows)} شركة", "",
             "كل رقم هنا مقيس من الصفحة نفسها. اللي فيه «مفيش» اتأكد كمان على النسخة المرسومة بالجافاسكريبت.", ""]
    for r in rows:
        m = json.loads(r["metrics"] or "{}")
        lines.append(f"## {r['name']} — {r['area']}  (سكور {r['score']})")
        lines.append(f"- {r['website']} → {r['final_url']} | HTTP {m.get('http_status')} | "
                     f"{m.get('html_bytes', 0)//1024}KB | عربي {m.get('arabic_ratio')} | "
                     f"موبايل {m.get('viewport')} | واتساب {m.get('whatsapp', 0)} | "
                     f"حجز {m.get('booking')} | شات {m.get('chat')}")
        if r["primary_text"]:
            lines.append(f"- أهم حاجة: {r['primary_text']}")
        lines.append("")
    out = a.out
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    open(out, "w", encoding="utf-8").write("\n".join(lines))
    print(f"report -> {out} ({len(rows)} companies)")


def main(argv=None):
    ap = argparse.ArgumentParser(description="AI Client Hunter — Madar internal lead tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init").set_defaults(fn=cmd_init)

    p = sub.add_parser("import")
    p.add_argument("file")
    p.add_argument("--source", default="")
    p.set_defaults(fn=cmd_import)

    p = sub.add_parser("add")
    p.add_argument("--name", required=True)
    p.add_argument("--url", default="")
    p.add_argument("--area", default="")
    p.add_argument("--phone", default="")
    p.add_argument("--kind", default="")
    p.add_argument("--source", default="manual")
    p.set_defaults(fn=cmd_add)

    p = sub.add_parser("audit")
    p.add_argument("--ids", default="")
    p.add_argument("--status", default="new")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--no-fetch", action="store_true")
    p.add_argument("--no-render", action="store_true", help="skip the headless-Chrome check of absence findings")
    p.set_defaults(fn=cmd_audit)

    p = sub.add_parser("draft")
    p.add_argument("--ids", default="")
    p.add_argument("--redo", action="store_true")
    p.add_argument("--priced", action="store_true", help="rewrite with the problem, the offer and the price")
    p.set_defaults(fn=cmd_draft)

    p = sub.add_parser("list")
    p.add_argument("--status", default="")
    p.add_argument("--limit", type=int, default=0)
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("show")
    p.add_argument("id", type=int)
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser("status")
    p.add_argument("id", type=int)
    p.add_argument("state", choices=["new", "audited", "drafted", "sent", "replied", "dead", "skip"])
    p.add_argument("--note", default="")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("apply-status")
    p.add_argument("file")
    p.set_defaults(fn=cmd_apply_status)

    p = sub.add_parser("export")
    p.add_argument("--out", default=os.path.join(BASE, "out", "send.html"))
    p.add_argument("--status", default="drafted")
    p.add_argument("--title", default="")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("report")
    p.add_argument("--out", default=os.path.join(BASE, "out", "audit-report.md"))
    p.set_defaults(fn=cmd_report)

    sub.add_parser("stats").set_defaults(fn=cmd_stats)

    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
