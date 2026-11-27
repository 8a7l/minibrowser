#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MiniBrowser — текстовий браузер з налаштуваннями й безпечною обробкою TLS.
Тільки стандартна бібліотека Python. Жодних зовнішніх залежностей.
"""
import sys
import os
import json
import gzip
import zlib
import ssl
import urllib.request
import urllib.parse
import urllib.error
from html.parser import HTMLParser

CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".minibrowser.json")

DEFAULTS = {
    "pagination": False,
    "page_size": 40,
    "pure": False,
    "inline_links": False,
    "show_links": True,
    "strip_chrome": True,
    "blank_between_blocks": True,
    "max_links": 200,
    "allow_insecure": False,   # НЕ рекомендується; вмикати лише свідомо
}
BOOL_KEYS = {"pagination", "pure", "inline_links", "show_links",
             "strip_chrome", "blank_between_blocks", "allow_insecure"}
INT_KEYS = {"page_size", "max_links"}


# ---------- налаштування ----------

def load_settings():
    s = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k in DEFAULTS:
            if k in data:
                if k in BOOL_KEYS:
                    s[k] = bool(data[k])
                elif k in INT_KEYS:
                    s[k] = int(data[k])
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[config] {e}", file=sys.stderr)
    return s


def save_settings(s):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(s, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[config] не вдалось зберегти: {e}", file=sys.stderr)


def parse_bool(v):
    return v.strip().lower() in ("1", "true", "on", "yes", "y", "так", "вкл", "увімк")


def apply_setting(s, key, value_str):
    if key not in DEFAULTS:
        return f"Невідоме налаштування: {key}. Доступні: {', '.join(DEFAULTS)}"
    if key in BOOL_KEYS:
        s[key] = parse_bool(value_str)
        if key == "allow_insecure" and s[key]:
            print("(!) allow_insecure = on — сертифікати НЕ перевіряються. Це небезпечно.")
        return f"{key} = {s[key]}"
    if key in INT_KEYS:
        try:
            n = int(value_str)
            if n < 1:
                return f"{key} має бути >= 1"
            s[key] = n
            return f"{key} = {s[key]}"
        except ValueError:
            return f"{key} має бути числом"
    return f"{key} = {s[key]}"


def print_settings(s):
    print("\nНалаштування:")
    for k in DEFAULTS:
        print(f"  {k:22} = {s[k]}")
    print(f"\nФайл: {CONFIG_PATH}")
    print("Змінити: :set ключ значення   (напр. :set pagination on)")


# ---------- мережа + TLS ----------

HEADERS = {
    "User-Agent": "Mozilla/5.0 (MiniBrowser/1.0; text)",
    "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "uk,en;q=0.8",
}


def make_ssl_context(verify):
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(url, verify=True):
    req = urllib.request.Request(url, headers=HEADERS)
    ctx = make_ssl_context(verify)
    with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
        raw = resp.read()
        final_url = resp.geturl()
        headers = resp.headers
        enc = (headers.get("Content-Encoding") or "").lower()
        if "gzip" in enc:
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
        elif "deflate" in enc:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                try:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                except zlib.error:
                    pass
        ctype = headers.get("Content-Type") or "text/html"
        charset = "utf-8"
        lower = ctype.lower()
        if "charset=" in lower:
            charset = ctype.split("charset=", 1)[1].split(";", 1)[0].strip().strip('"\'')
        try:
            text = raw.decode(charset, errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")
    return final_url, text, ctype


def cert_error_kind(message):
    """Повертає (код, людське пояснення) для помилки сертифіката."""
    m = (message or "").lower()
    if "expired" in m:
        return "expired", "термін дії сертифіката минув"
    if "not yet valid" in m:
        return "notyet", "сертифікат ще не набув чинності (перевірте годинник)"
    if "hostname mismatch" in m or "doesn't match" in m or "hostname" in m:
        return "hostname", "сертифікат виданий на інше ім'я (не той домен)"
    if "self-signed" in m or "self signed" in m:
        return "selfsigned", "самопідписаний сертифікат (не виданий відомим CA)"
    if "unable to get local issuer" in m or "unable to verify" in m \
            or "unable to get issuer" in m or "unknown ca" in m:
        return "chain", "невідомий або неповний ланцюжок сертифікатів"
    if "revoked" in m:
        return "revoked", "сертифікат відкликано"
    return "other", "перевірка сертифіката не пройшла"


def confirm_insecure(url, kind, human, detail, settings):
    """Повертає True, якщо користувач дозволив продовжити без перевірки."""
    print()
    print("[TLS] Сертифікат не пройшов перевірку.")
    print(f"      домен:  {urllib.parse.urlparse(url).netloc}")
    print(f"      причина: {human}")
    print(f"      деталі:  {detail}")
    if settings["allow_insecure"]:
        print("      (allow_insecure = on — продовжую без питання)")
        return True
    try:
        ans = input("Продовжити без перевірки сертифіката? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return ans in ("y", "yes", "так", "т", "д")


# ---------- парсер ----------

SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}
CHROME_TAGS = {"nav", "footer", "aside", "form", "button", "iframe", "header"}
BLOCK_TAGS = {
    "p", "div", "li", "tr", "hr", "h1", "h2", "h3", "h4", "h5", "h6",
    "section", "article", "ul", "ol", "table", "blockquote", "pre",
}


class MiniParser(HTMLParser):
    def __init__(self, base_url, settings):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.settings = settings
        self.skip_tags = set(SKIP_TAGS)
        if settings["strip_chrome"]:
            self.skip_tags |= CHROME_TAGS
        self._skip_depth = 0
        self._blocks = []
        self._cur = []
        self._links = []
        self._in_title = False
        self._title_parts = []
        self._cur_href = None
        self._cur_label = []

    def _flush_block(self):
        raw = "".join(self._cur)
        lines = [" ".join(line.split()) for line in raw.split("\n")]
        text = "\n".join(line for line in lines if line)
        if text:
            self._blocks.append(text)
        self._cur = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if t in self.skip_tags:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t == "title":
            self._in_title = True
        elif t == "a":
            href = dict(attrs).get("href")
            if href:
                self._cur_href = href
                self._cur_label = []
        elif t == "br":
            self._cur.append("\n")
        elif t in BLOCK_TAGS:
            self._flush_block()
        elif t in ("td", "th"):
            self._cur.append(" | ")

    def handle_startendtag(self, tag, attrs):
        if not self._skip_depth and tag.lower() == "br":
            self._cur.append("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in self.skip_tags:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t == "title":
            self._in_title = False
        elif t == "a" and self._cur_href is not None:
            label = " ".join("".join(self._cur_label).split()) or self._cur_href
            abs_url = urllib.parse.urljoin(self.base_url, self._cur_href)
            if abs_url.startswith(("http://", "https://")):
                self._links.append((label, abs_url))
                if self.settings["inline_links"] and not self.settings["pure"]:
                    self._cur.append(f"{label}[{len(self._links)}]")
                else:
                    self._cur.append(label)
            else:
                self._cur.append(label)
            self._cur_href = None
            self._cur_label = []
        elif t in BLOCK_TAGS:
            self._flush_block()

    def handle_data(self, data):
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._skip_depth:
            return
        if self._cur_href is not None:
            self._cur_label.append(data)
        else:
            self._cur.append(data)

    @property
    def title(self):
        return " ".join("".join(self._title_parts).split())

    def get_text(self):
        self._flush_block()
        sep = "\n\n" if self.settings["blank_between_blocks"] else "\n"
        return sep.join(self._blocks)

    def get_links(self):
        return list(self._links)


# ---------- вивід ----------

def page_output(text, settings):
    if not settings["pagination"]:
        print(text)
        return
    lines = text.split("\n")
    size = max(1, settings["page_size"])
    i, total = 0, len(lines)
    while i < total:
        print("\n".join(lines[i:i + size]))
        i += size
        if i >= total:
            break
        try:
            ans = input(f"-- {i}/{total} -- Enter далі, q стоп > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if ans in ("q", "quit"):
            break


history = []


def render(url, settings):
    try:
        final_url, body, ctype = fetch(url, verify=True)
    except urllib.error.HTTPError as e:
        print(f"[HTTP {e.code}] {e.reason} — {url}")
        return
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            kind, human = cert_error_kind(getattr(reason, "verify_message", str(reason)))
            if not confirm_insecure(url, kind, human, reason.verify_message, settings):
                return
            try:
                final_url, body, ctype = fetch(url, verify=False)
            except urllib.error.URLError as e2:
                print(f"[мережа] {e2.reason}")
                return
            except Exception as e2:
                print(f"[помилка] {type(e2).__name__}: {e2}")
                return
        elif isinstance(reason, ssl.SSLError):
            print(f"[TLS] {reason}")
            return
        else:
            print(f"[мережа] {reason} — {url}")
            return
    except Exception as e:
        print(f"[помилка] {type(e).__name__}: {e}")
        return

    links = []
    title = final_url
    if "html" in ctype.lower() or "xml" in ctype.lower():
        parser = MiniParser(final_url, settings)
        try:
            parser.feed(body)
            parser.close()
        except Exception as e:
            print(f"[парсер] {type(e).__name__}: {e}")
            return
        links = parser.get_links()[: settings["max_links"]]
        title = parser.title or final_url
        body_text = parser.get_text()
    else:
        body_text = body

    if settings["pure"]:
        output = f"{title}\n\n{body_text}"
    else:
        parts = [title, final_url, "", body_text]
        if links and settings["show_links"]:
            parts += ["", "─" * 60, "Посилання:"]
            for i, (label, u) in enumerate(links, 1):
                parts.append(f"[{i:>3}] {label[:60]}  →  {u}")
        output = "\n".join(parts)

    page_output(output, settings)
    history.append((final_url, links))


# ---------- CLI ----------

def print_help():
    print("""MiniBrowser — текстовий браузер.

Використання:
    python minibrowser.py [URL] [опції]

Опції:
    --pure              тільки текст, без посилань
    --pagination        увімкнути посторінковий вивід
    --no-pagination     вимкнути посторінковий вивід
    --page-size N       рядків на сторінку (типово 40)
    -h, --help          ця довідка

У сесії:
    <номер>             перейти за посиланням
    b                   назад
    u                   новий URL
    :s                  показати налаштування
    :set ключ значення  змінити налаштування (зберігається у файл)
    :reset              скинути налаштування
    q                   вихід

TLS:
    За замовчуванням сертифікат перевіряється. Якщо він прострочений,
    самопідписаний або виданий на інший домен — буде показано причину
    й запитано підтвердження. Продовжити без перевірки можна лише
    явною відповіддю "y" (або :set allow_insecure on — не рекомендується).
""")


def main():
    settings = load_settings()
    args = sys.argv[1:]
    start_url = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--pure":
            settings["pure"] = True
        elif a == "--pagination":
            settings["pagination"] = True
        elif a == "--no-pagination":
            settings["pagination"] = False
        elif a == "--page-size" and i + 1 < len(args):
            try:
                settings["page_size"] = int(args[i + 1]); i += 1
            except ValueError:
                pass
        elif a in ("-h", "--help"):
            print_help(); return
        elif start_url is None:
            start_url = a
        else:
            print(f"ігнорую зайвий аргумент: {a}", file=sys.stderr)
        i += 1

    if start_url is None:
        try:
            start_url = input("URL: ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); return
    if not start_url:
        return
    if not start_url.startswith(("http://", "https://")):
        start_url = "https://" + start_url

    render(start_url, settings)

    while True:
        try:
            cmd = input("\n[№] | b назад | u URL | :s налаштування | q вихід > ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if not cmd:
            continue
        low = cmd.lower()
        if low in ("q", "quit", "exit"):
            break
        if low in ("b", "back"):
            if len(history) < 2:
                print("Немає куди назад."); continue
            history.pop()
            prev, _ = history.pop()
            render(prev, settings); continue
        if low == "u":
            new = input("URL: ").strip()
            if not new:
                continue
            if not new.startswith(("http://", "https://")):
                new = "https://" + new
            render(new, settings); continue
        if low in (":s", ":settings", ":config"):
            print_settings(settings); continue
        if low == ":reset":
            for k, v in DEFAULTS.items():
                settings[k] = v
            save_settings(settings)
            print("Налаштування скинуто до типових."); continue
        if low.startswith(":set "):
            rest = cmd[5:].strip()
            parts = rest.split(None, 1)
            if len(parts) != 2:
                print("Використання: :set ключ значення")
                continue
            msg = apply_setting(settings, parts[0], parts[1])
            print(msg)
            ok = "=" in msg and "Невідоме" not in msg and "має бути" not in msg
            if ok:
                save_settings(settings)
            continue
        if cmd.isdigit() and history:
            idx = int(cmd) - 1
            _, links = history[-1]
            if 0 <= idx < len(links):
                render(links[idx][1], settings)
            else:
                print("Немає такого номера.")
            continue
        print("Невідома команда. :s — показати налаштування.")


if __name__ == "__main__":
    main()