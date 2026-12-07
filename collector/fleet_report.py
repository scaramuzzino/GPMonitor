"""Export del report di Analisi AI della flotta in Markdown e PDF.

Solo stdlib: il PDF e' generato a mano (PDF 1.4, font base Helvetica, WinAnsi), quindi
niente dipendenze pip ne' binari esterni. Input = dict restituito da app.ai_report():
{id, ts, day, trigger, status, model, duration_ms, result:{coordinator, agents, errors}, kpis:{fleet, hosts}}.
"""
import unicodedata
import zlib
from datetime import datetime

AGENTS = [("stability", "Stabilità"), ("updates", "Aggiornamenti & automatismi"),
          ("security", "Sicurezza"), ("capacity", "Capacità & resa")]
STATUS_RGB = {"ok": (0.18, 0.49, 0.20), "attenzione": (0.93, 0.42, 0.01), "critico": (0.78, 0.16, 0.16)}
PRIO_RGB = {"alta": (0.78, 0.16, 0.16), "media": (0.93, 0.42, 0.01), "bassa": (0.38, 0.49, 0.55)}
GREY = (0.38, 0.45, 0.50)
INK = (0.11, 0.14, 0.19)


# ---------------------------------------------------------------- formattazione comune
def _n(v, dec=1, suf=""):
    if v is None or v == "":
        return "—"
    if isinstance(v, bool):
        return "sì" if v else "no"
    if isinstance(v, (int, float)):
        s = ("%." + str(dec) + "f") % v if dec else "%d" % round(v)
        return s.replace(".", ",") + suf
    return str(v) + suf


TZ = None   # impostato dal collector (MON_TZ)


def _ts(ts):
    try:
        return datetime.fromtimestamp(int(ts), TZ).strftime("%d/%m/%Y %H:%M")
    except Exception:
        return "—"


def _source(rep):
    if rep.get("status") == "ai":
        return "agenti AI" + (" (%s)" % rep["model"] if rep.get("model") else "")
    return "regole deterministiche (LLM non configurato o non raggiungibile)"


def _fleet_rows(f):
    eff = f.get("efficiency") or {}
    return [
        ("Indice di salute", _n(f.get("health"), 0, "/100")),
        ("Server (online)", "%s (%s)" % (_n(f.get("hosts"), 0), _n(f.get("online"), 0))),
        ("Disponibilità 7 / 30 gg", "%s / %s" % (_n(f.get("availability_7d"), 2, "%"), _n(f.get("availability_30d"), 2, "%"))),
        ("Interruzioni 30 gg", _n(f.get("outages_30d"), 0)),
        ("Riavvii 30 gg", _n(f.get("reboots_30d"), 0)),
        ("Pacchetti da aggiornare", _n(f.get("upgradable"), 0)),
        ("Server con riavvio pendente", _n(f.get("reboot_pending"), 0)),
        ("Aggiornamenti automatici OK", "%s su %s" % (_n(f.get("automation_ok"), 0), _n(f.get("automation_known"), 0))),
        ("CVE con exploit pubblico", _n(f.get("cve_exploit"), 0)),
        ("Eventi di sicurezza alti 7 gg", _n(f.get("events_high_7d"), 0)),
        ("SAI medio 7 gg", _n(f.get("sai_avg_7d"), 1)),
        ("Disco più pieno", _n(f.get("disk_max_pct"), 0, "%")),
        ("RAM media 7 gg", _n(f.get("mem_avg_7d"), 0, "%")),
        ("Carico medio per core 7 gg", _n(f.get("load_per_core_avg_7d"), 2)),
        ("Resa", ", ".join("%s %d" % (k, v) for k, v in sorted(eff.items())) or "—"),
    ]


HOST_COLS = [("Server", 78, "l"), ("Salute", 38, "r"), ("Disp. 30g", 48, "r"), ("Riavvii", 36, "r"),
             ("Agg.", 30, "r"), ("Riavvio", 42, "l"), ("Automatismi", 62, "l"), ("CVE expl.", 40, "r"),
             ("Disco", 34, "r"), ("RAM", 30, "r"), ("Resa", 77, "l")]


def _host_row(h):
    s, u, se, c = h.get("stability", {}), h.get("updates", {}), h.get("security", {}), h.get("capacity", {})
    rr = ("da %s gg" % u.get("reboot_pending_days")) if u.get("reboot_required") else "no"
    return [h.get("host", "") + ("" if h.get("online") is not False else " (offline)"),
            _n(h.get("health"), 0), _n(s.get("availability_30d"), 2, "%"), _n(s.get("reboots_30d"), 0),
            _n(u.get("upgradable"), 0), rr, u.get("automation") or "—", _n(se.get("cve_exploit"), 0),
            _n(c.get("disk_max_pct"), 0, "%"), _n(c.get("mem_avg_7d"), 0, "%"), c.get("efficiency") or "—"]


def _host_notes(h):
    s, u, c = h.get("stability", {}), h.get("updates", {}), h.get("capacity", {})
    out = []
    if s.get("failed_units"):
        out.append("unit fallite: " + ", ".join(s["failed_units"]))
    if u.get("reboot_required") and u.get("reboot_pkgs"):
        out.append("riavvio richiesto da: " + ", ".join(u["reboot_pkgs"][:8]))
    for i in u.get("automation_issues") or []:
        out.append("automatismi: " + i)
    if c.get("disk_days_to_90") is not None:
        out.append("disco %s (%s) al 90%% in ~%s gg" % (_n(c.get("disk_max_pct"), 0, "%"), c.get("disk_max_mount") or "?",
                                                      c["disk_days_to_90"]))
    if s.get("outages_30d"):
        out.append("%s interruzioni in 30 gg, MTBF %s h" % (s["outages_30d"], _n(s.get("mtbf_h"), 0)))
    return out


def filename(rep, ext):
    return "gpmonitor-analisi-%s-%s.%s" % (rep.get("day") or "report", rep.get("id") or 0, ext)


# ---------------------------------------------------------------- Markdown
def _md_cell(v):
    return str(v).replace("|", "\\|").replace("\n", " ")


def to_markdown(rep):
    res = rep.get("result") or {}
    co = res.get("coordinator") or {}
    k = rep.get("kpis") or {}
    f, hosts = k.get("fleet") or {}, k.get("hosts") or []
    L = ["# GPMonitor — Analisi della flotta", "",
         "**Report #%s** · %s · fonte: %s · stato: **%s**" % (rep.get("id"), _ts(rep.get("ts")), _source(rep),
                                                             co.get("stato") or "—"), ""]
    L += ["## Sintesi", "", "### " + (co.get("titolo") or "—"), "", co.get("sintesi") or "—", ""]
    if co.get("trend"):
        L += ["Trend: **%s**" % co["trend"], ""]
    acts = co.get("azioni") or []
    L += ["## Azioni prioritarie", ""]
    if acts:
        L += ["| Priorità | Server | Azione | Agente |", "|---|---|---|---|"]
        L += ["| %s | %s | %s | %s |" % tuple(_md_cell(a.get(x, "")) for x in ("priorita", "host", "azione", "agente"))
              for a in acts]
    else:
        L.append("Nessuna azione.")
    L += ["", "## KPI della flotta", "", "| KPI | Valore |", "|---|---|"]
    L += ["| %s | %s |" % (a, _md_cell(b)) for a, b in _fleet_rows(f)]
    L += ["", "## Stato dei server", "", "| " + " | ".join(c[0] for c in HOST_COLS) + " |",
          "|" + "|".join("---:" if c[2] == "r" else "---" for c in HOST_COLS) + "|"]
    L += ["| " + " | ".join(_md_cell(v) for v in _host_row(h)) + " |" for h in hosts]
    notes = [(h.get("host"), _host_notes(h)) for h in hosts]
    if any(n for _, n in notes):
        L += ["", "### Note per server", ""]
        for name, n in notes:
            for x in n:
                L.append("- **%s**: %s" % (name, x))
    L += ["", "## Analisi degli agenti", ""]
    agents = res.get("agents") or {}
    for aid, aname in AGENTS:
        a = agents.get(aid) or {}
        L += ["### %s — %s (%s)" % (aname, a.get("stato") or "—", "AI" if a.get("fonte") == "ai" else "regole"), "",
              a.get("sintesi") or "—", ""]
        for e in a.get("evidenze") or []:
            L.append("- " + str(e))
        if a.get("evidenze"):
            L.append("")
        for x in a.get("azioni") or []:
            L.append("- [%s] **%s**: %s" % (x.get("priorita", ""), x.get("host", ""), x.get("azione", "")))
        if a.get("azioni"):
            L.append("")
    if res.get("errors"):
        L += ["> Errori LLM (usate le regole): " + " · ".join(res["errors"]), ""]
    tr = f.get("trend") or []
    if tr:
        L += ["## Trend giornaliero", "", "| Giorno | Disponibilità | RAM media | SAI medio | Da aggiornare | Riavvii |",
              "|---|---:|---:|---:|---:|---:|"]
        L += ["| %s | %s | %s | %s | %s | %s |" % (t.get("day"), _n(t.get("availability"), 2, "%"), _n(t.get("mem_avg"), 0, "%"),
                                                    _n(t.get("sai_avg"), 1), _n(t.get("upgradable"), 0), _n(t.get("reboots"), 0))
              for t in tr[-31:]]
    L += ["", "---", "", "_KPI calcolati dal collector GPMonitor (salute = 35% stabilità + 25% aggiornamenti + "
          "20% sicurezza + 20% capacità); gli agenti li interpretano e propongono le azioni._", ""]
    return "\n".join(L)


# ---------------------------------------------------------------- PDF (stdlib)
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + \
        [278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722,
         778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500,
         556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500,
         500, 500, 334, 260, 334, 584]
_SUBST = {"→": "->", "≥": ">=", "≤": "<=", "✦": "*", "⚡": "", "∞": "inf"}


def _enc(s):
    out = []
    for ch in str(s):
        if ch in _SUBST:
            out.append(_SUBST[ch])
            continue
        try:
            ch.encode("cp1252")
            out.append(ch)
        except UnicodeEncodeError:
            base = unicodedata.normalize("NFD", ch)[0]
            out.append(base if ord(base) < 128 else "?")
    return "".join(out)


def _w(s, size, bold=False):
    tot = 0
    for ch in s:
        o = ord(ch)
        if 32 <= o <= 126:
            tot += _HELV[o - 32]
        else:
            b = unicodedata.normalize("NFD", ch)[0]
            tot += _HELV[ord(b) - 32] if 32 <= ord(b) <= 126 else (1000 if ch in "—€" else 556)
    return tot * size / 1000.0 * (1.07 if bold else 1.0)


def _esc(s):
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _Pdf:
    W, H, M = 595.0, 842.0, 40.0

    def __init__(self, footer):
        self.pages, self.footer = [], footer
        self._new()

    def _new(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = self.H - self.M

    def ensure(self, h):
        if self.y - h < self.M + 20:
            self._new()
            return True
        return False

    def text(self, x, y, s, size=9.5, bold=False, rgb=INK):
        self.ops.append("BT /%s %.1f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET" % (
            "F2" if bold else "F1", size, rgb[0], rgb[1], rgb[2], x, y, _esc(_enc(s))))

    def rect(self, x, y, w, h, rgb):
        self.ops.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (rgb[0], rgb[1], rgb[2], x, y, w, h))

    def wrap(self, s, width, size, bold=False):
        lines = []
        for para in str(s).split("\n"):
            cur = ""
            for word in para.split(" "):
                cand = (cur + " " + word) if cur else word
                if _w(_enc(cand), size, bold) <= width or not cur:
                    cur = cand
                else:
                    lines.append(cur)
                    cur = word
                while _w(_enc(cur), size, bold) > width and len(cur) > 1:   # parola lunghissima
                    cut = len(cur)
                    while cut > 1 and _w(_enc(cur[:cut]), size, bold) > width:
                        cut -= 1
                    lines.append(cur[:cut])
                    cur = cur[cut:]
            lines.append(cur)
        return lines

    def para(self, s, size=9.5, bold=False, rgb=INK, indent=0, gap=3, bullet=None):
        x = self.M + indent
        width = self.W - self.M - x - (10 if bullet else 0)
        lead = size * 1.35
        for i, ln in enumerate(self.wrap(s, width, size, bold)):
            self.ensure(lead)
            self.y -= lead
            if bullet and i == 0:
                self.text(x, self.y, bullet, size, True, rgb if bullet != "•" else GREY)
            self.text(x + (10 if bullet else 0), self.y, ln, size, bold, rgb)
        self.y -= gap

    def heading(self, s, size=13):
        self.ensure(size * 2.6 + 30)
        self.y -= size * 1.2
        self.text(self.M, self.y, s, size, True)
        self.y -= 5
        self.rect(self.M, self.y, self.W - 2 * self.M, 0.7, (0.85, 0.88, 0.91))
        self.y -= 6

    def table(self, cols, rows, size=8, colors=None):
        tw = sum(c[1] for c in cols)
        scale = (self.W - 2 * self.M) / tw
        cols = [(t, w * scale, a) for t, w, a in cols]
        lead, pad = size * 1.3, 3

        def header():
            h = lead + 2 * pad
            self.ensure(h + lead * 2)
            self.rect(self.M, self.y - h, self.W - 2 * self.M, h, (0.93, 0.95, 0.97))
            x = self.M
            for t, w, a in cols:
                self._cell(x, self.y - pad - size, w, t, a, size, True, GREY)
                x += w
            self.y -= h

        header()
        for ri, row in enumerate(rows):
            cells = [self.wrap(v, w - 2 * pad, size) for v, (_, w, _) in zip(row, cols)]
            h = max(len(c) for c in cells) * lead + 2 * pad
            if self.ensure(h):
                header()
            if ri % 2:
                self.rect(self.M, self.y - h, self.W - 2 * self.M, h, (0.98, 0.985, 0.99))
            x = self.M
            for ci, ((_, w, a), lines) in enumerate(zip(cols, cells)):
                rgb = (colors(ri, ci) if colors else None) or INK
                for li, ln in enumerate(lines):
                    self._cell(x, self.y - pad - size - li * lead, w, ln, a, size, False, rgb)
                x += w
            self.y -= h
        self.y -= 6

    def _cell(self, x, y, w, s, align, size, bold, rgb):
        if align == "r":
            x = x + w - 3 - _w(_enc(s), size, bold)
        else:
            x += 3
        self.text(x, y, s, size, bold, rgb)

    def render(self):
        objs = ["<< /Type /Catalog /Pages 2 0 R >>", None,
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        kids, n = [], len(self.pages)
        for i, ops in enumerate(self.pages):
            foot = ["BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f 22 Td (%s) Tj ET" % (
                GREY + (self.M, _esc(_enc(self.footer)))),
                "BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f 22 Td (%s) Tj ET" % (
                GREY + (self.W - self.M - 40, _esc("pag. %d/%d" % (i + 1, n))))]
            data = zlib.compress("\n".join(ops + foot).encode("cp1252", "replace"))
            objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            objs.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R "
                        "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> >>" % (self.W, self.H, len(objs)))
            kids.append("%d 0 R" % len(objs))
        objs[1] = "<< /Type /Pages /Kids [%s] /Count %d >>" % (" ".join(kids), n)
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = []
        for i, o in enumerate(objs, 1):
            offs.append(len(out))
            body = o if isinstance(o, bytes) else o.encode("latin-1")
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % o for o in offs)
        out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
        return bytes(out)


def to_pdf(rep):
    res = rep.get("result") or {}
    co = res.get("coordinator") or {}
    k = rep.get("kpis") or {}
    f, hosts = k.get("fleet") or {}, k.get("hosts") or []
    p = _Pdf("GPMonitor · Analisi della flotta · report #%s del %s" % (rep.get("id"), _ts(rep.get("ts"))))
    col = STATUS_RGB.get(co.get("stato"), GREY)
    p.rect(0, p.H - 6, p.W, 6, col)
    p.y -= 8
    p.text(p.M, p.y - 14, "GPMonitor — Analisi della flotta", 18, True)
    p.y -= 30
    p.text(p.M, p.y, "Report #%s · %s · fonte: %s" % (rep.get("id"), _ts(rep.get("ts")), _source(rep)), 8.5, rgb=GREY)
    p.y -= 18
    # riquadro di sintesi
    lines = p.wrap(co.get("sintesi") or "—", p.W - 2 * p.M - 24, 10)
    h = 34 + len(lines) * 13.5
    p.rect(p.M, p.y - h, p.W - 2 * p.M, h, (0.97, 0.98, 0.99))
    p.rect(p.M, p.y - h, 4, h, col)
    p.text(p.M + 14, p.y - 17, co.get("titolo") or "—", 12, True)
    badge = "%s · trend %s · salute %s" % ((co.get("stato") or "—").upper(), co.get("trend") or "—", _n(f.get("health"), 0, "/100"))
    p.text(p.W - p.M - 10 - _w(_enc(badge), 8.5, True), p.y - 16, badge, 8.5, True, col)
    for i, ln in enumerate(lines):
        p.text(p.M + 14, p.y - 33 - i * 13.5, ln, 10)
    p.y -= h + 6

    p.heading("Azioni prioritarie")
    acts = co.get("azioni") or []
    if acts:
        p.table([("Priorità", 50, "l"), ("Server", 70, "l"), ("Azione", 330, "l"), ("Agente", 65, "l")],
                [[a.get("priorita", ""), a.get("host", ""), a.get("azione", ""), a.get("agente", "")] for a in acts],
                size=8.5, colors=lambda r, c: PRIO_RGB.get(acts[r].get("priorita")) if c == 0 else None)
    else:
        p.para("Nessuna azione.", rgb=GREY)

    p.heading("KPI della flotta")
    fr = _fleet_rows(f)
    half = (len(fr) + 1) // 2
    p.table([("KPI", 150, "l"), ("Valore", 95, "r"), ("KPI", 150, "l"), ("Valore", 95, "r")],
            [[a[0], a[1]] + (list(fr[half + i]) if half + i < len(fr) else ["", ""]) for i, a in enumerate(fr[:half])],
            size=8.5)

    p.heading("Stato dei server")
    rag = {"green": STATUS_RGB["ok"], "amber": STATUS_RGB["attenzione"], "red": STATUS_RGB["critico"]}
    p.table(HOST_COLS, [_host_row(h) for h in hosts], size=7.8,
            colors=lambda r, c: rag.get(hosts[r].get("rag")) if c == 1 else None)
    for h in hosts:
        for x in _host_notes(h):
            p.para("%s: %s" % (h.get("host"), x), size=8.5, bullet="•", gap=1)
    p.y -= 4

    p.heading("Analisi degli agenti")
    agents = res.get("agents") or {}
    for aid, aname in AGENTS:
        a = agents.get(aid) or {}
        p.ensure(60)
        p.para("%s — %s" % (aname, (a.get("stato") or "—").upper()), size=10.5, bold=True,
               rgb=STATUS_RGB.get(a.get("stato"), INK), gap=1)
        p.para("fonte: " + ("AI" if a.get("fonte") == "ai" else "regole"), size=7.5, rgb=GREY, gap=2)
        p.para(a.get("sintesi") or "—", size=9.5)
        for e in a.get("evidenze") or []:
            p.para(e, size=8.5, bullet="•", indent=6, gap=1)
        for x in a.get("azioni") or []:
            p.para("[%s] %s: %s" % (x.get("priorita", ""), x.get("host", ""), x.get("azione", "")), size=8.5,
                   bullet="»", indent=6, gap=1, rgb=INK)
        p.y -= 6
    if res.get("errors"):
        p.para("Errori LLM (usate le regole): " + " · ".join(res["errors"]), size=8, rgb=STATUS_RGB["attenzione"])

    tr = f.get("trend") or []
    if tr:
        p.heading("Trend giornaliero")
        p.table([("Giorno", 80, "l"), ("Disponibilità", 80, "r"), ("RAM media", 70, "r"), ("SAI medio", 70, "r"),
                 ("Da aggiornare", 80, "r"), ("Riavvii", 60, "r")],
                [[t.get("day"), _n(t.get("availability"), 2, "%"), _n(t.get("mem_avg"), 0, "%"), _n(t.get("sai_avg"), 1),
                  _n(t.get("upgradable"), 0), _n(t.get("reboots"), 0)] for t in tr[-31:]], size=8)
    p.para("KPI calcolati dal collector GPMonitor (salute = 35% stabilità + 25% aggiornamenti + 20% sicurezza + "
           "20% capacità); gli agenti li interpretano e propongono le azioni.", size=7.5, rgb=GREY)
    return p.render()
