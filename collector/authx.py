"""Primitive di autenticazione senza dipendenze: TOTP (RFC 6238), codici di recupero,
politica password, hash PBKDF2 e un encoder QR (byte mode, ECC M, v1-10) in SVG."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PBKDF_ITERS = 600_000
PBKDF_ITERS_LEGACY = 200_000
TOTP_PERIOD = 30
TOTP_DIGITS = 6


# --------------------------------------------------------------- password
def hash_pw(pw, salt_hex, iters=PBKDF_ITERS):
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt_hex), iters).hex()


def check_pw(rec, pw):
    try:
        iters = int((rec.get("meta") or {}).get("iters") or PBKDF_ITERS_LEGACY)
        return hmac.compare_digest(rec["hash"], hash_pw(pw, rec["salt"], iters))
    except Exception:
        return False


COMMON = {"password", "password1", "password123", "123456789012", "qwertyuiopas", "admin", "administrator",
          "letmein", "welcome", "changeme", "gpmonitor", "monitor", "iloveyou",
          "passw0rd", "qwerty123456", "1234567890ab", "abcdefghijkl", "trustno1"}


def pw_problem(pw, username=""):
    """None se la password va bene, altrimenti il motivo (in italiano)."""
    if not isinstance(pw, str) or len(pw) < 12:
        return "la password deve avere almeno 12 caratteri"
    if len(pw) > 256:
        return "password troppo lunga (max 256)"
    low = pw.lower()
    if username and username.lower() in low:
        return "la password non deve contenere il nome utente"
    if len(set(pw)) < 6:
        return "la password ha troppi caratteri ripetuti"
    if low in COMMON or any(low.startswith(c) and len(low) - len(c) < 4 for c in COMMON):
        return "password troppo comune"
    return None


def temp_password():
    alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alpha) for _ in range(5)) for _ in range(4))


# --------------------------------------------------------------- TOTP
def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _b32(secret):
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(secret, counter, digits=TOTP_DIGITS):
    h = hmac.new(_b32(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    v = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(v).zfill(digits)


def totp_verify(secret, code, now=None, window=1, last_counter=None):
    """Contatore accettato (per bloccare il riuso) oppure None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != TOTP_DIGITS or not secret:
        return None
    t = int((time.time() if now is None else now) // TOTP_PERIOD)
    for c in range(t - window, t + window + 1):
        if last_counter is not None and c <= int(last_counter):
            continue
        if hmac.compare_digest(hotp(secret, c), code):
            return c
    return None


def otpauth_uri(secret, account, issuer="GPMonitor"):
    return "otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d" % (
        quote(issuer), quote(account), secret, quote(issuer), TOTP_DIGITS, TOTP_PERIOD)


# --------------------------------------------------------------- codici di recupero
def recovery_codes(n=10):
    alpha = "abcdefghjkmnpqrstuvwxyz23456789"
    return ["%s-%s" % ("".join(secrets.choice(alpha) for _ in range(5)),
                       "".join(secrets.choice(alpha) for _ in range(5))) for _ in range(n)]


def code_hash(code):
    return hashlib.sha256(code.strip().lower().replace(" ", "").encode()).hexdigest()


def use_recovery(hashes, code):
    """(ok, hash rimanenti). Ogni codice vale una volta sola."""
    h = code_hash(code or "")
    left = [x for x in (hashes or []) if not hmac.compare_digest(x, h)]
    return (len(left) < len(hashes or []), left)


# --------------------------------------------------------------- QR (ISO 18004, ECC M)
# versione -> (codeword ECC per blocco, [(n_blocchi, codeword dati per blocco), ...])
_QR_M = {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
         5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
         9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)])}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38],
          8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gmul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_ecc(data, n):
    gen = [1]
    for i in range(n):
        ng = [0] * (len(gen) + 1)
        for j, g in enumerate(gen):
            ng[j] ^= g
            ng[j + 1] ^= _gmul(g, _EXP[i])
        gen = ng
    res = [0] * n
    for d in data:
        f = d ^ res[0]
        res = res[1:] + [0]
        for j in range(n):
            res[j] ^= _gmul(gen[j + 1], f)
    return res


def _codewords(data, ver):
    ecn, groups = _QR_M[ver]
    cap = sum(nb * dl for nb, dl in groups)
    bits = [0, 1, 0, 0]
    cc = 8 if ver < 10 else 16
    bits += [(len(data) >> (cc - 1 - i)) & 1 for i in range(cc)]
    for b in data:
        bits += [(b >> (7 - i)) & 1 for i in range(8)]
    bits += [0] * min(4, cap * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    cw = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0
    while len(cw) < cap:
        cw.append((0xEC, 0x11)[pad % 2])
        pad += 1
    blocks, k = [], 0
    for nb, dl in groups:
        for _ in range(nb):
            blocks.append(cw[k:k + dl])
            k += dl
    eccs = [_rs_ecc(b, ecn) for b in blocks]
    out = []
    for i in range(max(len(b) for b in blocks)):
        out += [b[i] for b in blocks if i < len(b)]
    for i in range(ecn):
        out += [e[i] for e in eccs]
    return out


def _mask_fn(m):
    return [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
            lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
            lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
            lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0][m]


def _penalty(mod):
    n, p = len(mod), 0
    lines = [row for row in mod] + [[mod[y][x] for y in range(n)] for x in range(n)]
    pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat2 = pat1[::-1]
    for ln in lines:
        run, prev = 0, None
        for v in ln:
            if v == prev:
                run += 1
            else:
                if run >= 5:
                    p += 3 + run - 5
                run, prev = 1, v
        if run >= 5:
            p += 3 + run - 5
        for i in range(n - 10):
            seg = ln[i:i + 11]
            if seg == pat1 or seg == pat2:
                p += 40
    for y in range(n - 1):
        for x in range(n - 1):
            if mod[y][x] == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]:
                p += 3
    dark = sum(map(sum, mod))
    tot = n * n
    p += ((abs(dark * 20 - tot * 10) + tot - 1) // tot - 1) * 10
    return p


def qr_matrix(text):
    data = text.encode("utf-8")
    ver = next((v for v in range(1, 11) if len(data) + (2 if v < 10 else 3)
                <= sum(nb * dl for nb, dl in _QR_M[v][1])), None)
    if ver is None:
        raise ValueError("testo troppo lungo per il QR")
    n = 17 + 4 * ver
    mod = [[0] * n for _ in range(n)]
    fn = [[False] * n for _ in range(n)]

    def setf(x, y, v):
        mod[y][x] = 1 if v else 0
        fn[y][x] = True

    for i in range(n):
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                xx, yy = cx + dx, cy + dy
                if 0 <= xx < n and 0 <= yy < n:
                    setf(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
    al = _ALIGN[ver]
    for i, ax in enumerate(al):
        for j, ay in enumerate(al):
            if (i == 0 and j == 0) or (i == 0 and j == len(al) - 1) or (i == len(al) - 1 and j == 0):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    setf(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    def draw_format(mask):
        d = (0 << 3) | mask          # ECC M = 00
        rem = d
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = ((d << 10) | rem) ^ 0x5412
        g = lambda i: (bits >> i) & 1
        for i in range(6):
            setf(8, i, g(i))
        setf(8, 7, g(6))
        setf(8, 8, g(7))
        setf(7, 8, g(8))
        for i in range(9, 15):
            setf(14 - i, 8, g(i))
        for i in range(8):
            setf(n - 1 - i, 8, g(i))
        for i in range(8, 15):
            setf(8, n - 15 + i, g(i))
        setf(8, n - 8, 1)

    draw_format(0)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = (ver << 12) | rem
        for i in range(18):
            b = (bits >> i) & 1
            a, c = n - 11 + i % 3, i // 3
            setf(a, c, b)
            setf(c, a, b)
    cw = _codewords(data, ver)
    i, right = 0, n - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(n):
            for j in range(2):
                x = right - j
                up = ((right + 1) & 2) == 0
                y = n - 1 - vert if up else vert
                if not fn[y][x] and i < len(cw) * 8:
                    mod[y][x] = (cw[i >> 3] >> (7 - (i & 7))) & 1
                    i += 1
        right -= 2
    best = None
    for m in range(8):
        f = _mask_fn(m)
        cand = [[(mod[y][x] ^ (1 if (not fn[y][x] and f(x, y)) else 0)) for x in range(n)] for y in range(n)]
        saved = [row[:] for row in mod], [row[:] for row in fn]
        mod[:] = cand
        draw_format(m)
        pen = _penalty(mod)
        if best is None or pen < best[0]:
            best = (pen, [row[:] for row in mod])
        mod[:], fn[:] = saved
    return best[1]


def qr_svg(text, scale=6, border=4, dark="#000", light="#fff"):
    m = qr_matrix(text)
    n = len(m) + 2 * border
    path = "".join("M%d %dh1v1h-1z" % (x + border, y + border)
                   for y, row in enumerate(m) for x, v in enumerate(row) if v)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
            'shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="%s"/>'
            '<path d="%s" fill="%s"/></svg>' % (n, n, n * scale, n * scale, light, path, dark))
