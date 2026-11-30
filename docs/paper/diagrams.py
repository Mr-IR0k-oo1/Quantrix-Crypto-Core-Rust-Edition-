"""Vector diagrams for the MeitY technical brief (imported by make_brief.py)."""
import math
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon
from reportlab.lib import colors

NAVY = colors.HexColor("#1F3A5F")
BLUE = colors.HexColor("#DCE6F2")
GREEN = colors.HexColor("#E2F0D9")
AMBER = colors.HexColor("#FCE9C8")
GREY = colors.HexColor("#F2F2F2")
DARK = colors.HexColor("#333333")
OK = colors.HexColor("#2E7D32")
W = 482  # usable width in points (170 mm)


def box(d, x, y, w, h, lines, fill=BLUE, size=8.5, bold_first=True, stroke=NAVY):
    d.add(Rect(x, y, w, h, rx=4, ry=4, fillColor=fill, strokeColor=stroke, strokeWidth=0.8))
    n = len(lines)
    lh = size + 2.5
    top = y + h / 2 + (n - 1) * lh / 2 - size / 3
    for i, t in enumerate(lines):
        font = "Helvetica-Bold" if (i == 0 and bold_first) else "Helvetica"
        d.add(String(x + w / 2, top - i * lh, t, fontName=font, fontSize=size,
                     fillColor=DARK, textAnchor="middle"))


def arrow(d, x1, y1, x2, y2, color=NAVY, width=1.0):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=width))
    a = math.atan2(y2 - y1, x2 - x1)
    L, S = 6, 3
    p1 = (x2 - L * math.cos(a) + S * math.sin(a), y2 - L * math.sin(a) - S * math.cos(a))
    p2 = (x2 - L * math.cos(a) - S * math.sin(a), y2 - L * math.sin(a) + S * math.cos(a))
    d.add(Polygon([x2, y2, p1[0], p1[1], p2[0], p2[1]], fillColor=color, strokeColor=color, strokeWidth=0.5))


def label(d, x, y, t, size=8, anchor="middle", color=DARK, bold=False):
    d.add(String(x, y, t, fontName="Helvetica-Bold" if bold else "Helvetica",
                 fontSize=size, fillColor=color, textAnchor=anchor))


def architecture():
    d = Drawing(W, 255)
    box(d, 0, 222, W, 30, ["Messaging application (provided by the integrator)",
                           "network transport, key directory, user interface"], fill=GREY, size=8)
    arrow(d, W / 2, 222, W / 2, 210)
    box(d, 0, 178, W, 30, ["Session API", "encrypt / decrypt, size limits, save and restore state"])
    bw = (W - 12) / 2
    for x in (bw / 2, bw + 12 + bw / 2):
        arrow(d, x, 178, x, 166)
    box(d, 0, 126, bw, 38, ["PQ X3DH handshake", "prekey bundles, transcript, key confirmation"])
    box(d, bw + 12, 126, bw, 38, ["KEM Double Ratchet", "chain keys, KEM ratchet, skipped-key cache"])
    for x in (bw / 2, bw + 12 + bw / 2):
        arrow(d, x, 126, x, 114)
    tw = (W - 24) / 3
    box(d, 0, 76, tw, 36, ["Identity keys", "ML-DSA + ML-KEM identity"], fill=GREEN)
    box(d, tw + 12, 76, tw, 36, ["Prekey store", "signed and one-time prekeys"], fill=GREEN)
    box(d, 2 * (tw + 12), 76, tw, 36, ["Primitives", "AEAD, HKDF, HMAC, randomness"], fill=GREEN)
    for x in (bw / 2, bw + 12 + bw / 2):
        arrow(d, x, 76, x, 64)
    box(d, 0, 22, bw, 40, ["Post-quantum (RustCrypto)", "ml-kem: ML-KEM-768 (FIPS 203)",
                           "ml-dsa: ML-DSA-65 (FIPS 204)"], fill=AMBER)
    box(d, bw + 12, 22, bw, 40, ["Symmetric (RustCrypto)", "aes-gcm: AES-256-GCM",
                                 "sha2, hmac, hkdf: SHA-256 family"], fill=AMBER)
    label(d, W / 2, 6, "All layers are pure Rust; secret keys are zeroised in memory when dropped.", color=NAVY)
    return d


def handshake():
    H = 335
    d = Drawing(W, H)
    xa, xs, xb = 55, W / 2, W - 55
    for x, name, sub in ((xa, "Alice", "initiator"), (xs, "Key directory", "(application-provided)"),
                         (xb, "Bob", "responder")):
        box(d, x - 50, H - 30, 100, 28, [name, sub], fill=GREY if x == xs else BLUE)
        d.add(Line(x, H - 30, x, H - 95 if x == xs else 4, strokeColor=colors.grey, strokeWidth=0.6, strokeDashArray=[3, 3]))

    y = H - 50
    arrow(d, xb, y, xs, y)
    label(d, (xs + xb) / 2, y + 4, "1. Publish prekey bundle", bold=True)
    label(d, (xs + xb) / 2, y - 10, "signed identity + prekeys", size=7)

    y -= 34
    arrow(d, xs, y, xa, y)
    label(d, (xa + xs) / 2, y + 4, "2. Fetch Bob's bundle", bold=True)

    y -= 70
    box(d, xa - 52, y, 200, 60, ["3. Alice computes",
                                 "verify all ML-DSA signatures in the bundle",
                                 "ML-KEM encapsulate to 3 keys -> ss1, ss2, ss3",
                                 "T = SHA-256(transcript of all values)",
                                 "root, chain, confirm keys = HKDF(ss, salt = T)"], fill=GREEN, size=7.5)

    y -= 26
    arrow(d, xa, y, xb, y, width=1.4)
    label(d, (xa + xb) / 2, y + 4, "4. HandshakeInit", bold=True)
    label(d, (xa + xb) / 2, y - 10,
          "3 KEM ciphertexts + ratchet public key + ML-DSA signature on T + HMAC confirmation tag", size=7)

    y -= 78
    box(d, xb - 148, y, 200, 60, ["5. Bob verifies and derives",
                                  "check Alice's ML-DSA signature on T",
                                  "ML-KEM decapsulate -> same ss1, ss2, ss3",
                                  "derive same keys, check confirmation tag",
                                  "only then delete the one-time prekey"], fill=GREEN, size=7.5)

    y -= 22
    arrow(d, xa, y, xb, y, color=OK, width=1.4)
    arrow(d, xb, y - 10, xa, y - 10, color=OK, width=1.4)
    label(d, (xa + xb) / 2, y + 4, "6. End-to-end encrypted messages (Double Ratchet)", bold=True, color=OK)
    return d


def ratchet():
    d = Drawing(W, 240)
    # Root chain (left)
    box(d, 0, 196, 120, 34, ["Root key", "from handshake"], fill=AMBER)
    box(d, 0, 118, 120, 34, ["Root key'", "(next epoch)"], fill=AMBER)
    box(d, 0, 40, 120, 34, ["Root key''", "..."], fill=AMBER)
    box(d, 150, 157, 120, 34, ["KDF_RK (HKDF)", "mixes in new KEM secret"], fill=GREY, size=8)
    box(d, 150, 79, 120, 34, ["KDF_RK (HKDF)", "on the next reply"], fill=GREY, size=8)
    label(d, 210, 210, "ML-KEM shared secret", size=7.5)
    arrow(d, 210, 206, 210, 191)
    label(d, 210, 132, "ML-KEM shared secret", size=7.5)
    arrow(d, 210, 128, 210, 113)
    arrow(d, 60, 196, 150, 174)
    arrow(d, 150, 170, 120, 138)
    arrow(d, 60, 118, 150, 96)
    arrow(d, 150, 92, 120, 60)

    # Symmetric chain (right)
    cx, cw = 300, 52
    arrow(d, 270, 174, cx, 174)
    for i in range(3):
        x = cx + i * (cw + 14)
        box(d, x, 160, cw, 28, ["Chain key", f"CK{i}"], size=7.5)
        if i < 2:
            arrow(d, x + cw, 174, x + cw + 14, 174)
        arrow(d, x + cw / 2, 160, x + cw / 2, 138)
        box(d, x, 110, cw, 28, ["Msg key", f"MK{i}"], fill=GREEN, size=7.5)
        arrow(d, x + cw / 2, 110, x + cw / 2, 92)
    box(d, cx, 52, 3 * cw + 28, 40, ["Per message", "HKDF(MK) -> AES-256 key + nonce",
                                     "AES-GCM, header bound as AAD"], fill=GREY, size=7.5)
    label(d, cx + (3 * cw + 28) / 2, 196, "Symmetric chain (HMAC step per message)", size=7.5, bold=True, color=NAVY)
    label(d, W / 2, 20, "Used chain and message keys are deleted (forward secrecy). Each reply adds fresh ML-KEM",
          size=7.5, color=NAVY)
    label(d, W / 2, 8, "randomness to the root key, so the session heals after a compromise (post-compromise security).",
          size=7.5, color=NAVY)
    return d


def packet():
    d = Drawing(W, 125)
    fields = [("Ratchet public key", "ML-KEM, 1184 B", 120, BLUE),
              ("KEM ciphertext", "optional, 1088 B", 100, BLUE),
              ("Prev. chain length", "u32", 72, BLUE),
              ("Message no.", "u32", 60, BLUE),
              ("Ciphertext", "AES-256-GCM", 80, GREEN),
              ("Tag", "16 B", 50, AMBER)]
    x = 0
    for name, sub, w, f in fields:
        box(d, x, 62, w, 36, [name, sub], fill=f, size=7.5)
        x += w
    hdr_w = 120 + 100 + 72 + 60
    d.add(Line(0, 54, hdr_w, 54, strokeColor=NAVY, strokeWidth=1))
    label(d, hdr_w / 2, 42, "Header: sent in clear, authenticated as associated data", bold=True, color=NAVY)
    d.add(Line(hdr_w, 106, x, 106, strokeColor=NAVY, strokeWidth=1))
    label(d, (hdr_w + x) / 2, 111, "Encrypted payload", bold=True, color=NAVY)
    label(d, W / 2, 20, "AAD = length(session data) || session data (handshake transcript hash) || encoded header",
          size=7.5)
    label(d, W / 2, 8, "Changing any header bit makes the tag check fail; session state is left untouched.", size=7.5)
    return d


def perf_bars(rows):
    """Horizontal bar chart. rows = [(label, microseconds, fill)], linear scale."""
    bar_h, gap, lw = 13, 6, 190
    H = len(rows) * (bar_h + gap) + 26
    d = Drawing(W, H)
    vmax = max(v for _, v, _ in rows)
    span = W - lw - 70
    y = H - 14 - bar_h
    for name, v, fill in rows:
        label(d, lw - 6, y + 3.5, name, size=7.5, anchor="end")
        bw = max(1.5, span * v / vmax)
        d.add(Rect(lw, y, bw, bar_h, fillColor=fill, strokeColor=NAVY, strokeWidth=0.5))
        txt = f"{v / 1000:.2f} ms" if v >= 1000 else (f"{v:.1f} µs" if v < 10 else f"{v:.0f} µs")
        label(d, lw + bw + 4, y + 3.5, txt, size=7.5, anchor="start", bold=True)
        y -= bar_h + gap
    d.add(Line(lw, 8, lw, H - 10, strokeColor=colors.grey, strokeWidth=0.6))
    label(d, lw + span / 2, 0, "median time per operation (shorter is faster)", size=7, color=colors.grey)
    return d
