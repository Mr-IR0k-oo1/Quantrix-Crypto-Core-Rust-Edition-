"""Generate the images for the Medium article (docs/medium/article.md).

Run from anywhere:  python docs/medium/make_images.py
Benchmark numbers are the measured Criterion medians from docs/paper/make_paper.py (Table 2).
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = Path(__file__).resolve().parent / "images"
OUT.mkdir(exist_ok=True)

INK = "#191919"
INK2 = "#666666"
GRID = "#e6e6e6"
BLUE = "#257de0"
AQUA = "#00b894"
ORANGE = "#f47230"
VIOLET = "#6a4ce2"
NAVY = "#14243b"
PALE = {"blue": "#e3eefb", "aqua": "#ddf5ef", "orange": "#fde9de", "violet": "#ebe7fb", "grey": "#f2f2f2"}

plt.rcParams.update({"font.family": "DejaVu Sans", "text.color": INK, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK})


def canvas(w=14, h=7, bg="white"):
    fig = plt.figure(figsize=(w, h), dpi=100, facecolor=bg)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w * 10)
    ax.set_ylim(0, h * 10)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, title, sub=None, fill=PALE["blue"], edge=BLUE, size=15):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=2.5",
                                fc=fill, ec=edge, lw=2))
    if sub:
        ax.text(x + w / 2, y + h * 0.66, title, ha="center", va="center", fontsize=size, weight="bold")
        ax.text(x + w / 2, y + h * 0.3, sub, ha="center", va="center", fontsize=size - 3, color=INK2)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=size, weight="bold")


def arrow(ax, x1, y1, x2, y2, color=NAVY, text=None, size=12):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=22,
                                 color=color, lw=2))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.5, text, ha="center", va="bottom", fontsize=size)


def save(fig, name):
    fig.savefig(OUT / name, facecolor=fig.get_facecolor())
    plt.close(fig)
    print("wrote", OUT / name)


# 1. Cover image (Medium recommends ~1400 x 700)
def cover():
    fig, ax = canvas(14, 7, bg=NAVY)
    for i in range(14):
        ax.text(5 + i * 10, 6 + (i % 3) * 3, "".join("01"[(i * j + i) % 2] for j in range(7)),
                fontsize=11, color="#2a4366", family="monospace")
    ax.text(70, 47, "Messaging that survives", ha="center", fontsize=40, weight="bold", color="white")
    ax.text(70, 37, "the quantum computer", ha="center", fontsize=40, weight="bold", color="#7fb6f2")
    ax.text(70, 25, "ML-KEM  ·  ML-DSA  ·  Double Ratchet  ·  100% Rust", ha="center",
            fontsize=19, color="#c9d6e8")
    ax.text(70, 17, "Quantrix Crypto Core", ha="center", fontsize=15, color="#8aa0bd")
    save(fig, "01_cover.png")


# 2. Harvest-now-decrypt-later threat
def threat():
    fig, ax = canvas(14, 5.2)
    ax.text(70, 44, "Harvest now, decrypt later", ha="center", fontsize=22, weight="bold")
    box(ax, 3, 18, 27, 16, "Today", "Attacker records\nencrypted traffic", PALE["grey"], INK2)
    box(ax, 38, 18, 27, 16, "Storage", "Ciphertext kept\nfor years", PALE["grey"], INK2)
    box(ax, 73, 18, 29, 16, "Future", "Quantum computer\nruns Shor's algorithm", PALE["orange"], ORANGE)
    box(ax, 110, 18, 27, 16, "Exposed", "RSA / ECDH\nmessages read", "#fbe0e0", "#c62828")
    arrow(ax, 30, 26, 38, 26)
    arrow(ax, 65, 26, 73, 26)
    arrow(ax, 102, 26, 110, 26)
    ax.text(70, 8, "Data that must stay secret for 10+ years needs post-quantum encryption today.",
            ha="center", fontsize=14, color=INK2)
    save(fig, "02_harvest_now_decrypt_later.png")


# 3. Architecture stack
def architecture():
    fig, ax = canvas(14, 7.5)
    ax.text(70, 68, "Quantrix architecture", ha="center", fontsize=22, weight="bold")
    box(ax, 15, 52, 110, 10, "Application API", "Session · encrypt() / decrypt() · persistence",
        PALE["grey"], INK2)
    box(ax, 15, 38, 52, 10, "PQ-X3DH handshake", "async setup from prekey bundles", PALE["violet"], VIOLET)
    box(ax, 73, 38, 52, 10, "KEM Double Ratchet", "forward secrecy + healing", PALE["violet"], VIOLET)
    box(ax, 15, 22, 52, 12, "Post-quantum layer", "ML-KEM-768 (FIPS 203)\nML-DSA-65 (FIPS 204)",
        PALE["blue"], BLUE)
    box(ax, 73, 22, 52, 12, "Symmetric layer", "AES-256-GCM\nHKDF / HMAC-SHA-256", PALE["aqua"], AQUA)
    box(ax, 15, 6, 110, 10, "Memory safety", "Rust ownership · zeroize-on-drop · redacted Debug · no C/FFI",
        PALE["orange"], ORANGE)
    for x in (41, 99):
        arrow(ax, x, 52, x, 48.5)
        arrow(ax, x, 38, x, 34.5)
    save(fig, "03_architecture.png")


# 4. Handshake sequence
def handshake():
    fig, ax = canvas(14, 8.5)
    ax.text(70, 79, "PQ-X3DH: starting a session while Bob is offline", ha="center", fontsize=21,
            weight="bold")
    xs = {"Alice": 20, "Server": 70, "Bob": 120}
    for name, x in xs.items():
        srv = name == "Server"
        box(ax, x - 12, 66, 24, 7, name, None, PALE["grey"] if srv else PALE["blue"],
            INK2 if srv else BLUE, size=15)
        ax.plot([x, x], [4, 66], color=GRID, lw=2, zorder=0)
    arrow(ax, xs["Bob"], 59, xs["Server"], 59, text="1. upload signed prekey bundle")
    arrow(ax, xs["Alice"], 51, xs["Server"], 51, text="2. request Bob's bundle")
    arrow(ax, xs["Server"], 44, xs["Alice"], 44, text="bundle (ML-DSA signed)")
    ax.text(xs["Alice"] - 14, 29, "3. verify all signatures\n4. 3× ML-KEM encapsulate\n"
            "5. HKDF over the transcript\n6. sign transcript (ML-DSA)\n7. HMAC key confirmation",
            fontsize=12, va="center", linespacing=1.5,
            bbox=dict(boxstyle="round,pad=0.6", fc=PALE["violet"], ec=VIOLET, lw=1.5))
    arrow(ax, xs["Alice"], 15, xs["Bob"], 15, text="8. HandshakeInit (ciphertexts, signature, tag)")
    ax.text(xs["Bob"], 7, "verify → decapsulate → check tag\n→ delete one-time prekey",
            fontsize=12, ha="center", va="center", linespacing=1.4,
            bbox=dict(boxstyle="round,pad=0.5", fc=PALE["aqua"], ec=AQUA, lw=1.5))
    save(fig, "04_handshake.png")


# 5. Ratchet
def ratchet():
    fig, ax = canvas(14, 6.5)
    ax.text(70, 59, "The KEM Double Ratchet", ha="center", fontsize=22, weight="bold")
    xs = [6, 41, 76, 111]
    for i, x in enumerate(xs):
        box(ax, x, 40, 22, 9, f"Root key {i}", None, PALE["violet"], VIOLET, size=13)
        if i < 3:
            arrow(ax, x + 22, 44.5, xs[i + 1], 44.5, text="+ ML-KEM", size=11)
    for x in xs[1:]:
        for j in range(3):
            box(ax, x + 2, 30 - j * 8, 18, 6, f"message key {j}", None, PALE["aqua"], AQUA, size=10)
        arrow(ax, x + 11, 40, x + 11, 36.3)
    ax.text(70, 2, "Each reply mixes a fresh ML-KEM secret into the root key (post-compromise security).\n"
            "Each message key is used once, then deleted (forward secrecy).", ha="center", fontsize=13,
            color=INK2, linespacing=1.5)
    save(fig, "05_ratchet.png")


# 6. Benchmarks: dot plot on a log axis (values span 5 µs .. 1.5 ms)
def benchmarks():
    rows = [
        ("Encrypt + decrypt, same chain (256 B)", 5.153),
        ("ML-KEM-768 key generation", 54.70),
        ("ML-KEM-768 encapsulate", 61.82),
        ("ML-KEM-768 decapsulate", 121.89),
        ("ML-DSA-65 verify (64 B)", 152.44),
        ("Ratchet round trip, 2 KEM steps", 506.28),
        ("Handshake: accept (Bob)", 600.56),
        ("ML-DSA-65 sign (64 B)", 906.03),
        ("Handshake: initiate (Alice)", 1488.8),
    ]
    fig, ax = plt.subplots(figsize=(14, 7), dpi=100)
    fig.subplots_adjust(left=0.29, right=0.95, top=0.84, bottom=0.10)
    y = list(range(len(rows)))
    vals = [r[1] for r in rows]
    ax.hlines(y, 1, vals, color=GRID, lw=2)
    ax.scatter(vals, y, s=140, color=BLUE, zorder=3, edgecolor="white", linewidth=2)
    for yi, v in zip(y, vals):
        text = f"{v:.1f} µs" if v < 1000 else f"{v / 1000:.2f} ms"
        ax.text(v * 1.18, yi, text, va="center", fontsize=12)
    ax.set_yticks(y)
    ax.set_yticklabels([r[0] for r in rows], fontsize=13)
    ax.set_xscale("log")
    ax.set_xlim(1, 6000)
    ax.set_xticks([1, 10, 100, 1000])
    ax.set_xticklabels(["1 µs", "10 µs", "100 µs", "1 ms"], fontsize=12)
    ax.minorticks_off()
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0)
    fig.text(0.02, 0.93, "Post-quantum is fast enough: a full handshake takes under 1.5 ms",
             fontsize=19, weight="bold")
    fig.text(0.02, 0.885, "Median time per operation · Criterion.rs · Intel Core i5-13420H, one thread · log scale",
             fontsize=12, color=INK2)
    save(fig, "06_benchmarks.png")


# 7. Bandwidth: key/ciphertext sizes, classical vs post-quantum
def sizes():
    rows = [
        ("X25519 public key", 32),
        ("Ed25519 signature", 64),
        ("ML-KEM-768 ciphertext", 1088),
        ("ML-KEM-768 public key", 1184),
        ("ML-DSA-65 public key", 1952),
        ("ML-DSA-65 signature", 3309),
    ]
    fig, ax = plt.subplots(figsize=(14, 6), dpi=100)
    fig.subplots_adjust(left=0.22, right=0.95, top=0.82, bottom=0.12)
    y = list(range(len(rows)))
    colors = [INK2 if r[0].startswith(("X25519", "Ed25519")) else BLUE for r in rows]
    ax.barh(y, [r[1] for r in rows], color=colors, height=0.6)
    for yi, (_, v) in zip(y, rows):
        ax.text(v + 40, yi, f"{v:,} B", va="center", fontsize=12)
    ax.set_yticks(y)
    ax.set_yticklabels([r[0] for r in rows], fontsize=13)
    ax.set_xlim(0, 3800)
    ax.grid(axis="x", color=GRID)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("bytes", fontsize=12)
    fig.text(0.02, 0.92, "The real cost of post-quantum is bandwidth, not CPU", fontsize=19, weight="bold")
    fig.text(0.02, 0.87, "Grey: classical elliptic-curve objects.   Blue: NIST post-quantum objects.",
             fontsize=12, color=INK2)
    save(fig, "07_sizes.png")


if __name__ == "__main__":
    cover()
    threat()
    architecture()
    handshake()
    ratchet()
    benchmarks()
    sizes()
