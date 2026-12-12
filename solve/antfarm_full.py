import hashlib, json, os, re, socket, ssl, subprocess, sys, tempfile, time

HOST = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1337
OUTDIR = "/media/sf_solves/nitectf_antfarm"
os.makedirs(OUTDIR, exist_ok=True)

P256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B256 = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
GSTD = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
F1_PART = b"nite{y0ur_rn6_b"

def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

GP = os.path.expanduser("~/work/pari/root/usr/bin/gp")
if not os.path.exists(GP):
    import shutil
    GP = shutil.which("gp") or GP
log("GP path:", GP)

def run_gp(script_text, timeout=600):
    with tempfile.NamedTemporaryFile("w", suffix=".gp", delete=False) as f:
        f.write(script_text)
        path = f.name
    try:
        r = subprocess.run([GP, "-q", path], capture_output=True, text=True, timeout=timeout)
        log("GP stdout:", r.stdout.strip()[:2000])
        if r.stderr.strip():
            log("GP stderr:", r.stderr.strip()[:2000])
        return r.stdout
    finally:
        os.unlink(path)

ctx = ssl._create_unverified_context()
s = ctx.wrap_socket(socket.create_connection((HOST, PORT), timeout=30), server_hostname=HOST)
s.settimeout(600)
buf = b""

def read_until(pat):
    global buf
    while pat.encode() not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    i = buf.index(pat.encode()) + len(pat)
    out = buf[:i].decode(errors="replace")
    buf = buf[i:]
    return out

def send_line(x):
    s.sendall((x + "\n").encode())

# ---- capture session ----
log("connecting, reading initial menu...")
log(read_until("5) hang up"))
send_line("1")
out = read_until("5) hang up")
log("tap:", out)
P = Q = None
for ln in out.splitlines():
    ln = ln.strip()
    if ln.startswith("P 0x"):
        p = ln.split(); P = [int(p[1], 16), int(p[2], 16)]
    if ln.startswith("Q 0x"):
        p = ln.split(); Q = [int(p[1], 16), int(p[2], 16)]

leaked = []
for i in range(3):
    send_line("2")
    o = read_until("5) hang up")
    for ln in o.splitlines():
        ln = ln.strip()
        if ln.startswith("out 0x"):
            leaked.append(int(ln.split()[1], 16))
log("leaked:", [hex(x) for x in leaked])

send_line("3")
o = read_until("5) hang up")
log("call:", o)
G = B = None; ct1 = None
for ln in o.splitlines():
    ln = ln.strip()
    if ln.startswith("G 0x"): G = [int(x, 16) for x in ln.split()[1:3]]
    if ln.startswith("B 0x"): B = [int(x, 16) for x in ln.split()[1:3]]
    if ln.startswith("ct "): ct1 = ln.split()[1]

cap = {"P": [hex(x) for x in P], "Q": [hex(x) for x in Q],
       "leaked": [hex(x) for x in leaked],
       "G": [hex(x) for x in G] if G else None,
       "B": [hex(x) for x in B] if B else None, "ct1": ct1}
json.dump(cap, open(os.path.join(OUTDIR, "session_live2.json"), "w"), indent=1)
log("saved session_live2.json")

# ---- find small-multiple relation P = M*Q (M small, or its inverse) ----
px, py = P; qx, qy = Q

def k_search(target_pt, step_pt, max_k, label):
    tx, ty = target_pt; sx, sy = step_pt
    script = f"""
p256 = {P256};
b256 = {B256};
E = ellinit([0, 0, 0, Mod(-3, p256), Mod(b256, p256)]);
Tpt = [Mod({tx}, p256), Mod({ty}, p256)];
Spt = [Mod({sx}, p256), Mod({sy}, p256)];
{{
i = 0; found = 0; cur = [0];
while(i < {max_k} && found == 0,
  i = i + 1;
  cur = elladd(E, cur, Spt);
  if(lift(cur[1]) == {tx} && lift(cur[2]) == {ty}, found = i)
);
if(found, print("RELFOUND_{label}=", found), print("RELNONE_{label}"));
}}
"""
    out = run_gp(script, timeout=600)
    m = re.search(rf"RELFOUND_{label}=\s*(\d+)", out)
    return int(m.group(1)) if m else None

MAXK = 3000000
M = None
if tuple(P) == tuple(Q):
    M = 1
    log("P == Q, M=1")
else:
    # prior session: P = k*Q with k < 1e6 -> search that direction first
    k = k_search((px, py), (qx, qy), MAXK, "PKQ")
    log("P=k*Q search:", k)
    if k:
        M = k
    if M is None:
        k = k_search((qx, qy), (px, py), MAXK, "QKP2")
        log("Q=k*P search:", k)
        if k:
            M = pow(k, -1, N256)
log("multiplier M (P = M*Q):", M)
if M is None:
    log("ABORT: no relation found, not using signature budget")
    try:
        send_line("5")
    except Exception:
        pass
    s.close()
    sys.exit(2)

# ---- GP state recovery ----
script = f"""
p256 = {P256};
b256 = {B256};
E = ellinit([0, 0, 0, Mod(-3, p256), Mod(b256, p256)]);
Qpt = [Mod({qx}, p256), Mod({qy}, p256)];
M = {M};
leak1 = {leaked[0]};
leak2 = {leaked[1]};
leak3 = {leaked[2]};
{{
for (low = 0, 65535,
  x1 = (leak1 << 16) + low;
  if (x1 < p256,
    rhs = Mod(x1^3 - 3*x1 + b256, p256);
    if (issquare(rhs),
      y1 = sqrt(rhs);
      R1 = [Mod(x1, p256), y1];
      s2 = lift(ellmul(E, R1, M)[1]);
      R2 = ellmul(E, Qpt, s2);
      if (lift(R2[1]) >> 16 == leak2,
        s3 = lift(ellmul(E, R2, M)[1]);
        R3 = ellmul(E, Qpt, s3);
        if (lift(R3[1]) >> 16 == leak3,
          s4 = lift(ellmul(E, R3, M)[1]);
          R4 = ellmul(E, Qpt, s4);
          o4 = lift(R4[1]);
          s5 = lift(ellmul(E, R4, M)[1]);
          R5 = ellmul(E, Qpt, s5);
          o5 = lift(R5[1]);
          s6 = lift(ellmul(E, R5, M)[1]);
          R6 = ellmul(E, Qpt, s6);
          oc6 = lift(R6[1]);
          s7 = lift(ellmul(E, R6, M)[1]);
          R7 = ellmul(E, Qpt, s7);
          oc7 = lift(R7[1]);
          print("SURVIVOR low=", low);
          print("O4=", o4);
          print("O5=", o5);
          print("CK1=", oc6 >> 20);
          print("CK2=", oc7 >> 20);
        )
      )
    )
  )
);
print("RECOVERY_DONE");
}}
"""
out = run_gp(script, timeout=600)
survivors = []
for block in out.split("SURVIVOR"):
    if "CK1=" not in block:
        continue
    def grab(name):
        mm = re.search(rf"{name}=\s*(\d+)", block)
        return int(mm.group(1)) if mm else None
    survivors.append({"o4": grab("O4"), "o5": grab("O5"), "ck1": grab("CK1"), "ck2": grab("CK2")})
log("survivors:", survivors)
if len(survivors) != 1:
    log("ABORT: survivor count != 1, not using signature budget")
    try:
        send_line("5")
    except Exception:
        pass
    s.close()
    sys.exit(3)
ck1, ck2 = survivors[0]["ck1"], survivors[0]["ck2"]
json.dump({"M": str(M), **survivors[0]}, open(os.path.join(OUTDIR, "session_recovered2.json"), "w"), indent=1)
log("ck1=", ck1)
log("ck2=", ck2)

# ---- exactly two signatures ----
def sign(msg):
    send_line("4")
    o = read_until("leave your message for bob.")
    log(o)
    send_line(msg)
    o = read_until("5) hang up")
    log(o)
    d = {}
    for ln in o.splitlines():
        ln = ln.strip()
        if ln.startswith("msg "): d["msg_hex"] = ln.split()[1]
        if ln.startswith("r 0x"): d["r"] = ln.split()[1]
        if ln.startswith("s 0x"): d["s"] = ln.split()[1]
    return d

sig1 = sign("antfarm"); sig1["msg"] = "antfarm"; sig1["ck"] = ck1
sig2 = sign("antfarm2"); sig2["msg"] = "antfarm2"; sig2["ck"] = ck2
log("SIG1", sig1)
log("SIG2", sig2)
json.dump({"sig1": sig1, "sig2": sig2}, open(os.path.join(OUTDIR, "session_signed2.json"), "w"), indent=1)
try:
    send_line("5")
except Exception:
    pass
s.close()

# ---- HNP linear solve for d2 ----
eqs = []
for e in (sig1, sig2):
    r = int(e["r"], 0); sv = int(e["s"], 0); ck = int(e["ck"])
    h = int.from_bytes(hashlib.sha256(e["msg"].encode()).digest(), "big") % N256
    A = (sv * pow(2, 236, N256) - r * pow(2, 100, N256)) % N256
    Bv = (-r) % N256
    C = (h - sv * ck) % N256
    eqs.append((A, Bv, C))
(a1, b1, c1), (a2, b2, c2) = eqs
det = (a1 * b2 - a2 * b1) % N256
dinv = pow(det, -1, N256)
d_top = ((c1 * b2 - c2 * b1) * dinv) % N256
d_low = ((a1 * c2 - a2 * c1) * dinv) % N256
d2 = (d_top << 100) | d_low
log("d_top=", hex(d_top))
log("d_low=", hex(d_low))
log("d2=", hex(d2))
f2 = d2.to_bytes(32, "big").lstrip(b"\x00")
log("f2 bytes:", f2)
log("FLAG_CANDIDATE:", (F1_PART + f2).decode(errors="replace"))
print("DONE_FULL")
