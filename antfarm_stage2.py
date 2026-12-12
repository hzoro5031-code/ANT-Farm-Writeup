import hashlib, json, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FP = 0xa3d516db5363b3fbdb6144df52a6a6e7b620f8f2c435bb782f4ca2b027474d8b
ORD = 0x28f545b6d4d8ecfef6d85137d4a9a9b9ed883e3cb10d6ede0bd328ac09d1d363
COF = 4
P256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G256 = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

# ---------- Fp arithmetic ----------
def fsqrt(a):
    a %= FP
    if a == 0:
        return 0
    r = pow(a, (FP + 1) // 4, FP)
    return r if (r * r) % FP == a else None

def fsquare(a):
    a %= FP
    return a == 0 or pow(a, (FP - 1) // 2, FP) == 1

# ---------- Fp2 arithmetic: (a,b) = a + b*i, i^2=-1 ----------
def f2add(x, y): return ((x[0] + y[0]) % FP, (x[1] + y[1]) % FP)
def f2sub(x, y): return ((x[0] - y[0]) % FP, (x[1] - y[1]) % FP)
def f2neg(x): return ((-x[0]) % FP, (-x[1]) % FP)
def f2mul(x, y): return ((x[0]*y[0] - x[1]*y[1]) % FP, (x[0]*y[1] + x[1]*y[0]) % FP)
def f2inv(x):
    d = pow((x[0]*x[0] + x[1]*x[1]) % FP, -1, FP)
    return (x[0] * d % FP, (-x[1]) * d % FP)
def f2div(x, y): return f2mul(x, f2inv(y))
def f2pow(x, e):
    r = (1, 0); b = x
    while e:
        if e & 1: r = f2mul(r, b)
        b = f2mul(b, b); e >>= 1
    return r
def f2eq(x, y): return x[0] % FP == y[0] % FP and x[1] % FP == y[1] % FP
def f2is_square(x):
    a, b = x[0] % FP, x[1] % FP
    if a == 0 and b == 0: return True
    if b == 0:
        return fsquare(a) or fsquare((-a) % FP)
    n = (a*a + b*b) % FP
    if not fsquare(n): return False
    s = fsqrt(n)
    inv2 = (FP + 1) // 2
    return fsquare((a + s) * inv2 % FP) or fsquare((a - s) * inv2 % FP)
def f2sqrt(x):
    a, b = x[0] % FP, x[1] % FP
    if a == 0 and b == 0: return (0, 0)
    if b == 0:
        r = fsqrt(a)
        if r is not None: return (r, 0)
        return (0, fsqrt((-a) % FP))
    n = (a*a + b*b) % FP
    s = fsqrt(n)
    inv2 = (FP + 1) // 2
    for cand in ((a + s) * inv2 % FP, (a - s) * inv2 % FP):
        if fsquare(cand):
            x1 = fsqrt(cand)
            y1 = b * pow(2 * x1, -1, FP) % FP
            return (x1, y1)
    return None

# ---------- EC over Fp2: y^2 = x^3 + A x ----------
def ec_add(Pt, Qt, A):
    if Pt is None: return Qt
    if Qt is None: return Pt
    x1, y1 = Pt; x2, y2 = Qt
    if f2eq(x1, x2):
        if f2eq(f2add(y1, y2), (0, 0)): return None
        lam = f2div(f2add(f2mul((3, 0), f2mul(x1, x1)), (A, 0)), f2mul((2, 0), y1))
    else:
        lam = f2div(f2sub(y2, y1), f2sub(x2, x1))
    x3 = f2sub(f2sub(f2mul(lam, lam), x1), x2)
    y3 = f2sub(f2mul(lam, f2sub(x1, x3)), y1)
    return (x3, y3)

def ec_mul(k, Pt, A):
    R = None; B = Pt
    while k:
        if k & 1: R = ec_add(R, B, A)
        B = ec_add(B, B, A); k >>= 1
    return R

def anchor_candidates(Aint):
    A = Aint % FP
    x = 1
    while True:
        rhs_fp = (pow(x, 3, FP) + A * x) % FP
        rhs = (rhs_fp, 0)
        if f2is_square(rhs):
            y = f2sqrt(rhs)
            for sgn in (1, -1):
                yy = y if sgn == 1 else f2neg(y)
                Pt = ((x % FP, 0), yy)
                G = ec_mul(COF, Pt, A)
                if G is not None and ec_mul(ORD, G, A) is None:
                    yield G
            return
        x += 1

def warp(Pt):
    (x0, x1), (y0, y1) = Pt
    return (((-x0) % FP, (-x1) % FP), ((-y1) % FP, y0 % FP))

def line_eval(Apt, Bpt, Q, A):
    (ax, ay), (bx, by) = Apt, Bpt
    (qx, qy) = Q
    if f2eq(ax, bx) and f2eq(ay, by):
        lam = f2div(f2add(f2mul((3, 0), f2mul(ax, ax)), (A, 0)), f2mul((2, 0), ay))
    elif f2eq(ax, bx):
        return f2sub(qx, ax)
    else:
        lam = f2div(f2sub(by, ay), f2sub(bx, ax))
    return f2sub(f2sub(qy, ay), f2mul(lam, f2sub(qx, ax)))

def tate(Pt, Q, A):
    # Miller loop for Tate pairing e(Pt, Q), Pt of order ORD
    f = (1, 0); T = Pt
    bits = bin(ORD)[3:]
    for bit in bits:
        f = f2mul(f2mul(f, f), line_eval(T, T, Q, A))
        T = ec_add(T, T, A)
        if bit == '1':
            f = f2mul(f, line_eval(T, Pt, Q, A))
            T = ec_add(T, Pt, A)
    e = (FP * FP - 1) // ORD
    return f2pow(f, e)

def pack(shared):
    return shared[0].to_bytes(32, 'big') + shared[1].to_bytes(32, 'big')

# ---------- polynomial roots over Fp (degree<=3, Cantor-Zassenhaus-ish) ----------
def poly_mod_mul(a, b, modp_):
    if modp_ is None:
        r = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                r[i+j] = (r[i+j] + x * y) % FP
        return r
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i+j] = (r[i+j] + x * y) % FP
    # reduce mod modp_
    while len(r) >= len(modp_):
        coeff = r[-1]
        deg = len(r) - len(modp_)
        if coeff:
            for i in range(len(modp_)):
                r[deg+i] = (r[deg+i] - coeff * modp_[i]) % FP
        r.pop()
    while r and r[-1] == 0: r.pop()
    return r if r else [0]

def poly_mod_pow(base, e, modp_):
    result = [1]
    b = base[:]
    while e:
        if e & 1: result = poly_mod_mul(result, b, modp_)
        b = poly_mod_mul(b, b, modp_); e >>= 1
    return result

def poly_gcd(a, b):
    a = a[:]
    while b and any(b):
        # a mod b
        r = a[:]
        while len(r) >= len(b) and any(r):
            coeff = r[-1]
            deg = len(r) - len(b)
            if coeff:
                for i in range(len(b)):
                    r[deg+i] = (r[deg+i] - coeff * b[i]) % FP
            while r and r[-1] == 0: r.pop()
            if not r: r = [0]
        a, b = b, r
    return a

def poly_roots_fp(coeffs):
    # coeffs low->high, degree 1..3 over Fp; return roots in Fp
    p_ = coeffs[:]
    while len(p_) > 1 and p_[-1] == 0: p_.pop()
    if len(p_) == 2:
        return [(-p_[0]) * pow(p_[1], -1, FP) % FP]
    # g = gcd(poly, x^FP - x mod poly)
    xpoly = [0, 1]
    xp = poly_mod_pow(xpoly, FP, p_)
    xp[1] = (xp[1] - 1) % FP
    g = poly_gcd(p_, xp)
    # split g (product of distinct linear factors) via gcd with (x+t)^((FP-1)/2)-1
    roots = []
    def split(f):
        while len(f) > 1:
            found = False
            for t in range(1000):
                h = poly_mod_pow([t % FP, 1], (FP - 1) // 2, f)
                h[0] = (h[0] - 1) % FP
                d = poly_gcd(f, h)
                if 1 < len(d) < len(f):
                    # divide f by d
                    q = [0] * (len(f) - len(d) + 1)
                    r = f[:]
                    while len(r) >= len(d) and any(r):
                        coeff = r[-1] * pow(d[-1], -1, FP) % FP
                        deg = len(r) - len(d)
                        q[deg] = coeff
                        for i in range(len(d)):
                            r[deg+i] = (r[deg+i] - coeff * d[i]) % FP
                        while r and r[-1] == 0: r.pop()
                        if not r: r = [0]
                    split(d); split(q); found = True; break
            if not found:
                break
    split(g)
    # extract roots from linear factors recorded via recursion hack: re-derive by evaluating gcd factors
    # Simpler: collect roots by factoring g through repeated splitting stored globally
    return roots

def cubic_roots(coeffs):
    # coeffs [c0,c1,c2,c3]; find roots via gcd splitting with explicit recursion returning factors
    p_ = coeffs[:]
    while len(p_) > 1 and p_[-1] == 0: p_.pop()
    _inv_lead = pow(p_[-1], -1, FP)
    p_ = [c * _inv_lead % FP for c in p_]
    def divmod_poly(a, b):
        q = [0] * max(1, len(a) - len(b) + 1)
        r = a[:]
        while len(r) >= len(b) and any(r):
            coeff = r[-1] * pow(b[-1], -1, FP) % FP
            deg = len(r) - len(b)
            q[deg] = coeff
            for i in range(len(b)):
                r[deg+i] = (r[deg+i] - coeff * b[i]) % FP
            while r and r[-1] == 0: r.pop()
            if not r: r = [0]
        return q, r
    def gcd_poly(a, b):
        while b and any(b):
            _, r = divmod_poly(a, b)
            a, b = b, r
        return a
    xp = poly_mod_pow([0, 1], FP, p_)
    xp[1] = (xp[1] - 1) % FP
    g = gcd_poly(p_, xp)
    out = []
    def rec(f):
        if len(f) == 2:
            out.append((-f[0]) * pow(f[1], -1, FP) % FP); return
        if len(f) <= 1: return
        for t in range(5000):
            h = poly_mod_pow([t % FP, 1], (FP - 1) // 2, f)
            h[0] = (h[0] - 1) % FP
            d = gcd_poly(f, h)
            if 1 < len(d) < len(f):
                q, _ = divmod_poly(f, d)
                rec(d); rec(q); return
        out.append(None)
    rec(g)
    return [r for r in out if r is not None]

def recover_B(capB, Aint, Gbase_y):
    x0 = int(capB[0], 0) % FP; y0 = int(capB[1], 0) % FP; A = Aint % FP
    # cubic for u=x1^2: 4*y0^2*(y0^2 - x0^3 + 3*x0*u - A*x0) - u*(3*x0^2+A-u)^2 = 0
    # expand coefficients
    c0c = 4 * y0 * y0 * ((y0*y0 - pow(x0,3,FP) - A*x0) % FP) % FP
    # poly = c0c + 4*y0^2*3*x0*u - u*(K-u)^2, K=3x0^2+A
    K = (3*x0*x0 + A) % FP
    # -u*(K-u)^2 = -u*(K^2 -2Ku + u^2) = -K^2 u +2K u^2 - u^3
    coeffs = [c0c % FP,
              (12 * y0 * y0 * x0 - K*K) % FP,
              (2 * K) % FP,
              (-1) % FP]
    roots = cubic_roots(coeffs)
    print('u roots:', [hex(r) for r in roots])
    cands = []
    # subfield case: x1=y1=0 (B already in Fp subfield, base parts are full coords)
    Pt0 = ((x0, 0), (y0, 0))
    if f2eq(f2mul(Pt0[1], Pt0[1]), f2add(f2mul(f2mul(Pt0[0], Pt0[0]), Pt0[0]), f2mul((A, 0), Pt0[0]))) and ec_mul(ORD, Pt0, A) is None:
        cands.append(Pt0)
    for uu in roots:
        if not fsquare(uu): continue
        for x1 in [fsqrt(uu), (-fsqrt(uu)) % FP]:
            if x1 == 0: continue
            if y0 == 0: continue
            y1 = x1 * (3*x0*x0 + A - uu) % FP * pow(2*y0, -1, FP) % FP
            X = (x0, x1); Y = (y0, y1)
            # check on curve
            lhs = f2mul(Y, Y); rhs = f2add(f2mul(f2mul(X, X), X), f2mul((A, 0), X))
            if not f2eq(lhs, rhs): continue
            Pt = (X, Y)
            if ec_mul(ORD, Pt, A) is None:
                cands.append(Pt)
    # if multiple, keep those matching Gbase_y sign discrimination done by caller via subgroup+base checks
    return cands

def solve(cap, rec):
    _a = int(rec['_a']); keph = int(rec['keph'])
    Gcands = list(anchor_candidates(_a))
    G = None
    for gcand in Gcands:
        if gcand[1][0] % FP == int(cap['G'][1], 0) % FP and gcand[0][0] % FP == int(cap['G'][0], 0) % FP:
            G = gcand; break
    if G is None:
        G = Gcands[0]
        print('WARNING anchor sign base_y mismatch, using first candidate')
    print('G base:', G[0][0], G[1][0], 'expected:', cap['G'])
    Bcands = recover_B(cap['B'], _a, cap['G'][1])
    print('B candidates:', len(Bcands))
    results = []
    for B in Bcands:
        t = tate(G, warp(B), _a)
        for nm, sh in [('t^keph', f2pow(t, keph)), ('t^-keph', f2pow(t, (-keph) % ORD))]:
            key = hashlib.sha256(pack(sh)).digest()[:16]
            ct = bytes.fromhex(cap['ct1'])
            f1 = Cipher(algorithms.AES(key), modes.CTR(b'\x00'*16)).decryptor().update(ct)
            print(nm, 'key', key.hex(), 'f1', f1[:80])
            results.append((nm, key, f1))
    return results

def solve_hnp(cap):
    pairs = []
    if cap.get('sig_a') and cap.get('sig_b'):
        pairs = [cap['sig_a'], cap['sig_b']]
    elif cap.get('old_msg') and cap.get('sig2'):
        pairs = [{'msg': cap['old_msg'], 'r': cap['old_r'], 's': cap['old_s'], 'ck': cap['old_ck']}, cap['sig2']]
    if len(pairs) < 2:
        print('HNP skipped: need two signatures with cks')
        return None
    eqs = []
    for e in pairs[:2]:
        r = int(e['r'], 0); s = int(e['s'], 0); ck = int(e['ck'])
        h = int.from_bytes(hashlib.sha256(e['msg'].encode()).digest(), 'big') % N256
        A = (s * pow(2, 236, N256) - r * pow(2, 100, N256)) % N256
        Bv = (-r) % N256
        C = (h - s * ck) % N256
        eqs.append((A, Bv, C))
    (a1, b1, c1), (a2, b2, c2) = eqs
    det = (a1 * b2 - a2 * b1) % N256
    if det == 0:
        print('HNP singular matrix')
        return None
    dinv = pow(det, -1, N256)
    dtop = ((c1 * b2 - c2 * b1) * dinv) % N256
    dlow = ((a1 * c2 - a2 * c1) * dinv) % N256
    d2 = (dtop << 100) | dlow
    print('d_top', hex(dtop))
    print('d_low', hex(dlow))
    print('d2', hex(d2))
    print('f2_32B', d2.to_bytes(32, 'big').hex())
    return d2

def selftest():
    _a = 987654321
    Gcands = list(anchor_candidates(_a))
    print('anchor candidates:', len(Gcands))
    G = Gcands[0]
    dB = 0x1234567890abcdef1234567890abcdef12345678
    B = ec_mul(dB, G, _a)
    keph = 987654321
    u = tate(G, warp(G), _a)
    shared_server = f2pow(u, (dB * keph) % ORD)
    key_server = hashlib.sha256(pack(shared_server)).digest()[:16]
    f1 = b'nite{selftest_flag_123}'
    ct = Cipher(algorithms.AES(key_server), modes.CTR(b'\x00'*16)).encryptor().update(f1)
    cap = {'G': [hex(G[0][0]), hex(G[1][0])], 'B': [hex(B[0][0]), hex(B[1][0])], 'ct1': ct.hex()}
    rec = {'_a': _a, 'keph': keph}
    res = solve(cap, rec)
    ok = any(r[2] == f1 for r in res)
    print('SELFTEST', 'PASS' if ok else 'FAIL')

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'selftest':
        selftest()
    else:
        cap = json.load(open(sys.argv[1])); rec = json.load(open(sys.argv[2]))
        for nm, key, f1 in solve(cap, rec):
            print('RESULT', nm, key.hex(), f1)
        solve_hnp(cap)
