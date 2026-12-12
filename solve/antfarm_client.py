import hashlib, json, socket, ssl, sys

HOST = sys.argv[1] if len(sys.argv) > 1 else 'antfarm-d030e93ad2451726.challsa.nitectf.com'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1337
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = p - 3
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
FP = 0xa3d516db5363b3fbdb6144df52a6a6e7b620f8f2c435bb782f4ca2b027474d8b
ORD = 0x28f545b6d4d8ecfef6d85137d4a9a9b9ed883e3cb10d6ede0bd328ac09d1d363

def add(Pt, Qt):
    if Pt is None: return Qt
    if Qt is None: return Pt
    x1, y1 = Pt; x2, y2 = Qt
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)

def mul(k, Pt):
    k %= n
    R = None; B = Pt
    while k:
        if k & 1: R = add(R, B)
        B = add(B, B); k >>= 1
    return R

ctx = ssl._create_unverified_context()
s = ctx.wrap_socket(socket.create_connection((HOST, PORT), timeout=20), server_hostname=HOST)
s.settimeout(180)
buf = b''

def read_until(pat):
    global buf
    while pat.encode() not in buf:
        chunk = s.recv(4096)
        if not chunk: break
        buf += chunk
    i = buf.index(pat.encode()) + len(pat)
    out = buf[:i].decode(errors='replace'); buf = buf[i:]
    return out

def read_menu():
    return read_until('5) hang up')

def send_line(x):
    s.sendall((x + '\n').encode())

print(read_until('5) hang up'))
send_line('1')
out = read_until('5) hang up')
print(out)
lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
P = None; Q = None
for ln in lines:
    if ln.startswith('P 0x'):
        parts = ln.split(); P = [int(parts[1], 16), int(parts[2], 16)]
    if ln.startswith('Q 0x'):
        parts = ln.split(); Q = [int(parts[1], 16), int(parts[2], 16)]
send_line('2'); o = read_until('5) hang up'); print(o)
leaked = []
for i in range(3):
    if i:
        send_line('2'); o = read_until('5) hang up'); print(o)
    for ln in o.splitlines():
        ln = ln.strip()
        if ln.startswith('out 0x'):
            leaked.append(int(ln.split()[1], 16))
print('P', P); print('Q', Q); print('leaked', [hex(x) for x in leaked])
send_line('3'); o = read_until('5) hang up'); print(o)
G = B = None; ct1 = None
for ln in o.splitlines():
    ln = ln.strip()
    if ln.startswith('G 0x'): G = [int(x, 16) for x in ln.split()[1:3]]
    if ln.startswith('B 0x'): B = [int(x, 16) for x in ln.split()[1:3]]
    if ln.startswith('ct '): ct1 = ln.split()[1]
print('G', G); print('B', B); print('ct1', ct1)
print('Q==P ?', Q == P)
if Q != P:
    print('ABORT: Q != P, not using signature budget')
    send_line('5'); s.close(); sys.exit(2)
base = leaked[0] << 16
cur = mul(base, tuple(P))
survivors = []
for low in range(65536):
    if cur is not None and (cur[0] >> 16) == leaked[1]:
        s2 = base | low; s3 = cur[0]
        s4 = mul(s3, tuple(P))[0]
        if (s4 >> 16) == leaked[2]:
            survivors.append((s2, s3, s4)); print('survivor low', low)
    cur = add(cur, tuple(P))
print('survivors', len(survivors))
if len(survivors) != 1:
    print('ABORT: survivor count != 1, not using signature budget')
    send_line('5'); s.close(); sys.exit(3)
s2, s3, s4 = survivors[0]
seq = {2: s2, 3: s3, 4: s4}
for i in range(5, 9):
    seq[i] = mul(seq[i-1], tuple(P))[0]
o4 = seq[5]; o5 = seq[6]
_a = int.from_bytes(hashlib.sha256(o4.to_bytes(32, 'big')).digest(), 'big') % FP or 1
keph = int.from_bytes(hashlib.sha256(o5.to_bytes(32, 'big')).digest(), 'big') % ORD or 1
ck_next = seq[7] >> 20
print('o4', hex(o4)); print('o5', hex(o5)); print('_a', _a); print('keph', keph); print('ck_next', hex(ck_next))
send_line('4')
o = read_until('leave your message for bob.')
print(o)
send_line('antfarm')
o = read_until('5) hang up')
print(o)
sig2 = {}
for ln in o.splitlines():
    ln = ln.strip()
    if ln.startswith('msg '): sig2['msg_hex'] = ln.split()[1]
    if ln.startswith('r 0x'): sig2['r'] = ln.split()[1]
    if ln.startswith('s 0x'): sig2['s'] = ln.split()[1]
print('SIG2', sig2)
sig2b = {}
try:
    send_line('4')
    o = read_until('leave your message for bob.')
    print(o)
    send_line('antfarm2')
    o = read_until('5) hang up')
    print(o)
    for ln in o.splitlines():
        ln = ln.strip()
        if ln.startswith('msg '): sig2b['msg_hex'] = ln.split()[1]
        if ln.startswith('r 0x'): sig2b['r'] = ln.split()[1]
        if ln.startswith('s 0x'): sig2b['s'] = ln.split()[1]
except Exception as e:
    print('second sig attempt failed', e)
print('SIG2B', sig2b)
core = {'P': [hex(x) for x in P], 'Q': [hex(x) for x in Q], 'leaked': [hex(x) for x in leaked],
        'G': [hex(x) for x in G], 'B': [hex(x) for x in B], 'ct1': ct1,
        'o4': hex(o4), 'o5': hex(o5), '_a': _a, 'keph': keph, 'ck_sig_next': ck_next,
        'sig2': sig2,
        'sig_a': {'msg': 'antfarm', 'r': sig2.get('r'), 's': sig2.get('s'), 'ck': ck_next},
        'sig_b': ({'msg': 'antfarm2', 'r': sig2b.get('r'), 's': sig2b.get('s'), 'ck': seq[8] >> 20} if sig2b else {})}
json.dump(core, open('/media/sf_solves/nitectf_antfarm/session_fresh.json', 'w'), indent=1)
print('saved session_fresh.json')
try:
    send_line('5'); print(s.recv(4096).decode(errors='replace'))
except Exception as e:
    print('bye recv err', e)
s.close()
