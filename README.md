# ANT Farm Writeup

**Platform:** niteCTF 2026 · **Category:** Cryptography · **Points:** 500

## Idea

The server gives you two points `P` and `Q` on P-256, and leaks the top
bits (`out >> 16`) of a PRNG based on them:

```text
s_next = x(s · P)
out    = x(s_next · Q)
```

The flag is split in two halves. The first half is encrypted with a
Tate-pairing shared secret. The second half is the ECDSA private key `d2`
behind the voicemail signatures, and every signature nonce has a
predictable part:

```text
k = ((d2 >> 100) << 236) + ck
```

So the plan is: recover the PRNG state from the leaks, predict `ck`,
decrypt the first half, then solve two linear equations from two
signatures to get the second half.

## Solution

### 1. Capture a session

Re-tap, intercept three times, and place a call:

```bash
python3 solve/antfarm_full.py <HOST> 1337
```

```text
P 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296 ...
Q 0x2c00db54974d6d76d20c4ee59dd882d6f8bdfe4fb7bbbb7f588cbe4fd32a109c ...
leaked: 0xb94cdae3..., 0x8d02bc01..., 0x907017f3...
```

### 2. Find the small relation

Adding `Q` to itself repeatedly until it hits `P` gives:

```text
P = 384772 · Q
```

Because of this relation, the next state can be computed from the current
output point alone: `s_next = x(384772 · R)` where `R` is the point with
`x = out`.

### 3. Recover the state

The first leak only gives the top 240 bits of `o1`, so I enumerated the
missing 16 bits (65536 candidates) and filtered them with the second and
third leaks. Exactly one candidate survived. From it I predicted all
future outputs, including the `ck` values for the next two signatures:

```text
CK1=16864183956292557856942314772411919664340408117373703087582697437265202
CK2=13693886709892498916044370122072934564080699625211435397544257910505079
```

### 4. Decrypt the first half (pairing)

`o4` and `o5` are hashed into the curve parameter `_a` and the scalar
`keph`. I rebuilt the anchor point `G` from `_a`, recovered the full `B`
point from its base coordinates, and computed:

```text
shared = e(G, warp(B))^keph
key    = SHA256(pack(shared))[:16]     # AES-CTR decrypts ct1
```

```text
f1 = b'nite{y0ur_rn6_b'
```

### 5. Two signatures → linear solve

I took the two signatures the server allows (`antfarm`, `antfarm2`) from
the same connection. With `ck` known, each signature is one linear
equation in `d_top = d2 >> 100` and `d_low`:

```text
s·k = h + d2·r (mod n),   k = (d_top<<236) + ck
```

Solving the 2×2 system modulo `n` gives `d2`, whose bytes are the second
half of the flag:

```text
f2 = b'3l0n65_70_7h3m}'
```

## Flag

```text
nite{y0ur_rn6_b3l0n65_70_7h3m}
```

## Solver files

All the code I used is in [`solve/`](solve/):

| File | What it does |
| --- | --- |
| `antfarm_full.py` | End-to-end solver: capture → relation search → state recovery → 2 signatures → HNP solve |
| `antfarm_client.py` | Interactive capture client (tap / intercept / call) |
| `antfarm_stage2.py` | Pure-Python pairing decrypt of the first half + HNP solver |
| `session_live2.json` | Captured public session values |
| `session_recovered2.json` | Predicted `ck1` / `ck2` values |
| `session_signed2.json` | The two signatures with their `ck` values |

Requirements: Python 3 + `cryptography` (see `requirements.txt`) and
PARI/GP (`gp`) for the relation search and the 2^16 enumeration.
