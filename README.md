# Ironveil Systems -- Beacon

![banner](banner.jpeg)

**Difficulty: Master tier.** The fourth box of **Ironveil Systems**, a
new 8-tier reverse-engineering/cryptography game -- a separate ladder
from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service ("Beacon") that encrypts every message
with real AES-128-CTR -- but both the key *and* the starting counter
block (nonce) are fixed constants baked into the stripped binary, and
every single encryption call re-initializes the cipher from the exact
same pair. Reverse-engineer the binary (`objdump`/Ghidra/radare2) to
confirm the cipher mode and locate the key and nonce constants in
`.rodata`, then exploit the keystream reuse directly: get the service
to encrypt a message of your own choosing under the same (key, nonce)
pair it reuses for everything else, recover the keystream by XORing
your known plaintext against your own ciphertext, and use that
keystream to peel the encryption off a second, secret message the
service won't just hand you the plaintext of. No brute force, no key
recovery required for that step -- a reused CTR nonce is a one-time
pad used more than once, and that's always fatal. The recovered
message leaks a credential, used for an SSH foothold and a sudo/GTFOBins
(`find`) privilege escalation. 10 real flags, no decoys.

> "CTR mode is a one-time pad with extra steps. Reuse the pad and it
> stops mattering how good the cipher underneath it is." — see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/beacond.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-master-beacon/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-master-beacon:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7424:7424 -p 22:22 \
    ctf-boxes/ironveil-master-beacon:latest
```

You'll need a disassembler (Ghidra, radare2) or `objdump -d`/`-s` to
find the AES key and nonce constants and confirm which call argument
each one feeds (the dynamic-symbol PLT entries for the OpenSSL calls
survive `strip`, even though the binary's own local symbols don't),
and a way to speak the raw TCP protocol (`nc`, or a short Python
script) to request encryptions and recover plaintext via XOR -- no
exotic cryptanalysis, just careful bookkeeping of which bytes line up
with which.

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
