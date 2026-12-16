# Case File 4: Beacon

KeyCycle closed out with a note in the audit log: *the second-worst
thing in this stack, not the only one.* Wren Castellano didn't have to
look far for the worst. Beacon is the one piece of Ironveil's internal
stack that actually gets called "cryptography" out loud -- the relay
daemon behind the encrypted radio gear their field teams carry. Every
other service is "we rolled our own because it was faster." Beacon is
the one they're proud of.

It's AES. Real AES, in CTR mode, which is a perfectly good mode -- fast,
parallelizable, no padding to get wrong. Wren almost moved on. Then
they noticed that every single relayed message, from every connection,
produced ciphertext that lined up byte-for-byte with every other
message at the same offset, the instant the plaintexts matched. That
doesn't happen by accident in CTR mode. It happens when the same key
and the same starting counter block get handed to the cipher on every
single call, with nothing between messages that ever changes.

CTR mode is a stream cipher wearing a block cipher's clothes: keystream
out, XOR with your plaintext, done. That's exactly as safe as a
one-time pad, and exactly as broken the second the pad gets reused.
Wren didn't need Ironveil's key. They needed the daemon to encrypt one
message of their own choosing, under the same key and nonce it reuses
for everything else -- and once they had that, they had the keystream,
and the keystream opens anything else the daemon ever sent.

The key itself turned out to be sitting in the binary too, in plain
bytes, for anyone willing to read a disassembly instead of guessing.
Ironveil built this in-house because they didn't trust anyone else's
crypto. The audit was never about whether the math was right. AES is
math nobody needs to re-derive. It was about whether anyone had
checked how it was actually being used -- and nobody had.
