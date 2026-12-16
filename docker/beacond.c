/*
 * beacond -- Ironveil Systems "Beacon" encrypted-radio relay daemon, v1.
 * Rolled-in-house, same as everything else here: messages are
 * AES-128-CTR, with BOTH the key and the counter block (IV/nonce)
 * fixed constants baked into the binary at compile time. Every single
 * call to the encryption routine re-initializes the cipher from the
 * same key and the same starting counter block -- so any two messages
 * are encrypted under the byte-for-byte identical keystream.
 *
 * The bug: CTR mode is secure only if the (key, nonce) pair is never
 * reused. Reuse it and CTR degenerates into a one-time pad used more
 * than once -- XOR two ciphertexts produced under the same keystream
 * and the keystream cancels out, leaving just the XOR of the two
 * plaintexts. Anyone who can get this service to encrypt a message of
 * their own choosing (RELAY) can recover the keystream for those byte
 * offsets, then use it to peel the encryption off *any other* message
 * encrypted the same way (FETCH) -- no key recovery needed for that
 * attack at all. The key itself is a separate, independent weakness
 * (DIAG below) -- it is a fixed 16-byte literal sitting in .rodata,
 * never derived from anything and identical across every deployment.
 *
 * CTF_SECRET/CTF_BOX_ID are read once at startup and used to derive
 * flags via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7424
#define BLOCK 16
#define MAX_MSG 256

/* Fixed, in-binary AES-128 key. Never derived from CTF_SECRET or
 * anything else -- identical across every deployment of this image. */
static const unsigned char BEACON_KEY[16] = {
    0x4a, 0x2e, 0x91, 0x6b, 0x00, 0xd3, 0x77, 0x1c,
    0x88, 0x5f, 0x0a, 0x63, 0xee, 0x12, 0xab, 0x39
};

/* Fixed, in-binary CTR starting counter block ("nonce"). Re-used,
 * unchanged, for EVERY call to ctr_crypt() below -- this is the
 * actual exploitable bug: no per-message nonce, no counter that
 * advances between messages, nothing. */
static const unsigned char BEACON_IV[16] = {
    0x7c, 0x01, 0x4d, 0xf0, 0x33, 0x9e, 0x6a, 0x15,
    0xc8, 0x22, 0x5b, 0xaa, 0x90, 0x44, 0x1f, 0xd6
};

/* Left in from a pre-audit debug build -- never referenced by any
 * real logic, but still linked into .rodata, so `strings` on the
 * binary finds it with zero reversing required. The flag substring is
 * exactly 15 bytes ("HLC{" + 10 hex chars + "}"), same binary-patch
 * trick as keycycled/vaulttokend: entrypoint.sh patches it in place
 * once CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG =
    "cipher=aes-128-ctr key=static(.rodata) nonce=static(reused,never-advances) HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-master-beacon";
static time_t START_TIME;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

/* AES-128-CTR, fresh Init every call -> counter ALWAYS restarts at
 * BEACON_IV. Identical byte offsets across different calls therefore
 * use the identical keystream byte. This is the vulnerability. */
static void ctr_crypt(const unsigned char *in, size_t n, unsigned char *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, BEACON_KEY, BEACON_IV);
    EVP_EncryptUpdate(ctx, out, &len1, in, (int)n);
    EVP_EncryptFinal_ex(ctx, out + len1, &len2);
    EVP_CIPHER_CTX_free(ctx);
}

static void hex_encode(const unsigned char *bin, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + i * 2, "%02x", bin[i]);
    out[n * 2] = '\0';
}

static int hex_decode(const char *hex, unsigned char *out, size_t outsz) {
    size_t hl = strlen(hex);
    if (hl != outsz * 2) return -1;
    for (size_t i = 0; i < outsz; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    return 0;
}

static void handle_client(int fd) {
    char f1[64], f3[64], f4[64], f5[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    /* The secret ops message -- encrypted under the SAME (key, nonce)
     * pair as every RELAY call. This is the thing a player recovers
     * via the keystream-reuse attack, never via brute force. */
    char secret_msg[MAX_MSG];
    snprintf(secret_msg, sizeof(secret_msg),
        "BEACON OPS CHANNEL\nOperator: svc_beacon\nPassphrase: Nonce-Reuse-9@\nFlag: %s\n",
        f5);
    size_t secret_len = strlen(secret_msg);

    char banner[512];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL BEACON v1 ===\n"
        "Encrypted-radio relay daemon. Authorized staff only.\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, RELAY <message>, FETCH, DIAG <hex32>\n",
        f1);
    send_line(fd, banner);

    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[2048];
        char cmd[32] = {0}, arg[512] = {0};
        sscanf(buf, "%31s %511[^\n]", cmd, arg);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                -- service health + uptime\n"
                "RELAY <message>       -- relay-encrypt an arbitrary message (demo only)\n"
                "FETCH                 -- pull the latest encrypted ops beacon\n"
                "DIAG <hex32>          -- confirm the provisioned key (32 hex chars)\n");
        } else if (strcmp(cmd, "STATUS") == 0) {
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\nFlag: %s\n", uptime, f3);
        } else if (strcmp(cmd, "RELAY") == 0) {
            size_t alen = strlen(arg);
            if (alen == 0) {
                snprintf(reply, sizeof(reply), "ERR message required\n");
            } else if (alen > MAX_MSG) {
                snprintf(reply, sizeof(reply), "ERR message too long (max %d)\n", MAX_MSG);
            } else {
                unsigned char ct[MAX_MSG];
                ctr_crypt((unsigned char *)arg, alen, ct);
                char hex[MAX_MSG * 2 + 1];
                hex_encode(ct, alen, hex);
                snprintf(reply, sizeof(reply), "ciphertext: %s\n", hex);
            }
        } else if (strcmp(cmd, "FETCH") == 0) {
            unsigned char ct[MAX_MSG];
            ctr_crypt((unsigned char *)secret_msg, secret_len, ct);
            char hex[MAX_MSG * 2 + 1];
            hex_encode(ct, secret_len, hex);
            snprintf(reply, sizeof(reply), "ciphertext: %s\nlen: %zu\n", hex, secret_len);
        } else if (strcmp(cmd, "DIAG") == 0) {
            unsigned char guess[BLOCK];
            if (strlen(arg) != BLOCK * 2 || hex_decode(arg, guess, BLOCK) != 0) {
                snprintf(reply, sizeof(reply), "ERR usage: DIAG <32 hex chars>\n");
            } else if (memcmp(guess, BEACON_KEY, BLOCK) == 0) {
                snprintf(reply, sizeof(reply), "KEY CONFIRMED.\nFlag: %s\n", f4);
            } else {
                snprintf(reply, sizeof(reply), "ERR key mismatch\n");
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    START_TIME = time(NULL);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "beacond listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
