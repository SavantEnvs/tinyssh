/*
 * tinysshd_session — an SSH client driver for fuzzing tinysshd's encrypted session.
 *
 *   tinysshd_session <input file> <keydir>
 *
 * A mutational fuzzer cannot get past chacha20-poly1305 by itself, so this driver plays the client:
 * it forks upstream's main_tinysshd() (as `tinysshnoneauthd`, so the "none" auth method is accepted
 * for the user the process runs as), connected over a socketpair to fd 0/1, completes a real
 * curve25519-sha256 key exchange with the server (strict KEX), and then encrypts the records of the
 * input file as client-to-server packets with tinyssh's own chacha20-poly1305 packet encoder.
 *
 * Input: a sequence of records  [u8 kind][u16 big-endian len][len bytes]
 *   kind % 3 == 0  the bytes are an SSH message payload: encrypted and sent as one packet
 *   kind % 3 == 1  the bytes are sent raw (garbage / truncated ciphertext)
 *   kind % 3 == 2  sends SSH_MSG_USERAUTH_REQUEST(user = this process's user, "ssh-connection",
 *                  "none"); the bytes are ignored (the user name is not known when seeds are made)
 * Everything is written in one go (several packets per server read), followed by a fixed trailer of
 * SSH_MSG_IGNORE packets (see below); then the client half-closes and drains the server's output
 * until it exits. A truncated record header ends the input.
 *
 * The server runs with `-e 'head -c 64'`, so every exec/shell request runs a harmless forced command
 * that reads at most 64 bytes of channel data and exits — the channel code still sees a live child,
 * its output, and a child that hangs up its input.
 *
 * Built with afl-clang-fast: AFL's coverage map is inherited by the forked server, so the server's
 * code is what gets measured. Each run is one process: no state survives between inputs. A server
 * killed by a signal (including a sanitizer report, made a SIGABRT by sanitizer_death) is re-raised
 * in this process.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "buf.h"
#include "crypto_hash_sha256.h"
#include "crypto_onetimeauth_poly1305.h"
#include "crypto_scalarmult_curve25519.h"
#include "crypto_stream_chacha20.h"
#include "main.h"
#include "packet.h"
#include "sshcrypto.h"

extern void chachapoly_packet_put(struct buf *);

static int fd = -1;

/* ASan and halting UBSan end a process with _exit(1) after their report (abort_on_error=0 is the
   default); in the forked server that would look like a normal exit. This callback runs after the
   report and turns it into SIGABRT, which the parent re-raises below. */
extern void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak)); /* weak: a build
   with SANITIZER_FLAGS= has no sanitizer runtime */
static void sanitizer_death(void) {
    signal(SIGABRT, SIG_DFL);
    abort();
}

static void fail(const char *why) {
    fprintf(stderr, "tinysshd_session: %s\n", why);
    exit(1); /* the server ended the handshake early: not an error of the server */
}

static void writeall(const unsigned char *x, size_t len) {
    while (len > 0) {
        ssize_t w = write(fd, x, len);
        if (w <= 0) fail("write to server failed");
        x += w;
        len -= (size_t) w;
    }
}

static void readall(unsigned char *x, size_t len) {
    while (len > 0) {
        ssize_t r = read(fd, x, len);
        if (r <= 0) fail("server closed the connection during the handshake");
        x += r;
        len -= (size_t) r;
    }
}

static unsigned long load32(const unsigned char *x) {
    return ((unsigned long) x[0] << 24) | ((unsigned long) x[1] << 16) |
           ((unsigned long) x[2] << 8) | (unsigned long) x[3];
}

static void store32(unsigned char *x, unsigned long u) {
    x[0] = u >> 24; x[1] = u >> 16; x[2] = u >> 8; x[3] = u;
}

/* plaintext binary packet (RFC 4253 6), before NEWKEYS */
static void sendplain(const unsigned char *payload, size_t len) {
    static unsigned char out[4096];
    size_t pad = 8 - ((5 + len) % 8);
    if (pad < 4) pad += 8;
    if (5 + len + pad > sizeof out) fail("plaintext packet too long");
    store32(out, 1 + len + pad);
    out[4] = pad;
    memcpy(out + 5, payload, len);
    memset(out + 5 + len, 0, pad);
    writeall(out, 5 + len + pad);
}

/* read one plaintext packet, return its payload length (payload copied to x) */
static size_t recvplain(unsigned char *x, size_t xmax) {
    static unsigned char in[65536];
    unsigned char h[4];
    unsigned long len;
    readall(h, 4);
    len = load32(h);
    if (len < 5 || len > sizeof in) fail("bad server packet length");
    readall(in, len);
    if (in[0] + 1 >= len) fail("bad server padding");
    len = len - 1 - in[0];
    if (len > xmax) fail("server packet too long");
    memcpy(x, in + 1, len);
    return len;
}

static void putstring(struct buf *b, const unsigned char *x, size_t len) {
    buf_putnum32(b, len);
    buf_put(b, x, len);
}

static const char clienthello[] = "SSH-2.0-OpenSSH_9.6 mayhem";

int main(int argc, char **argv) {
    static unsigned char input[1 << 20];
    static unsigned char ic[1024], is[8192], reply[8192], tmp[8192];
    static unsigned char hashspace[32768], kspace[256], payspace[65536 + 512];
    unsigned char vs[256];
    unsigned char csk[32], cpk[32], spk[32], k[32], h[32], key[64];
    size_t vslen = 0, iclen, islen, replylen, inlen = 0, pos;
    struct buf hb, kb, pb;
    int sv[2], in, st;
    pid_t pid;
    char *user = "root";
    struct passwd *pw;

    if (argc < 3) fail("usage: tinysshd_session <input file> <keydir>");
    in = open(argv[1], O_RDONLY);
    if (in == -1) fail("cannot open input");
    for (;;) {
        ssize_t r = read(in, input + inlen, sizeof input - inlen);
        if (r <= 0) break;
        inlen += (size_t) r;
    }
    close(in);

    signal(SIGPIPE, SIG_IGN);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1) fail("socketpair");
    pid = fork();
    if (pid == -1) fail("fork");
    if (pid == 0) {
        char *sargv[] = {"tinysshnoneauthd", "-v", "-e", "head -c 64", argv[2], 0};
        close(sv[0]);
        if (__sanitizer_set_death_callback) /* inherited by the server's own forks */
            __sanitizer_set_death_callback(sanitizer_death);
        if (dup2(sv[1], 0) == -1 || dup2(sv[1], 1) == -1) _exit(111);
        close(sv[1]);
        _exit(main_tinysshd(5, sargv, "tinysshnoneauthd"));
    }
    close(sv[1]);
    fd = sv[0];

    pw = getpwuid(geteuid());
    if (pw && pw->pw_name) user = pw->pw_name;

    /* --- hello */
    writeall((const unsigned char *) clienthello, strlen(clienthello));
    writeall((const unsigned char *) "\r\n", 2);
    for (;;) {
        unsigned char c;
        readall(&c, 1);
        if (c == '\n') break;
        if (vslen >= sizeof vs) fail("server hello too long");
        vs[vslen++] = c;
    }
    if (vslen > 0 && vs[vslen - 1] == '\r') --vslen;

    /* --- KEXINIT (fixed, strict KEX) */
    buf_init(&pb, payspace, sizeof payspace);
    buf_putnum8(&pb, 20);
    buf_putzerobytes(&pb, 16);
    buf_putstring(&pb, "curve25519-sha256,kex-strict-c-v00@openssh.com");
    buf_putstring(&pb, "ssh-ed25519");
    buf_putstring(&pb, "chacha20-poly1305@openssh.com");
    buf_putstring(&pb, "chacha20-poly1305@openssh.com");
    buf_putstring(&pb, "hmac-sha2-256");
    buf_putstring(&pb, "hmac-sha2-256");
    buf_putstring(&pb, "none");
    buf_putstring(&pb, "none");
    buf_putstring(&pb, "");
    buf_putstring(&pb, "");
    buf_putnum8(&pb, 0);
    buf_putnum32(&pb, 0);
    iclen = pb.len;
    memcpy(ic, pb.buf, iclen);
    sendplain(ic, iclen);
    islen = recvplain(is, sizeof is);
    if (islen < 1 || is[0] != 20) fail("expected server KEXINIT");

    /* --- KEXDH (fixed client key: the run depends only on the input) */
    memset(csk, 0x5a, sizeof csk);
    crypto_scalarmult_curve25519_base(cpk, csk);
    buf_purge(&pb);
    buf_putnum8(&pb, 30);
    putstring(&pb, cpk, 32);
    sendplain(pb.buf, pb.len);
    replylen = recvplain(reply, sizeof reply);
    if (replylen < 1 || reply[0] != 31) fail("expected KEXDH_REPLY");
    /* string K_S, string Q_S, string signature */
    pos = 1;
    if (pos + 4 > replylen) fail("short KEXDH_REPLY");
    {
        size_t kslen = load32(reply + pos);
        size_t kspos = pos;
        pos += 4 + kslen;
        if (pos + 4 > replylen || load32(reply + pos) != 32 || pos + 36 > replylen) fail("bad Q_S");
        memcpy(spk, reply + pos + 4, 32);
        if (crypto_scalarmult_curve25519(k, csk, spk) != 0) fail("bad server key");
        buf_init(&kb, kspace, sizeof kspace);
        buf_putsharedsecret(&kb, k, 32);
        buf_init(&hb, hashspace, sizeof hashspace);
        putstring(&hb, (const unsigned char *) clienthello, strlen(clienthello));
        putstring(&hb, vs, vslen);
        putstring(&hb, ic, iclen);
        putstring(&hb, is, islen);
        buf_put(&hb, reply + kspos, 4 + kslen); /* K_S, already a string */
        putstring(&hb, cpk, 32);
        putstring(&hb, spk, 32);
        buf_put(&hb, kb.buf, kb.len);
        crypto_hash_sha256(h, hb.buf, hb.len);
    }
    if (recvplain(tmp, sizeof tmp) != 1 || tmp[0] != 21) fail("expected NEWKEYS");
    tmp[0] = 21;
    sendplain(tmp, 1);

    /* client-to-server key 'C': HASH(K || H || "C" || session_id) extended once to 64 bytes */
    buf_init(&hb, hashspace, sizeof hashspace);
    buf_put(&hb, kb.buf, kb.len);
    buf_put(&hb, h, 32);
    buf_putnum8(&hb, 'C');
    buf_put(&hb, h, 32);
    crypto_hash_sha256(key, hb.buf, hb.len);
    buf_purge(&hb);
    buf_put(&hb, kb.buf, kb.len);
    buf_put(&hb, h, 32);
    buf_put(&hb, key, 32);
    crypto_hash_sha256(key + 32, hb.buf, hb.len);

    /* reuse tinyssh's own encoder for the client side: in this process `packet` is unused, so its
       "server" send state becomes the client-to-server direction */
    packet_init();
    sshcrypto_stream_xor = crypto_stream_chacha20_xor;
    sshcrypto_auth = crypto_onetimeauth_poly1305;
    sshcrypto_cipher_blockbytes = 8;
    sshcrypto_auth_bytes = crypto_onetimeauth_poly1305_BYTES;
    memcpy(packet.serverkey, key, 64);
    packet.sendpacketid = 0; /* strict KEX: sequence numbers restart after NEWKEYS */

    /* --- records */
    pos = 0;
    while (pos + 3 <= inlen) {
        unsigned char kind = input[pos];
        size_t len = ((size_t) input[pos + 1] << 8) | input[pos + 2];
        pos += 3;
        if (len > inlen - pos) len = inlen - pos;
        if (packet.sendbuf.len + len + 1024 > (size_t) packet.sendbuf.alloc) {
            writeall(packet.sendbuf.buf, packet.sendbuf.len);
            buf_purge(&packet.sendbuf);
        }
        switch (kind % 3) {
            case 0:
                buf_purge(&pb);
                buf_put(&pb, input + pos, len);
                if (pb.len == 0) buf_putnum8(&pb, 2); /* empty payload -> SSH_MSG_IGNORE */
                chachapoly_packet_put(&pb);
                break;
            case 1:
                buf_put(&packet.sendbuf, input + pos, len);
                break;
            default:
                buf_purge(&pb);
                buf_putnum8(&pb, 50);
                buf_putstring(&pb, user);
                buf_putstring(&pb, "ssh-connection");
                buf_putstring(&pb, "none");
                chachapoly_packet_put(&pb);
                break;
        }
        pos += len;
    }
    /* Trailer: 4 x 16 KB of SSH_MSG_IGNORE, more than one server read (TRANSPORT_PACKET_LIMIT).
       tinysshd processes buffered packets only after its next successful read, and dies on the read
       that returns EOF; without bytes left in the socket after user auth, the records that arrived
       together with the auth request would never be processed. */
    for (st = 0; st < 4; ++st) {
        if (packet.sendbuf.len + 16384 + 1024 > (size_t) packet.sendbuf.alloc) {
            writeall(packet.sendbuf.buf, packet.sendbuf.len);
            buf_purge(&packet.sendbuf);
        }
        buf_purge(&pb);
        buf_putnum8(&pb, 2);
        buf_putnum32(&pb, 16000);
        buf_putzerobytes(&pb, 16000);
        chachapoly_packet_put(&pb);
    }
    writeall(packet.sendbuf.buf, packet.sendbuf.len);
    shutdown(fd, SHUT_WR);
    while (read(fd, tmp, sizeof tmp) > 0) {}
    close(fd);
    if (waitpid(pid, &st, 0) == pid && WIFSIGNALED(st)) {
        /* the server crashed: make it this process's crash so the fuzzer sees it */
        signal(WTERMSIG(st), SIG_DFL);
        raise(WTERMSIG(st));
        abort();
    }
    return 0;
}
