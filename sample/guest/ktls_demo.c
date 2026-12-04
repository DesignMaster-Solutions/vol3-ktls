/* ktls_demo <ns1|ns2>: benign kernel TLS population for the memory sample.
 *
 * Runs inside its own network namespace (the caller does `unshare -n`). Opens loopback TCP connections, attaches
 * the "tls" ULP and installs KNOWN test keys with setsockopt(SOL_TLS, TLS_TX/TLS_RX) on both ends, as a TLS library
 * does after its handshake. Then it sends known messages, reads some of them, and prints the truth: the keys it set,
 * what getsockopt(TLS_TX/TLS_RX) returns afterwards (the live IV and record sequence), each socket's inode and
 * addresses. Every payload is also written to /run/payload/<conn>-<c2s|s2c> so the caller can print its sha256.
 * The client and server processes stay alive (pause) so the sockets are in memory at dump time.
 * Keys are a fixed pattern generated here for the test; nothing leaves the loopback interface. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SOL_TLS
#define SOL_TLS 282
#endif

static const char *ns;

static void say(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
	va_end(ap);
	buf[n++] = '\n';
	if (write(1, buf, n) < 0)
		_exit(1);
}

static void die(const char *what)
{
	say("GUEST_FAILED %s %s: %s", ns, what, strerror(errno));
	exit(1);
}

static void hex(char *out, const unsigned char *p, int n)
{
	for (int i = 0; i < n; i++)
		sprintf(out + 2 * i, "%02x", p[i]);
	out[2 * n] = 0;
}

/* One direction of one connection. */
struct dir {
	int version, cipher;
	unsigned char seed; /* key/iv/salt pattern */
	uint64_t seq0;      /* first record sequence number */
};

struct conn {
	const char *name;
	int port;
	struct dir c2s, s2c; /* cipher 0 = direction not offloaded */
	int nopad;           /* server RX: TLS_RX_EXPECT_NO_PAD */
	struct dir fallback; /* used for both directions when the kernel refuses c2s.cipher (chacha on 5.10) */
	const char *c2s_msgs[4];
	int c2s_read;        /* how many of c2s_msgs the server reads; the rest stay queued */
	const char *s2c_msgs[3];
};

static char big[20000];

/* The populations. ns1: TLS 1.2 AES-GCM-128 client TX only / server RX only; TLS 1.3 AES-GCM-256 both ways.
 * ns2: TLS 1.3 ChaCha20-Poly1305 both ways (TLS 1.2 AES-GCM-256 where the kernel has no ChaCha), one message
 * left unread in the server's receive queue. */
static struct conn ns1_conns[] = {
	{"C1", 4431, {TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128, 0x10, 0}, {0}, 0, {0},
	 {"C1 client->server: GET /status HTTP/1.1\r\nHost: sample.test\r\n\r\n", "C1 client->server: second record, still TLS 1.2\n", 0},
	 2, {0}},
	{"C2", 4432, {TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_256, 0x20, 5}, {TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_256, 0x30, 5}, 1,
	 {0},
	 {"C2 client->server: TLS 1.3 hello after the handshake\n", big, 0},
	 2, {"C2 server->client: HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 0}},
};
static struct conn ns2_conns[] = {
	{"C3", 4433, {TLS_1_3_VERSION, TLS_CIPHER_CHACHA20_POLY1305, 0x40, 0}, {TLS_1_3_VERSION, TLS_CIPHER_CHACHA20_POLY1305, 0x50, 0}, 0,
	 {TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_256, 0x60, 0},
	 {"C3 client->server: job 1 of 3\n", "C3 client->server: job 2 of 3\n", "C3 client->server: job 3 of 3, never read by the server\n", 0},
	 2, {"C3 server->client: job 1 done\n", 0}},
};

static const char *vname(int v) { return v == TLS_1_2_VERSION ? "1.2" : "1.3"; }
static const char *cname(int c)
{
	switch (c) {
	case TLS_CIPHER_AES_GCM_128: return "aes-gcm-128";
	case TLS_CIPHER_AES_GCM_256: return "aes-gcm-256";
	case TLS_CIPHER_CHACHA20_POLY1305: return "chacha20-poly1305";
	}
	return "?";
}

/* Fill a crypto_info for this direction; returns its size. */
static int fill(union { struct tls12_crypto_info_aes_gcm_128 g128; struct tls12_crypto_info_aes_gcm_256 g256;
			struct tls12_crypto_info_chacha20_poly1305 cc; } *u, const struct dir *d,
		unsigned char **key, int *klen, unsigned char **iv, int *ivlen, unsigned char **salt, int *slen,
		unsigned char **seq)
{
	memset(u, 0, sizeof(*u));
	switch (d->cipher) {
	case TLS_CIPHER_AES_GCM_128:
		*key = u->g128.key; *klen = 16; *iv = u->g128.iv; *ivlen = 8; *salt = u->g128.salt; *slen = 4;
		*seq = u->g128.rec_seq; u->g128.info.version = d->version; u->g128.info.cipher_type = d->cipher; break;
	case TLS_CIPHER_AES_GCM_256:
		*key = u->g256.key; *klen = 32; *iv = u->g256.iv; *ivlen = 8; *salt = u->g256.salt; *slen = 4;
		*seq = u->g256.rec_seq; u->g256.info.version = d->version; u->g256.info.cipher_type = d->cipher; break;
	default:
		*key = u->cc.key; *klen = 32; *iv = u->cc.iv; *ivlen = 12; *salt = u->cc.salt; *slen = 0;
		*seq = u->cc.rec_seq; u->cc.info.version = d->version; u->cc.info.cipher_type = d->cipher; break;
	}
	for (int i = 0; i < *klen; i++) (*key)[i] = d->seed + i;
	for (int i = 0; i < *ivlen; i++) (*iv)[i] = (d->seed ^ 0xa0) + i;
	for (int i = 0; i < *slen; i++) (*salt)[i] = (d->seed ^ 0x0f) + i;
	for (int i = 0; i < 8; i++) (*seq)[i] = d->seq0 >> (56 - 8 * i);
	return d->cipher == TLS_CIPHER_AES_GCM_128 ? sizeof(u->g128) : d->cipher == TLS_CIPHER_AES_GCM_256 ? sizeof(u->g256) : sizeof(u->cc);
}

static void print_info(const char *tag, const char *conn, int fd, const char *dirn, const unsigned char *raw, int cipher)
{
	const struct tls_crypto_info *ci = (const void *)raw;
	char k[65], iv[25], s[9], q[17];
	const unsigned char *key, *ivp, *salt, *seq;
	int klen, ivlen, slen;
	if (cipher == TLS_CIPHER_AES_GCM_128) {
		const struct tls12_crypto_info_aes_gcm_128 *c = (const void *)raw;
		key = c->key; klen = 16; ivp = c->iv; ivlen = 8; salt = c->salt; slen = 4; seq = c->rec_seq;
	} else if (cipher == TLS_CIPHER_AES_GCM_256) {
		const struct tls12_crypto_info_aes_gcm_256 *c = (const void *)raw;
		key = c->key; klen = 32; ivp = c->iv; ivlen = 8; salt = c->salt; slen = 4; seq = c->rec_seq;
	} else {
		const struct tls12_crypto_info_chacha20_poly1305 *c = (const void *)raw;
		key = c->key; klen = 32; ivp = c->iv; ivlen = 12; salt = c->salt; slen = 0; seq = c->rec_seq;
	}
	hex(k, key, klen); hex(iv, ivp, ivlen); hex(s, salt, slen); hex(q, seq, 8);
	say("TRUTH %s ns=%s conn=%s pid=%d fd=%d dir=%s version=%s cipher=%s key=%s salt=%s iv=%s rec_seq=%s", tag, ns,
	    conn, getpid(), fd, dirn, vname(ci->version), cname(ci->cipher_type), k, s[0] ? s : "-", iv, q);
}

/* setsockopt the direction (TLS_TX or TLS_RX); returns the cipher used, 0 when the kernel refused it. */
static int set_dir(int fd, int opt, const char *conn, const struct dir *d)
{
	union { struct tls12_crypto_info_aes_gcm_128 g128; struct tls12_crypto_info_aes_gcm_256 g256;
		struct tls12_crypto_info_chacha20_poly1305 cc; } u;
	unsigned char *key, *iv, *salt, *seq;
	int klen, ivlen, slen;
	int len = fill((void *)&u, d, &key, &klen, &iv, &ivlen, &salt, &slen, &seq);
	if (setsockopt(fd, SOL_TLS, opt, &u, len) < 0) {
		say("TRUTH refused ns=%s conn=%s pid=%d fd=%d dir=%s cipher=%s errno=%d", ns, conn, getpid(), fd,
		    opt == TLS_TX ? "tx" : "rx", cname(d->cipher), errno);
		if (d->cipher != TLS_CIPHER_CHACHA20_POLY1305) /* only ChaCha may be missing (kernels before 5.11) */
			die("setsockopt SOL_TLS");
		return 0;
	}
	print_info("set", conn, fd, opt == TLS_TX ? "tx" : "rx", (void *)&u, d->cipher);
	return d->cipher;
}

static void ulp(int fd)
{
	if (setsockopt(fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) < 0)
		die("TCP_ULP tls");
}

static void sockline(const char *conn, const char *role, int fd)
{
	struct sockaddr_in l, r;
	socklen_t n = sizeof(l);
	struct stat st;
	char a[32], b[32];
	getsockname(fd, (void *)&l, &n);
	n = sizeof(r);
	getpeername(fd, (void *)&r, &n);
	fstat(fd, &st);
	inet_ntop(AF_INET, &l.sin_addr, a, sizeof(a));
	inet_ntop(AF_INET, &r.sin_addr, b, sizeof(b));
	say("TRUTH sock ns=%s conn=%s role=%s pid=%d fd=%d ino=%lu local=%s:%d remote=%s:%d", ns, conn, role, getpid(),
	    fd, (unsigned long)st.st_ino, a, ntohs(l.sin_port), b, ntohs(r.sin_port));
}

static void sendall(int fd, const char *m)
{
	size_t n = strlen(m), off = 0;
	while (off < n) {
		ssize_t w = send(fd, m + off, n - off, 0);
		if (w < 0)
			die("send");
		off += w;
	}
}

static void recvall(int fd, size_t n)
{
	char buf[4096];
	while (n) {
		ssize_t r = recv(fd, buf, n < sizeof(buf) ? n : sizeof(buf), 0);
		if (r <= 0)
			die("recv");
		n -= r;
	}
}

static void payload(const char *conn, const char *dir, const char *const *msgs)
{
	char path[64];
	snprintf(path, sizeof(path), "/run/payload/%s-%s", conn, dir);
	FILE *f = fopen(path, "w");
	if (!f)
		die("payload");
	for (; *msgs; msgs++)
		fputs(*msgs, f);
	fclose(f);
}

static void getopt_truth(const char *conn, int fd, int opt, int cipher)
{
	unsigned char raw[64];
	if (!cipher)
		return;
	/* the kernel wants the exact struct size of the cipher */
	socklen_t n = cipher == TLS_CIPHER_AES_GCM_128 ? sizeof(struct tls12_crypto_info_aes_gcm_128)
		    : cipher == TLS_CIPHER_AES_GCM_256 ? sizeof(struct tls12_crypto_info_aes_gcm_256)
		    : sizeof(struct tls12_crypto_info_chacha20_poly1305);
	if (getsockopt(fd, SOL_TLS, opt, raw, &n) < 0)
		die("getsockopt");
	print_info("getsockopt", conn, fd, opt == TLS_TX ? "tx" : "rx", raw, cipher);
}

/* sync: a byte through a pipe */
static void post(int p) { if (write(p, "x", 1) != 1) die("pipe"); }
static void wait1(int p) { char c; if (read(p, &c, 1) != 1) die("pipe"); }

int main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	ns = argv[1];
	struct conn *cs = strcmp(ns, "ns1") ? ns2_conns : ns1_conns;
	int nc = strcmp(ns, "ns1") ? 1 : 2;
	for (size_t i = 0; i < sizeof(big); i++)
		big[i] = (i % 64 == 63) ? '\n' : 'a' + (i / 64) % 26;
	big[sizeof(big) - 1] = 0;
	mkdir("/run/payload", 0755);

	int lfd[4];
	for (int i = 0; i < nc; i++) {
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(cs[i].port),
					.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		int one = 1;
		lfd[i] = socket(AF_INET, SOCK_STREAM, 0);
		setsockopt(lfd[i], SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(lfd[i], (void *)&a, sizeof(a)) < 0 || listen(lfd[i], 4) < 0)
			die("listen");
	}
	int s2c_pipe[2], c2s_pipe[2], done[2];
	if (pipe(s2c_pipe) || pipe(c2s_pipe) || pipe(done))
		die("pipe");

	pid_t srv = fork();
	if (srv < 0)
		die("fork");
	char name[16];
	snprintf(name, sizeof(name), "ktls-%s-%s", srv ? "cli" : "srv", ns + 2);
	prctl(PR_SET_NAME, name);

	if (srv == 0) { /* server */
		int fds[4], cip[4][2];
		for (int i = 0; i < nc; i++) {
			struct conn *c = &cs[i];
			fds[i] = accept(lfd[i], 0, 0);
			if (fds[i] < 0)
				die("accept");
			close(lfd[i]);
			ulp(fds[i]);
			cip[i][0] = c->c2s.cipher ? set_dir(fds[i], TLS_RX, c->name, &c->c2s) : 0;
			if (c->c2s.cipher && !cip[i][0] && c->fallback.cipher)
				cip[i][0] = set_dir(fds[i], TLS_RX, c->name, &c->fallback);
			struct dir s = c->s2c;
			if (s.cipher && c->fallback.cipher && cip[i][0] == c->fallback.cipher)
				s = c->fallback, s.seed ^= 0x08;
			cip[i][1] = s.cipher ? set_dir(fds[i], TLS_TX, c->name, &s) : 0;
			if (c->nopad && cip[i][0]) {
				int one = 1, rc = setsockopt(fds[i], SOL_TLS, TLS_RX_EXPECT_NO_PAD, &one, sizeof(one));
				say("TRUTH nopad ns=%s conn=%s pid=%d fd=%d rc=%d errno=%d", ns, c->name, getpid(), fds[i], rc,
				    rc ? errno : 0);
			}
			sockline(c->name, "server", fds[i]);
			post(s2c_pipe[1]); /* RX ready: the client may send */
			wait1(c2s_pipe[0]); /* client has sent everything */
			size_t want = 0;
			for (int m = 0; m < c->c2s_read; m++)
				want += strlen(c->c2s_msgs[m]);
			recvall(fds[i], want);
			for (int m = 0; c->s2c_msgs[m]; m++)
				sendall(fds[i], c->s2c_msgs[m]);
			if (c->s2c_msgs[0])
				payload(c->name, "s2c", c->s2c_msgs);
			say("TRUTH exchange ns=%s conn=%s pid=%d fd=%d read=%zu", ns, c->name, getpid(), fds[i], want);
			post(s2c_pipe[1]);
		}
		/* getsockopt copies the live IV/rec_seq over crypto_info: the C1 and C3 servers skip it, so their
		 * crypto_info keeps the setsockopt values and only the cipher_context has the live ones (C1 is TLS 1.2,
		 * whose explicit IV advances with every record; C3 has a record left unread). */
		for (int i = 0; i < nc; i++) {
			if (!strcmp(cs[i].name, "C1") || !strcmp(cs[i].name, "C3"))
				continue;
			getopt_truth(cs[i].name, fds[i], TLS_RX, cip[i][0]);
			getopt_truth(cs[i].name, fds[i], TLS_TX, cip[i][1]);
		}
		post(done[1]);
		for (;;)
			pause();
	}

	/* client */
	int fds[4], cip[4][2];
	for (int i = 0; i < nc; i++) {
		struct conn *c = &cs[i];
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(c->port),
					.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		close(lfd[i]);
		fds[i] = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(fds[i], (void *)&a, sizeof(a)) < 0)
			die("connect");
		ulp(fds[i]);
		cip[i][0] = c->c2s.cipher ? set_dir(fds[i], TLS_TX, c->name, &c->c2s) : 0;
		if (c->c2s.cipher && !cip[i][0] && c->fallback.cipher)
			cip[i][0] = set_dir(fds[i], TLS_TX, c->name, &c->fallback);
		struct dir s = c->s2c;
		if (s.cipher && c->fallback.cipher && cip[i][0] == c->fallback.cipher)
			s = c->fallback, s.seed ^= 0x08;
		cip[i][1] = s.cipher ? set_dir(fds[i], TLS_RX, c->name, &s) : 0;
		sockline(c->name, "client", fds[i]);
		wait1(s2c_pipe[0]);
		for (int m = 0; c->c2s_msgs[m]; m++)
			sendall(fds[i], c->c2s_msgs[m]);
		payload(c->name, "c2s", c->c2s_msgs);
		post(c2s_pipe[1]);
		wait1(s2c_pipe[0]);
		size_t want = 0;
		for (int m = 0; c->s2c_msgs[m]; m++)
			want += strlen(c->s2c_msgs[m]);
		recvall(fds[i], want);
		say("TRUTH exchange ns=%s conn=%s pid=%d fd=%d read=%zu", ns, c->name, getpid(), fds[i], want);
	}
	wait1(done[0]);
	for (int i = 0; i < nc; i++) {
		getopt_truth(cs[i].name, fds[i], TLS_TX, cip[i][0]);
		getopt_truth(cs[i].name, fds[i], TLS_RX, cip[i][1]);
	}
	/* The caller waits for this marker, then stops the capture; both processes stay alive. */
	say("TRUTH ready ns=%s client=%d server=%d", ns, getpid(), srv);
	int f = open("/run/ready", O_CREAT | O_WRONLY | O_APPEND, 0644);
	if (f >= 0) {
		if (write(f, ns, strlen(ns)) < 0 || write(f, "\n", 1) < 0)
			die("ready");
		close(f);
	}
	for (;;)
		pause();
}
