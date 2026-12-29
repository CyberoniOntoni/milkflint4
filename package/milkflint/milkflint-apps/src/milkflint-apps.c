/*
 * milkflint-apps: names the application of a connection from copies of its
 * first packets, for the traffic counter (nlbwmon).
 *
 * The firewall sends the copies to a netlink log group (NFLOG). The packets
 * themselves never wait for this program. It tells nlbwmon only the kernel's
 * id of a connection and the number of its application. It reads data from the
 * internet, so it gives up root, the files and the network before the first
 * packet.
 *
 * SPDX-License-Identifier: MIT
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/seccomp.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_log.h>

#include <ndpi_api.h>

#define MAX_PACKETS 16		/* per connection, as many as the firewall copies */
#define MAX_FLOWS 4096		/* read at the same time, 1.4 kB each */
#define IDLE_MS 3000		/* then the name comes from what was seen */
#define COPY_BYTES 4096		/* two packets merged by GRO hold a TLS hello */
#define BUCKETS 4096
#define DONE 65536
#define DONE_MS 60000		/* silent for so long: the id may be of a new connection */
#define MAX_PENDING 1024

/* as in nlbwmon's apps.h */
#define APP_MSG_MAGIC 0x4d4b4131
struct app_msg {
	uint32_t magic;
	uint32_t ct_id;
	uint16_t app;
	uint16_t reserved;
};

struct flow {
	struct flow *next;		/* in its bucket */
	struct flow *older, *newer;	/* by last packet */
	uint32_t id;
	uint32_t packets;
	uint32_t ports;			/* of both ends, and what they talk */
	uint8_t proto, version;
	bool data;			/* more than the opening of a TCP connection */
	uint64_t seen;
	struct ndpi_flow_struct *ndpi;
};

static struct ndpi_detection_module_struct *ndpi;
static struct flow *buckets[BUCKETS], *oldest, *newest;
static unsigned int flows;
/* the last connection of each slot that was read, or that waits: it was opened,
 * and has sent nothing yet */
static struct { uint32_t id, seen; bool waits; } done[DONE];
static struct app_msg pending[MAX_PENDING];
static unsigned int n_pending;
static const char *sock_name;
static int out = -1;
static bool verbose;
static volatile sig_atomic_t stop;

static void die(const char *what)
{
	fprintf(stderr, "milkflint-apps: %s: %s\n", what, strerror(errno));
	exit(1);
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Ways to carry data, not applications: these stay under their port. */
static bool is_carrier(uint16_t p)
{
	switch (p) {
	case NDPI_PROTOCOL_UNKNOWN:
	case NDPI_PROTOCOL_TLS:
	case NDPI_PROTOCOL_DTLS:
	case NDPI_PROTOCOL_QUIC:
	case NDPI_PROTOCOL_HTTP:
	case NDPI_PROTOCOL_HTTP2:
	case NDPI_PROTOCOL_HTTP_CONNECT:
	case NDPI_PROTOCOL_HTTP_PROXY:
	case NDPI_PROTOCOL_DNS:
		return true;
	}
	return false;
}

static uint16_t app_of(ndpi_protocol p)
{
	if (!is_carrier(p.proto.app_protocol))
		return p.proto.app_protocol;
	if (!is_carrier(p.proto.master_protocol))
		return p.proto.master_protocol;
	return 0;
}

/* ---- to nlbwmon ---- */

static void flush_names(void)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	unsigned int sent = 0;

	while (sent < n_pending) {
		unsigned int n = n_pending - sent > 256 ? 256 : n_pending - sent;

		if (out < 0) {
			out = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_name);
			if (out < 0 || connect(out, (struct sockaddr *)&sun, sizeof(sun))) {
				if (out >= 0)
					close(out);
				out = -1;
				break;
			}
		}
		if (send(out, pending + sent, n * sizeof(pending[0]), MSG_NOSIGNAL) < 0) {
			if (errno == EINTR)
				continue;
			/* nlbwmon is busy, or it was restarted: again later */
			if (errno != EAGAIN && errno != ENOBUFS) {
				close(out);
				out = -1;
			}
			break;
		}
		sent += n;
	}
	n_pending -= sent;
	memmove(pending, pending + sent, n_pending * sizeof(pending[0]));
}

static void send_name(uint32_t id, uint16_t app)
{
	if (n_pending == MAX_PENDING) {
		memmove(pending, pending + 1, (MAX_PENDING - 1) * sizeof(pending[0]));
		n_pending--;
	}
	pending[n_pending++] = (struct app_msg){ APP_MSG_MAGIC, id, app, 0 };
}

/* ---- connections ---- */

static unsigned int slot(uint32_t id, unsigned int n)
{
	return (id * 2654435761u) >> 8 & (n - 1);
}

static void set_done(uint32_t id, uint64_t now)
{
	done[slot(id, DONE)].id = id;
	done[slot(id, DONE)].seen = now;
	done[slot(id, DONE)].waits = false;
}

static bool is_done(uint32_t id, uint64_t now)
{
	return done[slot(id, DONE)].id == id && !done[slot(id, DONE)].waits &&
	       (uint32_t)now - done[slot(id, DONE)].seen < DONE_MS;
}

static bool is_waiting(uint32_t id)
{
	return done[slot(id, DONE)].id == id && done[slot(id, DONE)].waits;
}

static void unlink_age(struct flow *f)
{
	*(f->older ? &f->older->newer : &oldest) = f->newer;
	*(f->newer ? &f->newer->older : &newest) = f->older;
}

static void link_newest(struct flow *f)
{
	f->older = newest;
	f->newer = NULL;
	*(newest ? &newest->newer : &oldest) = f;
	newest = f;
}

static void forget(struct flow *f)
{
	struct flow **at = &buckets[slot(f->id, BUCKETS)];

	while (*at != f)
		at = &(*at)->next;
	*at = f->next;
	unlink_age(f);
	ndpi_flow_free(f->ndpi);
	free(f);
	flows--;
}

static void finish(struct flow *f, ndpi_protocol p)
{
	uint16_t app = app_of(p);

	if (app)
		send_name(f->id, app);
	if (verbose)
		printf("%u %s after %u\n", ntohl(f->id),
		       app ? ndpi_get_proto_name(ndpi, app) : "-", f->packets);

	set_done(f->id, f->seen);
	forget(f);
}

static void give_up(struct flow *f)
{
	/* opened ahead of time: its name comes with its first data */
	if (!f->data) {
		set_done(f->id, f->seen);
		done[slot(f->id, DONE)].waits = true;
		forget(f);
		return;
	}
	finish(f, ndpi_detection_giveup(ndpi, f->ndpi));
}

/* The packet, of which only the start may be here, says it is as long as this.
 * Only plain TCP and UDP: nDPI must see the same protocol as the kernel. */
static bool fit_length(uint8_t *p, size_t len, uint8_t *proto, size_t *l4)
{
	if (len >= sizeof(struct iphdr) && p[0] >> 4 == 4) {
		struct iphdr *h = (struct iphdr *)p;

		if (h->ihl < 5 || ntohs(h->frag_off) & 0x3fff)
			return false;
		if (ntohs(h->tot_len) > len)
			h->tot_len = htons(len);
		*proto = h->protocol;
		*l4 = h->ihl * 4;
	} else if (len >= sizeof(struct ip6_hdr) && p[0] >> 4 == 6) {
		struct ip6_hdr *h = (struct ip6_hdr *)p;

		if (ntohs(h->ip6_plen) > len - sizeof(*h) || !h->ip6_plen)
			h->ip6_plen = htons(len - sizeof(*h));
		*proto = h->ip6_nxt;
		*l4 = sizeof(*h);
	} else {
		return false;
	}
	return (*proto == IPPROTO_TCP && len >= *l4 + 20) ||
	       (*proto == IPPROTO_UDP && len >= *l4 + 8);
}

static void packet(uint32_t id, bool reply, uint8_t *p, size_t len, uint64_t now)
{
	struct ndpi_flow_input_info info = {
		.in_pkt_dir = reply ? NDPI_IN_PKT_DIR_S_TO_C : NDPI_IN_PKT_DIR_C_TO_S,
		.seen_flow_beginning = NDPI_FLOW_BEGINNING_SEEN,
	};
	struct flow *f;
	ndpi_protocol r;
	uint8_t proto;
	uint16_t port[2];
	uint32_t ports;
	size_t l4;
	bool data, waited;

	if (len > UINT16_MAX || !fit_length(p, len, &proto, &l4))
		return;
	if (is_done(id, now)) {
		set_done(id, now);
		return;
	}

	data = proto == IPPROTO_UDP || len > l4 + (p[l4 + 12] >> 4) * 4;
	waited = is_waiting(id);
	if (waited && !data)
		return;

	memcpy(port, p + l4, sizeof(port));
	ports = (uint32_t)port[reply] << 16 | port[!reply];

	for (f = buckets[slot(id, BUCKETS)]; f && f->id != id; f = f->next)
		;
	if (!f) {
		/* a TCP connection that was there before: its start is gone */
		if (proto == IPPROTO_TCP && !waited && !(p[l4 + 13] & 0x02)) {
			set_done(id, now);
			return;
		}
		if (flows >= MAX_FLOWS)
			give_up(oldest);
		f = calloc(1, sizeof(*f));
		if (!f)
			return;
		f->ndpi = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
		if (!f->ndpi) {
			free(f);
			return;
		}
		memset(f->ndpi, 0, SIZEOF_FLOW_STRUCT);
		f->id = id;
		f->ports = ports;
		f->proto = proto;
		f->version = p[0] >> 4;
		f->next = buckets[slot(id, BUCKETS)];
		buckets[slot(id, BUCKETS)] = f;
		flows++;
	} else {
		if (f->proto != proto || f->version != p[0] >> 4 || f->ports != ports)
			return;
		unlink_age(f);
	}
	link_newest(f);
	f->data |= data;
	f->seen = now;
	f->packets++;

	r = ndpi_detection_process_packet(ndpi, f->ndpi, p, len, now, &info);
	if (r.state >= NDPI_STATE_MONITORING && app_of(r))
		finish(f, r);
	else if (f->packets >= MAX_PACKETS)
		give_up(f);
}

/* ---- from the kernel ---- */

static void put_attr(uint8_t *buf, size_t *len, uint16_t type, const void *data, size_t n)
{
	struct nlattr *a = (struct nlattr *)(buf + *len);

	a->nla_type = type;
	a->nla_len = NLA_HDRLEN + n;
	memcpy((uint8_t *)a + NLA_HDRLEN, data, n);
	*len += NLA_ALIGN(a->nla_len);
}

static void configure(int fd, uint16_t group, uint16_t type, const void *data, size_t n)
{
	uint8_t buf[256] __attribute__((aligned(4))) = { 0 };
	struct nlmsghdr *h = (struct nlmsghdr *)buf;
	struct nfgenmsg *g = (struct nfgenmsg *)(buf + NLMSG_HDRLEN);
	size_t len = NLMSG_LENGTH(sizeof(*g));
	ssize_t got;

	g->version = NFNETLINK_V0;
	g->res_id = htons(group);
	put_attr(buf, &len, type, data, n);
	h->nlmsg_len = len;
	h->nlmsg_type = NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_CONFIG;
	h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	if (send(fd, buf, len, 0) < 0)
		die("netlink");

	/* the answer, between packets that come already */
	for (;;) {
		uint8_t ans[16384] __attribute__((aligned(4)));

		got = recv(fd, ans, sizeof(ans), 0);
		if (got < 0 && (errno == EINTR || errno == ENOBUFS))
			continue;
		if (got < 0)
			die("netlink");
		h = (struct nlmsghdr *)ans;
		if (NLMSG_OK(h, (size_t)got) && h->nlmsg_type == NLMSG_ERROR) {
			errno = -((struct nlmsgerr *)NLMSG_DATA(h))->error;
			if (errno)
				die("log group");
			return;
		}
	}
}

static int open_log(uint16_t group)
{
	struct nfulnl_msg_config_cmd cmd = { NFULNL_CFG_CMD_BIND };
	struct nfulnl_msg_config_mode mode = { htonl(COPY_BYTES), NFULNL_COPY_PACKET, 0 };
	uint16_t flags = htons(NFULNL_CFG_F_CONNTRACK);
	uint32_t timeout = htonl(5);	/* in 1/100 s, to hand over what waits */
	int size = 4 << 20;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);

	if (fd < 0)
		die("netlink");
	setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size));
	configure(fd, group, NFULA_CFG_CMD, &cmd, sizeof(cmd));
	configure(fd, group, NFULA_CFG_MODE, &mode, sizeof(mode));
	configure(fd, group, NFULA_CFG_FLAGS, &flags, sizeof(flags));
	configure(fd, group, NFULA_CFG_TIMEOUT, &timeout, sizeof(timeout));
	return fd;
}

static void parse_attrs(struct nlattr **tb, int max, void *data, int len)
{
	struct nlattr *a = data;

	memset(tb, 0, (max + 1) * sizeof(*tb));
	while (len >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN && a->nla_len <= len) {
		int type = a->nla_type & NLA_TYPE_MASK;
		int step = NLA_ALIGN(a->nla_len);

		if (type <= max)
			tb[type] = a;
		len -= step;
		a = (struct nlattr *)((uint8_t *)a + step);
	}
}

#define DATA(a) ((void *)((uint8_t *)(a) + NLA_HDRLEN))
#define LEN(a) ((a)->nla_len - NLA_HDRLEN)

static void read_messages(uint8_t *buf, ssize_t got, uint64_t now)
{
	struct nlattr *tb[NFULA_MAX + 1], *ct[CTA_MAX + 1];
	struct nlmsghdr *h;
	uint32_t id, info;

	for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, got); h = NLMSG_NEXT(h, got)) {
		if (h->nlmsg_type != (NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_PACKET) ||
		    h->nlmsg_len < NLMSG_SPACE(sizeof(struct nfgenmsg)))
			continue;
		parse_attrs(tb, NFULA_MAX, (uint8_t *)NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(struct nfgenmsg)),
			    h->nlmsg_len - NLMSG_SPACE(sizeof(struct nfgenmsg)));
		if (!tb[NFULA_CT] || !tb[NFULA_CT_INFO] || !tb[NFULA_PAYLOAD] ||
		    LEN(tb[NFULA_CT_INFO]) < 4)
			continue;
		parse_attrs(ct, CTA_MAX, DATA(tb[NFULA_CT]), LEN(tb[NFULA_CT]));
		if (!ct[CTA_ID] || LEN(ct[CTA_ID]) < 4)
			continue;
		memcpy(&id, DATA(ct[CTA_ID]), 4);
		memcpy(&info, DATA(tb[NFULA_CT_INFO]), 4);
		/* IP_CT_IS_REPLY and up are packets of the answer */
		packet(id, ntohl(info) >= 3, DATA(tb[NFULA_PAYLOAD]), LEN(tb[NFULA_PAYLOAD]), now);
	}
}

/* ---- start ---- */

static void start_ndpi(void)
{
	/* only the name is wanted: no fingerprints, risks or other details */
	static const char *const off[] = {
		"flow_risk.any", "flow_risk.any.info", "metadata.tcp_fingerprint",
		"metadata.ndpi_fingerprint", "metadata.ndpi_server_fingerprint",
	};
	unsigned int i;

	ndpi = ndpi_init_detection_module(NULL, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
	if (!ndpi) {
		errno = ENOMEM;
		die("nDPI");
	}
	for (i = 0; i < sizeof(off) / sizeof(off[0]); i++)
		if (ndpi_set_config(ndpi, NULL, off[i], "disable") != NDPI_CFG_OK)
			fprintf(stderr, "milkflint-apps: nDPI has no setting %s\n", off[i]);
	/* the address may tell an application, the port alone does not */
	ndpi_set_config(ndpi, NULL, "dpi.guess_on_giveup", "0x02");
	if (ndpi_finalize_initialization(ndpi)) {
		errno = EINVAL;
		die("nDPI");
	}
}

static void give_up_rights(const char *dir, const char *user)
{
	struct rlimit core = { 0, 0 }, memory = { 128 << 20, 128 << 20 };
	struct passwd *pw = getpwnam(user);

	if (!pw || !pw->pw_uid) {
		errno = EINVAL;
		die(user);
	}
	if (unshare(CLONE_NEWNET | CLONE_NEWIPC))
		die("unshare");
	if (chroot(dir) || chdir("/"))
		die(dir);
	if (setgroups(0, NULL) || setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid))
		die("setuid");
	if (setuid(0) == 0)
		_exit(1);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("no_new_privs");
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	setrlimit(RLIMIT_CORE, &core);
	setrlimit(RLIMIT_DATA, &memory);
}

#if defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#endif

/* From here on only what the main loop needs. Anything else is an error for
 * the program, not its end. A kernel without this has the rest of the walls. */
static void only_needed_calls(void)
{
#ifdef ARCH
	static const int allowed[] = {
		SYS_recvfrom, SYS_sendto, SYS_socket, SYS_connect, SYS_close, SYS_ppoll,
#ifdef SYS_poll
		SYS_poll,
#endif
		SYS_write, SYS_writev, SYS_clock_gettime, SYS_brk, SYS_mmap, SYS_munmap,
		SYS_mremap, SYS_mprotect, SYS_madvise, SYS_futex, SYS_restart_syscall,
		SYS_rt_sigreturn, SYS_rt_sigprocmask, SYS_getpid, SYS_gettid, SYS_tkill,
		SYS_tgkill, SYS_exit, SYS_exit_group,
	};
	enum { N = sizeof(allowed) / sizeof(allowed[0]) };
	struct sock_filter code[N + 7];
	struct sock_fprog prog = { .filter = code };
	unsigned int i, n = 0;

#define LOAD(field) (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define IF(value, yes, no) (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no)
#define RETURN(what) (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, what)
	code[n++] = LOAD(arch);
	code[n++] = IF(ARCH, 1, 0);
	code[n++] = RETURN(SECCOMP_RET_KILL_PROCESS);
	code[n++] = LOAD(nr);
	for (i = 0; i < N; i++)
		code[n++] = IF(allowed[i], N - i, 0);
	code[n++] = RETURN(SECCOMP_RET_ERRNO | EPERM);
	code[n++] = RETURN(SECCOMP_RET_ALLOW);
	prog.len = n;
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0))
		fprintf(stderr, "milkflint-apps: no system call filter: %s\n", strerror(errno));
#endif
}

/* The library's name, or the one people know. Parts of an application have
 * its name, so that the statistics have one line for it. */
static const char *shown_name(uint16_t app)
{
	static const char *const names[][2] = {
		{ "AWS_API_Gateway", "Amazon AWS" }, { "AWS_Cloudfront", "Amazon AWS" },
		{ "AWS_Cognito", "Amazon AWS" }, { "AWS_DynamoDB", "Amazon AWS" },
		{ "AWS_EC2", "Amazon AWS" }, { "AWS_EMR", "Amazon AWS" },
		{ "AWS_Kinesis", "Amazon AWS" }, { "AWS_S3", "Amazon AWS" },
		{ "AmazonAWS", "Amazon AWS" }, { "AmazonAlexa", "Amazon Alexa" },
		{ "AmazonVideo", "Prime Video" }, { "AmongUs", "Among Us" },
		{ "AppleSiri", "Siri" }, { "AppleStore", "App Store" },
		{ "AppleTVPlus", "Apple TV+" }, { "AppleiCloud", "iCloud" },
		{ "AppleiTunes", "iTunes" }, { "ApplePush", "Apple push messages" },
		{ "CharacterAI", "Character.AI" }, { "CloudflareWarp", "Cloudflare WARP" },
		{ "CoD_Mobile", "Call of Duty: Mobile" }, { "DiscordCall", "Discord" },
		{ "DisneyPlus", "Disney+" }, { "DoH_DoT", "Encrypted DNS" },
		{ "Dota2", "Dota 2" }, { "ElectronicArts", "Electronic Arts" },
		{ "EpicGames", "Epic Games" }, { "Espn", "ESPN" },
		{ "FacebookMessenger", "Messenger" }, { "FacebookVoip", "Messenger" },
		{ "FbookReelStory", "Facebook" }, { "FreeFire", "Free Fire" },
		{ "GMail", "Gmail" }, { "GeForceNow", "GeForce NOW" },
		{ "GenshinImpact", "Genshin Impact" }, { "Github", "GitHub" },
		{ "GithubActions", "GitHub" }, { "GithubCopilot", "GitHub Copilot" },
		{ "GithubPackages", "GitHub" }, { "GoogleCall", "Google Meet" },
		{ "GoogleChat", "Google Chat" }, { "GoogleClassroom", "Google Classroom" },
		{ "GoogleCloud", "Google Cloud" }, { "GoogleDocs", "Google Docs" },
		{ "GoogleDrive", "Google Drive" }, { "GoogleMaps", "Google Maps" },
		{ "GoogleMeet", "Google Meet" }, { "GoogleServices", "Google" },
		{ "GuildWars2", "Guild Wars 2" }, { "HBO", "HBO Max" },
		{ "Heroes_of_the_Storm", "Heroes of the Storm" },
		{ "IHeartRadio", "iHeartRadio" }, { "KakaoTalk_Voice", "KakaoTalk" },
		{ "LineCall", "Line" }, { "LoLWildRift", "LoL: Wild Rift" },
		{ "MS_OneDrive", "OneDrive" }, { "Microsoft365", "Microsoft 365" },
		{ "NetEaseGames", "NetEase Games" }, { "NetFlix", "Netflix" },
		{ "OperaVPN", "Opera VPN" }, { "ParamountPlus", "Paramount+" },
		{ "PathofExile", "Path of Exile" }, { "PlayStore", "Google Play" },
		{ "Playstation", "PlayStation" }, { "ProtonVPN", "Proton VPN" },
		{ "RiotGames", "Riot Games" }, { "RockstarGames", "Rockstar Games" },
		{ "SignalVoip", "Signal" }, { "SiriusXMRadio", "SiriusXM" },
		{ "SnapchatCall", "Snapchat" }, { "Source_Engine", "Valve games" },
		{ "SteamDatagramRelay", "Steam" }, { "SurfShark", "Surfshark" },
		{ "TES_Online", "Elder Scrolls Online" }, { "TeamsCall", "Microsoft Teams" },
		{ "Teams", "Microsoft Teams" }, { "TelegramVoip", "Telegram" },
		{ "TencentGames", "Tencent Games" }, { "TeslaServices", "Tesla" },
		{ "TuneIn", "TuneIn Radio" }, { "Twitter", "X (Twitter)" },
		{ "UBNTAC2", "Ubiquity" }, { "ViberVoip", "Viber" },
		{ "WhatsAppCall", "WhatsApp" }, { "WhatsAppFiles", "WhatsApp" },
		{ "WindowsUpdate", "Windows Update" },
		{ "WorldOfWarcraft", "World of Warcraft" },
		{ "YouTubeKids", "YouTube" }, { "YouTubeUpload", "YouTube" },
		{ "iCloudPrivateRelay", "iCloud Private Relay" },
	};
	const char *name = ndpi_get_proto_name(ndpi, app);
	unsigned int i;

	for (i = 0; name && i < sizeof(names) / sizeof(names[0]); i++)
		if (!strcmp(names[i][0], name))
			return names[i][1];
	return name;
}

static int list_apps(void)
{
	unsigned int i, n;

	start_ndpi();
	n = ndpi_get_num_protocols(ndpi);
	for (i = 1; i < n; i++) {
		const char *name = shown_name(i);

		/* nlbwmon's names have up to 31 characters */
		if (name && *name && !is_carrier(i))
			printf("255\t%u\t%.31s\n", i, name);
	}
	return 0;
}

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

int main(int argc, char **argv)
{
	static uint8_t buf[1 << 18] __attribute__((aligned(8)));
	const char *dir = "/var/run/milkflint-apps", *user = "milkapps";
	struct sigaction sa = { .sa_handler = on_signal };
	struct pollfd pfd = { .events = POLLIN };
	int c, group = 77;

	while ((c = getopt(argc, argv, "d:g:lu:v")) > -1)
		switch (c) {
		case 'd': dir = optarg; break;
		case 'g': group = atoi(optarg); break;
		case 'l': return list_apps();
		case 'u': user = optarg; break;
		case 'v': verbose = true; setvbuf(stdout, NULL, _IOLBF, 0); break;
		default:
			fprintf(stderr, "milkflint-apps [-d folder of the socket] [-g log group] [-u user] [-v] | -l\n");
			return 1;
		}
	sock_name = "names.sock";

	start_ndpi();
	pfd.fd = open_log(group);
	give_up_rights(dir, user);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	only_needed_calls();

	while (!stop) {
		int ready = poll(&pfd, 1, oldest || n_pending ? 500 : -1);
		uint64_t now = now_ms();

		if (ready > 0) {
			ssize_t got = recv(pfd.fd, buf, sizeof(buf), 0);

			/* ENOBUFS: copies were lost, the packets were not */
			if (got > 0)
				read_messages(buf, got, now);
			else if (errno != EINTR && errno != ENOBUFS && errno != EAGAIN)
				die("netlink");
		}
		while (oldest && now - oldest->seen > IDLE_MS)
			give_up(oldest);
		if (n_pending)
			flush_names();
	}
	return 0;
}
