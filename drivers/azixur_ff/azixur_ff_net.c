/*
 * Azixur FF in-kernel outgoing telemetry sanitizer.
 *
 * Registered as a built-in IPv4 netfilter POST_ROUTING hook.  It sees every
 * outgoing UDP packet from the configured game UID, records recent wire
 * packets for session-key discovery, and once keys are loaded it decrypts
 * Free Fire MAX C2S packets, zeroes anti-cheat / report / environment upload
 * commands, scrubs known device/account fingerprints, re-encrypts and
 * recomputes the RUDP CRC7 + UDP checksum.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/sock.h>
#include <net/ip.h>
#include <net/checksum.h>

#include <linux/azixur_ff.h>
#include "azixur_ff_crypto.h"
#include "azixur_ff_net.h"

#define FF_FIELD_LEN_SO 1
#define FF_FIELD_LEN_CMD 2
#define FF_FIELD_LEN_OID 2
#define FF_FIELD_LEN_FL 1
#define FF_FIELD_LEN_LN 2

#define FF_FL_TEA 0x01
#define FF_FL_ZIP 0x02
#define FF_FL_CARRY 0x04
#define FF_FL_BUNDLE 0x08
#define FF_FL_XOR 0x10

struct ff_sample {
	u32 seq;
	u16 len;
	u8 data[AZIXUR_FF_SAMPLE_MAX];
};

struct ff_ident_pair {
	u8 from_len;
	u8 to_len;
	u8 from[AZIXUR_FF_IDENT_LEN];
	u8 to[AZIXUR_FF_IDENT_LEN];
};

struct ff_net_state {
	spinlock_t lock;
	bool uid_set;
	kuid_t uid;
	bool keys_enabled;
	u8 mask;
	u8 order[5];
	u8 secret_len;
	u8 session_len;
	u8 secret_key[AZIXUR_FF_MAX_KEY];
	u8 session_key[AZIXUR_FF_MAX_KEY];
	struct azixur_ff_xor_cache xcache;	/* session-key XOR cache */
	bool xcache_valid;
	struct azixur_ff_xor_cache xcache_secret; /* secret-key XOR cache */
	bool xcache_secret_valid;
	struct ff_ident_pair pairs[AZIXUR_FF_MAX_PAIRS];
	u32 pair_count;
	struct ff_sample samples[AZIXUR_FF_SAMPLE_RING];
	u32 sample_seq;
	struct azixur_ff_stats stats;
};

static struct ff_net_state ff_net;

struct ff_pkt_info {
	u8 key;
	bool rudp;
	u8 so;
	u16 cmd;
	u16 oid;
	u8 fl;
	u16 ln;
	u32 hdr_len;
	u32 body_off;
};

static const u8 ff_field_len[5] = {
	FF_FIELD_LEN_SO, FF_FIELD_LEN_CMD, FF_FIELD_LEN_OID,
	FF_FIELD_LEN_FL, FF_FIELD_LEN_LN
};

static inline bool ff_is_special_cmd(u16 cmd)
{
	return (cmd >= 1 && cmd <= 6) || cmd == 0x64 || cmd == 0x82 ||
	       cmd == 0x1bf || cmd == 0x1c0;
}

static bool ff_is_telemetry_cmd(u16 cmd)
{
	switch (cmd) {
	/*
	 * Never list gameplay commands here: cmd 104 is RUDP_START_FIRE.
	 * Zeroing it corrupts every shot and gets the account banned.
	 */
	case 431:   /* RUDP_SEND_FFANTIHACKINFO */
	case 453:   /* RUDP_SEND_FFANTIHACKINFOEXT */
	case 633:   /* RUDP_LOG_PARTY_PLAYMUSICBEAT */
	case 635:   /* RUDP_COIN_BONUS_REPORT */
	case 642:   /* RUDP_C2S_REPORT */
	case 771:   /* RUDP_C2S_QuitFeedbackSelected */
	case 1026:  /* RUDP_C2S_SYSTEM_INFO */
	case 1036:  /* RUDP_C2S_FRIENDOB_DATA_CHECK */
	case 1079:  /* RUDP_C2S_GIN_CHECK_INFO */
	case 1087:  /* RUDP_C2S_Voice_BeReported_Punish */
	case 1364:  /* RUDP_C2S_GGPInfoExt */
	case 2041:  /* RUDP_UGC_DebugBreakPoint */
	case 2042:  /* RUDP_UGC_DebugCmd */
	case 2045:  /* RUDP_UGC_ConsoleLog */
	case 2046:  /* RUDP_UGC_DebugGMCmd */
	case 2048:  /* RUDP_UGC_DebugInformation */
	case 2053:  /* RUDP_UGC_FEDebug_Database_Sync */
	case 2060:  /* RUDP_UGC_FEDebug_Database_Get */
	case 2200:  /* RUDP_UGC_AssertInformation */
	case 3564:  /* RUDP_C2S_LobbySocialArea_ReportCustomRoomId */
	case 3703:  /* RUDP_C2S_ADMINABUSE_TRIGGER_EVENT */
		return true;
	default:
		return false;
	}
}

static int ff_parse_pkt(const u8 *pkt, unsigned int len, struct ff_pkt_info *pi)
{
	u16 cmd = 0, oid = 0, ln = 0;
	u8 so = 0, fl = 0;
	u8 key;
	bool rudp;
	u32 o, body_all_len;
	int i, j;

	if (len < 8 || !pkt)
		return -1;
	key = pkt[0];
	rudp = (key >= 90 && key < 100);

	o = 2;
	for (i = 0; i < 5; i++) {
		u8 code = ff_net.order[i];
		u32 v = 0;
		u32 n;

		if (code > 4)
			return -1;
		if (code == 2 && !rudp)
			continue;
		n = ff_field_len[code];
		if (o + n > len)
			return -1;
		for (j = 0; j < (int)n; j++)
			v |= (u32)(pkt[o + j] ^ ff_net.mask) << (8 * j);
		o += n;
		switch (code) {
		case 0: so = (u8)v; break;
		case 1: cmd = (u16)v; break;
		case 2: oid = (u16)v; break;
		case 3: fl = (u8)v; break;
		case 4: ln = (u16)v; break;
		}
	}
	/* ALLOWED_FL: 0,1,4,5,0x10,0x11,0x14,0x15,2,0x12 */
	switch (fl) {
	case 0x00: case 0x01: case 0x04: case 0x05:
	case 0x10: case 0x11: case 0x14: case 0x15:
	case 0x02: case 0x12:
		break;
	default:
		return -1;
	}
	if (so > 7)
		return -1;
	body_all_len = len - o;
	if (fl & FF_FL_CARRY) {
		if (body_all_len < ln)
			return -1;
		pi->body_off = o + (body_all_len - ln);
	} else {
		if (body_all_len != ln)
			return -1;
		pi->body_off = o;
	}
	if ((fl & FF_FL_TEA) && (ln < 16 || (ln & 7)))
		return -1;
	if (!(fl & FF_FL_TEA) && (fl & FF_FL_XOR) && ln < 8)
		return -1;
	pi->key = key;
	pi->rudp = rudp;
	pi->so = so;
	pi->cmd = cmd;
	pi->oid = oid;
	pi->fl = fl;
	pi->ln = ln;
	pi->hdr_len = o;
	return 0;
}

static bool ff_ident_scrub(u8 *buf, u32 len)
{
	bool changed = false;
	u32 p;

	for (p = 0; p < ff_net.pair_count; p++) {
		struct ff_ident_pair *pr = &ff_net.pairs[p];
		u32 flen = pr->from_len;
		u32 i;

		if (!flen || pr->to_len != flen || flen > AZIXUR_FF_IDENT_LEN ||
		    flen > len)
			continue;
		for (i = 0; i + flen <= len; i++) {
			if (memcmp(buf + i, pr->from, flen) == 0) {
				memcpy(buf + i, pr->to, flen);
				changed = true;
				i += flen - 1;
			}
		}
	}
	return changed;
}

static bool ff_sanitize_payload(u8 *buf, u32 len, u16 cmd)
{
	/*
	 * Strict whitelist only: zero payloads for known telemetry/report
	 * commands and scrub configured identity strings.  Never inspects
	 * arbitrary gameplay payloads for marker substrings — player names,
	 * chat or item text can legitimately contain words like "root",
	 * "report" or "memory", and zeroing those packets corrupts gameplay.
	 */
	if (!len)
		return false;
	if (ff_is_telemetry_cmd(cmd)) {
		memset(buf, 0, len);
		return true;
	}
	return ff_ident_scrub(buf, len);
}

/*
 * Try the active session key first for non-special commands, then fall back
 * to the static target secret.  The TEA decoder validates the 7-byte zero
 * trailer, so a wrong key is rejected with overwhelming probability.  This
 * removes the 20-50 ms key-transition race where a session-key packet could
 * arrive before keyd noticed the active flag (or a secret-key packet could
 * arrive just after keyd loaded the new session key).
 */
static int ff_tea_decrypt_for(const struct ff_pkt_info *pi, const u8 *body,
			      u8 *plain, const u8 **key_out)
{
	int n;

	if (ff_is_special_cmd(pi->cmd)) {
		if (ff_net.secret_len < 16)
			return -1;
		*key_out = ff_net.secret_key;
		return azixur_ff_tea_decrypt(body, pi->ln, *key_out,
					     plain, 2048);
	}
	if (ff_net.session_len >= 16) {
		n = azixur_ff_tea_decrypt(body, pi->ln, ff_net.session_key,
					  plain, 2048);
		if (n >= 0) {
			*key_out = ff_net.session_key;
			return n;
		}
	}
	if (ff_net.secret_len >= 16) {
		*key_out = ff_net.secret_key;
		return azixur_ff_tea_decrypt(body, pi->ln, *key_out,
					     plain, 2048);
	}
	return -1;
}

/* Try both the session-key and secret-key XOR MAC caches. */
static int ff_xor_decrypt_for(u16 cmd, const u8 *body, unsigned int len,
			      u8 *plain, u32 *nonce,
			      const struct azixur_ff_xor_cache **cache_out)
{
	int n;

	if (ff_net.xcache_valid) {
		n = azixur_ff_xor_decrypt(&ff_net.xcache, cmd, body, len,
					  plain, 2048, nonce);
		if (n >= 0) {
			*cache_out = &ff_net.xcache;
			return n;
		}
	}
	if (ff_net.xcache_secret_valid) {
		n = azixur_ff_xor_decrypt(&ff_net.xcache_secret, cmd, body,
					  len, plain, 2048, nonce);
		if (n >= 0) {
			*cache_out = &ff_net.xcache_secret;
			return n;
		}
	}
	return -1;
}

/*
 * Return 1 if payload was rewritten, 0 if unchanged, -1 if the packet must
 * be dropped.  Telemetry commands are dropped rather than passed through
 * unchanged whenever the key/crypto state cannot sanitize them safely.
 */
static int ff_process_payload(u8 *payload, u32 plen)
{
	struct ff_pkt_info pi;
	u8 *body;
	const u8 *tea_key = NULL;
	const struct azixur_ff_xor_cache *xor_cache = NULL;
	u8 *plain = NULL, *cipher = NULL;
	int plain_len;
	u32 nonce = 0;
	bool changed = false;
	int ret = 0;

	if (ff_parse_pkt(payload, plen, &pi) < 0) {
		ff_net.stats.parse_fail++;
		return 0;
	}
	ff_net.stats.parsed++;
	if (!pi.ln)
		return 0;
	body = payload + pi.body_off;
	plain = kmalloc(2048, GFP_ATOMIC);
	cipher = kmalloc(2048, GFP_ATOMIC);
	if (!plain || !cipher) {
		if (ff_is_telemetry_cmd(pi.cmd))
			ret = -1;
		goto out;
	}

	if (pi.fl & FF_FL_TEA) {
		plain_len = ff_tea_decrypt_for(&pi, body, plain, &tea_key);
		if (plain_len < 0) {
			ff_net.stats.parse_fail++;
			if (ff_is_telemetry_cmd(pi.cmd))
				ret = -1;
			goto out;
		}
		changed = ff_sanitize_payload(plain, (u32)plain_len, pi.cmd);
		if (!changed)
			goto out;
		{
			int n = azixur_ff_tea_encrypt(plain, (u32)plain_len,
						      tea_key, cipher, 2048);
			if (n != (int)pi.ln) {
				changed = false;
				if (ff_is_telemetry_cmd(pi.cmd))
					ret = -1;
				goto out;
			}
			memcpy(body, cipher, pi.ln);
		}
		ff_net.stats.rewritten++;
		changed = true;
	} else if (pi.fl & FF_FL_XOR) {
		plain_len = ff_xor_decrypt_for(pi.cmd, body, pi.ln, plain,
					       &nonce, &xor_cache);
		if (plain_len < 0) {
			ff_net.stats.parse_fail++;
			if (ff_is_telemetry_cmd(pi.cmd))
				ret = -1;
			goto out;
		}
		changed = ff_sanitize_payload(plain, (u32)plain_len, pi.cmd);
		if (!changed)
			goto out;
		{
			int n = azixur_ff_xor_encrypt(xor_cache, pi.cmd,
						      nonce, plain,
						      (u32)plain_len,
						      cipher, 2048);
			if (n != (int)pi.ln) {
				changed = false;
				if (ff_is_telemetry_cmd(pi.cmd))
					ret = -1;
				goto out;
			}
			memcpy(body, cipher, pi.ln);
		}
		ff_net.stats.rewritten++;
		changed = true;
	} else {
		changed = ff_sanitize_payload(body, pi.ln, pi.cmd);
		if (changed)
			ff_net.stats.scrubbed++;
	}

out:
	if (changed && ret >= 0)
		payload[1] = azixur_ff_crc7_buf(payload + 2, plen - 2);
	if (changed && ret >= 0)
		ret = 1;
	kfree(plain);
	kfree(cipher);
	return ret;
}

static void ff_store_sample_locked(struct sk_buff *skb, u32 payoff, u32 plen)
{
	u32 seq = ff_net.sample_seq + 1;
	u32 slot;
	struct ff_sample *s;

	if (plen == 0 || plen > AZIXUR_FF_SAMPLE_MAX)
		return;
	slot = (seq - 1) % AZIXUR_FF_SAMPLE_RING;
	s = &ff_net.samples[slot];
	s->seq = seq;
	s->len = (u16)plen;
	if (skb_copy_bits(skb, payoff, s->data, plen) < 0)
		s->len = 0;
	ff_net.sample_seq = seq;
	ff_net.stats.sample_seq = seq;
}

static unsigned int ff_nf_hook(void *priv, struct sk_buff *skb,
			       const struct nf_hook_state *state)
{
	struct sock *sk;
	struct iphdr iph;
	struct udphdr uh;
	kuid_t uid;
	int nhoff;
	u32 ihl, plen, payoff, uhlen;
	unsigned int ret = NF_ACCEPT;
	unsigned long flags;
	struct iphdr *iph2;
	struct udphdr *uh2;
	u8 *base, *payload;
	__wsum sum;

	if (!skb)
		return NF_ACCEPT;
	/*
	 * Never call sock_i_uid() here: this hook runs for every IPv4 packet
	 * (including TCP SYN/SYN-ACK traffic where skb->sk can be a request
	 * socket without sk_socket), and sock_i_uid() dereferences
	 * sk->sk_socket.  sk->sk_uid is the immutable socket credential set at
	 * creation time and is safe for any struct sock.
	 */
	sk = skb->sk ? skb->sk : state->sk;
	if (!sk)
		return NF_ACCEPT;
	uid = sk->sk_uid;

	nhoff = skb_network_offset(skb);
	if (nhoff < 0)
		return NF_ACCEPT;
	if (skb_copy_bits(skb, nhoff, &iph, sizeof(iph)) < 0)
		return NF_ACCEPT;
	if (iph.version != 4 || iph.protocol != IPPROTO_UDP)
		return NF_ACCEPT;
	ihl = (u32)iph.ihl * 4;
	if (ihl < sizeof(iph) || ihl > 60)
		return NF_ACCEPT;
	if (iph.frag_off & htons(IP_OFFSET | IP_MF))
		return NF_ACCEPT;
	if (skb_copy_bits(skb, nhoff + ihl, &uh, sizeof(uh)) < 0)
		return NF_ACCEPT;
	uhlen = ntohs(uh.len);
	if (uhlen <= sizeof(uh))
		return NF_ACCEPT;
	plen = uhlen - sizeof(uh);
	if (plen > AZIXUR_FF_SAMPLE_MAX)
		return NF_ACCEPT;
	payoff = nhoff + ihl + sizeof(uh);
	if ((u64)payoff + plen > skb->len)
		return NF_ACCEPT;

	spin_lock_irqsave(&ff_net.lock, flags);
	if (!ff_net.uid_set || !uid_eq(ff_net.uid, uid)) {
		spin_unlock_irqrestore(&ff_net.lock, flags);
		return NF_ACCEPT;
	}
	ff_store_sample_locked(skb, payoff, plen);
	if (!ff_net.keys_enabled) {
		spin_unlock_irqrestore(&ff_net.lock, flags);
		return NF_ACCEPT;
	}
	ff_net.stats.packets++;

	if (skb_ensure_writable(skb, payoff + plen)) {
		ff_net.stats.parse_fail++;
		goto unlock_out;
	}
	if (skb_linearize(skb)) {
		ff_net.stats.parse_fail++;
		goto unlock_out;
	}
	base = skb_network_header(skb);
	iph2 = (struct iphdr *)base;
	uh2 = (struct udphdr *)(base + ihl);
	payload = (u8 *)uh2 + sizeof(struct udphdr);
	{
		int pr = ff_process_payload(payload, plen);

		if (pr < 0) {
			ret = NF_DROP;
			goto unlock_out;
		}
		if (pr > 0) {
			uhlen = ntohs(uh2->len);
			uh2->check = 0;
			sum = csum_partial((u8 *)uh2, (int)uhlen, 0);
			sum = csum_tcpudp_magic(iph2->saddr, iph2->daddr,
						uhlen, IPPROTO_UDP, sum);
			uh2->check = csum_fold(sum);
			if (uh2->check == 0)
				uh2->check = CSUM_MANGLED_0;
			skb->ip_summed = CHECKSUM_NONE;
		}
	}
	ret = NF_ACCEPT;
unlock_out:
	spin_unlock_irqrestore(&ff_net.lock, flags);
	return ret;
}

static struct nf_hook_ops ff_nf_ops = {
	.hook = ff_nf_hook,
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_POST_ROUTING,
	.priority = NF_IP_PRI_LAST,
};

static bool ff_valid_order(const u8 *order)
{
	bool seen[5] = {false, false, false, false, false};
	int i;

	for (i = 0; i < 5; i++) {
		if (order[i] > 4 || seen[order[i]])
			return false;
		seen[order[i]] = true;
	}
	return true;
}

static long ff_ioctl_set_uid(unsigned long arg)
{
	struct azixur_ff_uid_req req;
	kuid_t kuid;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (!req.uid) {
		spin_lock_irq(&ff_net.lock);
		ff_net.uid_set = false;
		spin_unlock_irq(&ff_net.lock);
		return 0;
	}
	kuid = make_kuid(&init_user_ns, req.uid);
	if (!uid_valid(kuid))
		return -EINVAL;
	spin_lock_irq(&ff_net.lock);
	ff_net.uid = kuid;
	ff_net.uid_set = true;
	spin_unlock_irq(&ff_net.lock);
	return 0;
}

static long ff_ioctl_set_keys(unsigned long arg)
{
	struct azixur_ff_keys_req req;
	kuid_t kuid;
	bool have_uid = false;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (!ff_valid_order(req.order))
		return -EINVAL;
	if (req.secret_len > AZIXUR_FF_MAX_KEY ||
	    req.session_len > AZIXUR_FF_MAX_KEY)
		return -EINVAL;
	if (req.uid) {
		kuid = make_kuid(&init_user_ns, req.uid);
		if (!uid_valid(kuid))
			return -EINVAL;
		have_uid = true;
	}
	spin_lock_irq(&ff_net.lock);
	ff_net.mask = req.mask;
	memcpy(ff_net.order, req.order, 5);
	ff_net.secret_len = req.secret_len;
	ff_net.session_len = req.session_len;
	memset(ff_net.secret_key, 0, sizeof(ff_net.secret_key));
	memset(ff_net.session_key, 0, sizeof(ff_net.session_key));
	memcpy(ff_net.secret_key, req.secret_key, req.secret_len);
	memcpy(ff_net.session_key, req.session_key, req.session_len);
	ff_net.keys_enabled = req.enabled ? true : false;
	if (req.session_len >= 16) {
		azixur_ff_xor_cache_init(&ff_net.xcache,
					 ff_net.session_key,
					 ff_net.session_len);
		ff_net.xcache_valid = true;
	} else {
		ff_net.xcache_valid = false;
	}
	if (req.secret_len >= 16) {
		azixur_ff_xor_cache_init(&ff_net.xcache_secret,
					 ff_net.secret_key,
					 ff_net.secret_len);
		ff_net.xcache_secret_valid = true;
	} else {
		ff_net.xcache_secret_valid = false;
	}
	if (have_uid) {
		ff_net.uid = kuid;
		ff_net.uid_set = true;
	}
	ff_net.stats.keys_enabled = req.enabled ? 1 : 0;
	spin_unlock_irq(&ff_net.lock);
	return 0;
}

static long ff_ioctl_clear_keys(void)
{
	spin_lock_irq(&ff_net.lock);
	ff_net.keys_enabled = false;
	ff_net.xcache_valid = false;
	ff_net.xcache_secret_valid = false;
	ff_net.stats.keys_enabled = 0;
	spin_unlock_irq(&ff_net.lock);
	return 0;
}

static long ff_ioctl_set_ident(unsigned long arg)
{
	struct azixur_ff_ident_req *req;
	u32 i;
	long ret = 0;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	if (copy_from_user(req, (void __user *)arg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}
	if (req->count > AZIXUR_FF_MAX_PAIRS) {
		kfree(req);
		return -EINVAL;
	}
	for (i = 0; i < req->count; i++) {
		if (!req->pairs[i].from_len ||
		    req->pairs[i].from_len != req->pairs[i].to_len ||
		    req->pairs[i].from_len > AZIXUR_FF_IDENT_LEN) {
			kfree(req);
			return -EINVAL;
		}
	}
	spin_lock_irq(&ff_net.lock);
	memset(ff_net.pairs, 0, sizeof(ff_net.pairs));
	ff_net.pair_count = req->count;
	for (i = 0; i < req->count; i++) {
		ff_net.pairs[i].from_len = req->pairs[i].from_len;
		ff_net.pairs[i].to_len = req->pairs[i].to_len;
		memcpy(ff_net.pairs[i].from, req->pairs[i].from,
		       AZIXUR_FF_IDENT_LEN);
		memcpy(ff_net.pairs[i].to, req->pairs[i].to,
		       AZIXUR_FF_IDENT_LEN);
	}
	ff_net.stats.ident_count = req->count;
	spin_unlock_irq(&ff_net.lock);
	kfree(req);
	return ret;
}

static long ff_ioctl_get_sample(unsigned long arg)
{
	struct azixur_ff_sample_req req;
	u8 *tmp;
	u32 seq = 0, len = 0;
	struct ff_sample *s;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.index >= AZIXUR_FF_SAMPLE_RING)
		return -EINVAL;
	tmp = kmalloc(AZIXUR_FF_SAMPLE_MAX, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;
	spin_lock_irq(&ff_net.lock);
	if (ff_net.sample_seq > req.index) {
		seq = ff_net.sample_seq - req.index;
		s = &ff_net.samples[(seq - 1) % AZIXUR_FF_SAMPLE_RING];
		if (s->seq == seq && s->len) {
			len = s->len;
			memcpy(tmp, s->data, len);
		}
	}
	spin_unlock_irq(&ff_net.lock);
	if (req.buf && req.len >= len && len) {
		if (copy_to_user((void __user *)req.buf, tmp, len)) {
			kfree(tmp);
			return -EFAULT;
		}
	}
	req.seq = seq;
	req.len = len;
	kfree(tmp);
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ff_ioctl_get_stats(unsigned long arg)
{
	struct azixur_ff_stats st;

	spin_lock_irq(&ff_net.lock);
	st = ff_net.stats;
	st.keys_enabled = ff_net.keys_enabled ? 1 : 0;
	st.sample_seq = ff_net.sample_seq;
	st.ident_count = ff_net.pair_count;
	spin_unlock_irq(&ff_net.lock);
	if (copy_to_user((void __user *)arg, &st, sizeof(st)))
		return -EFAULT;
	return 0;
}

long azixur_ff_net_ioctl(unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case AZIXUR_FF_IOC_SET_UID:
		return ff_ioctl_set_uid(arg);
	case AZIXUR_FF_IOC_SET_KEYS:
		return ff_ioctl_set_keys(arg);
	case AZIXUR_FF_IOC_CLEAR_KEYS:
		return ff_ioctl_clear_keys();
	case AZIXUR_FF_IOC_SET_IDENT:
		return ff_ioctl_set_ident(arg);
	case AZIXUR_FF_IOC_GET_SAMPLE:
		return ff_ioctl_get_sample(arg);
	case AZIXUR_FF_IOC_GET_STATS:
		return ff_ioctl_get_stats(arg);
	default:
		return -ENOTTY;
	}
}

int azixur_ff_net_init(void)
{
	int ret;

	memset(&ff_net, 0, sizeof(ff_net));
	spin_lock_init(&ff_net.lock);
	ret = nf_register_hook(&ff_nf_ops);
	if (ret)
		pr_err("azixur_ff: nf_register_hook failed %d\n", ret);
	else
		pr_info("azixur_ff: netfilter sanitizer ready\n");
	return ret;
}

void azixur_ff_net_exit(void)
{
	nf_unregister_hook(&ff_nf_ops);
}
