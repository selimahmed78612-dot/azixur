#ifndef _UAPI_LINUX_AZIXUR_FF_H
#define _UAPI_LINUX_AZIXUR_FF_H

#include <linux/types.h>
#include <linux/ioctl.h>

#define AZIXUR_FF_IOC_MAGIC 0xA7
#define AZIXUR_FF_MAX_KEY 32
#define AZIXUR_FF_SAMPLE_MAX 1536
#define AZIXUR_FF_SAMPLE_RING 8
#define AZIXUR_FF_MAX_PAIRS 12
#define AZIXUR_FF_IDENT_LEN 48

struct azixur_ff_mem_req {
	__u32 pid;
	__u32 len;
	__u64 addr;
	__u64 buf;
};

struct azixur_ff_pid_req {
	__u32 pid;
	__u32 flags;
};

struct azixur_ff_uid_req {
	__u32 uid;
	__u32 flags;
};

struct azixur_ff_keys_req {
	__u32 enabled;
	__u32 uid;
	__u8 mask;
	__u8 order[5];
	__u8 secret_len;
	__u8 session_len;
	__u8 secret_key[AZIXUR_FF_MAX_KEY];
	__u8 session_key[AZIXUR_FF_MAX_KEY];
};

struct azixur_ff_sample_req {
	__u32 index;
	__u32 seq;
	__u32 len;
	__u32 reserved;
	__u64 buf;
};

struct azixur_ff_ident_pair {
	__u8 from_len;
	__u8 to_len;
	__u8 reserved[2];
	__u8 from[AZIXUR_FF_IDENT_LEN];
	__u8 to[AZIXUR_FF_IDENT_LEN];
};

struct azixur_ff_ident_req {
	__u32 count;
	__u32 reserved;
	struct azixur_ff_ident_pair pairs[AZIXUR_FF_MAX_PAIRS];
};

struct azixur_ff_stats {
	__u64 packets;
	__u64 parsed;
	__u64 rewritten;
	__u64 scrubbed;
	__u64 parse_fail;
	__u32 keys_enabled;
	__u32 sample_seq;
	__u32 ident_count;
	__u32 reserved;
};

#define AZIXUR_FF_IOC_READ_MEM		_IOWR(AZIXUR_FF_IOC_MAGIC, 1, struct azixur_ff_mem_req)
#define AZIXUR_FF_IOC_HIDE_PID		_IOW(AZIXUR_FF_IOC_MAGIC, 2, struct azixur_ff_pid_req)
#define AZIXUR_FF_IOC_UNHIDE_PID	_IOW(AZIXUR_FF_IOC_MAGIC, 3, struct azixur_ff_pid_req)
#define AZIXUR_FF_IOC_SET_UID		_IOW(AZIXUR_FF_IOC_MAGIC, 4, struct azixur_ff_uid_req)
#define AZIXUR_FF_IOC_SET_KEYS		_IOW(AZIXUR_FF_IOC_MAGIC, 5, struct azixur_ff_keys_req)
#define AZIXUR_FF_IOC_CLEAR_KEYS	_IO(AZIXUR_FF_IOC_MAGIC, 6)
#define AZIXUR_FF_IOC_GET_SAMPLE	_IOWR(AZIXUR_FF_IOC_MAGIC, 7, struct azixur_ff_sample_req)
#define AZIXUR_FF_IOC_SET_IDENT		_IOW(AZIXUR_FF_IOC_MAGIC, 8, struct azixur_ff_ident_req)
#define AZIXUR_FF_IOC_GET_STATS		_IOR(AZIXUR_FF_IOC_MAGIC, 9, struct azixur_ff_stats)

#endif
