#ifndef _UAPI_LINUX_AZIXUR_FF_H
#define _UAPI_LINUX_AZIXUR_FF_H

#include <linux/types.h>
#include <linux/ioctl.h>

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

#define AZIXUR_FF_IOC_MAGIC 0xA7
#define AZIXUR_FF_IOC_READ_MEM	_IOWR(AZIXUR_FF_IOC_MAGIC, 1, struct azixur_ff_mem_req)
#define AZIXUR_FF_IOC_HIDE_PID	_IOW(AZIXUR_FF_IOC_MAGIC, 2, struct azixur_ff_pid_req)
#define AZIXUR_FF_IOC_UNHIDE_PID _IOW(AZIXUR_FF_IOC_MAGIC, 3, struct azixur_ff_pid_req)

#endif
