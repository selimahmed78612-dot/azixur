/*
 * Azixur FF built-in kernel support.
 *
 * This driver is compiled directly into vmlinux (no .ko):
 *  - hides selected process names / PIDs from non-root /proc scans
 *  - provides a root-only ioctl interface to read another task's memory
 *    without opening /proc/<pid>/mem from a separate process
 *  - cmdline identity patching is done early in init/main.c
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/string.h>
#include <linux/of.h>

#include <linux/azixur_ff_core.h>
#include <linux/azixur_ff.h>
#include "azixur_ff_net.h"

#define AZIXUR_FF_MAX_HIDDEN 64

static DEFINE_SPINLOCK(azixur_ff_lock);
static pid_t azixur_ff_hidden_pids[AZIXUR_FF_MAX_HIDDEN];

static bool azixur_ff_hidden_name(const char *comm)
{
	if (!comm)
		return false;
	if (!strcmp(comm, "sensors@1.0-svc"))
		return true;
	if (!strncmp(comm, "com.oplus.senso", 15))
		return true;
	return false;
}

bool azixur_ff_task_hidden(struct task_struct *task)
{
	unsigned long flags;
	bool hidden = false;
	int i;

	if (!task)
		return false;

	if (azixur_ff_hidden_name(task->comm))
		return true;

	spin_lock_irqsave(&azixur_ff_lock, flags);
	for (i = 0; i < AZIXUR_FF_MAX_HIDDEN; i++) {
		if (azixur_ff_hidden_pids[i] &&
		    azixur_ff_hidden_pids[i] == task->tgid) {
			hidden = true;
			break;
		}
	}
	spin_unlock_irqrestore(&azixur_ff_lock, flags);
	return hidden;
}

static int azixur_ff_hide_pid(pid_t pid, bool hide)
{
	unsigned long flags;
	int i, free_slot = -1;

	if (pid <= 0)
		return -EINVAL;

	spin_lock_irqsave(&azixur_ff_lock, flags);
	for (i = 0; i < AZIXUR_FF_MAX_HIDDEN; i++) {
		if (azixur_ff_hidden_pids[i] == pid) {
			if (!hide)
				azixur_ff_hidden_pids[i] = 0;
			spin_unlock_irqrestore(&azixur_ff_lock, flags);
			return 0;
		}
		if (!azixur_ff_hidden_pids[i] && free_slot < 0)
			free_slot = i;
	}
	if (hide && free_slot >= 0)
		azixur_ff_hidden_pids[free_slot] = pid;
	spin_unlock_irqrestore(&azixur_ff_lock, flags);
	return (hide && free_slot < 0) ? -ENOSPC : 0;
}

static long azixur_ff_read_mem(struct azixur_ff_mem_req *req)
{
	struct task_struct *task;
	struct pid *pid;
	char __user *ubuf;
	unsigned long addr;
	size_t total, done = 0;

	if (req->len == 0 || req->len > (1024 * 1024))
		return -EINVAL;

	pid = find_get_pid((int)req->pid);
	if (!pid)
		return -ESRCH;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!task)
		return -ESRCH;

	addr = (unsigned long)req->addr;
	ubuf = (char __user *)(unsigned long)req->buf;
	total = req->len;

	while (done < total) {
		size_t chunk = total - done;
		char *kbuf;
		int n;

		if (chunk > 4096)
			chunk = 4096;
		kbuf = kmalloc(chunk, GFP_KERNEL);
		if (!kbuf) {
			if (!done)
				done = (size_t)-ENOMEM;
			break;
		}
		n = access_process_vm(task, addr, kbuf, (int)chunk, 0);
		if (n <= 0) {
			kfree(kbuf);
			if (!done)
				done = (size_t)-EFAULT;
			break;
		}
		if (copy_to_user(ubuf, kbuf, n)) {
			kfree(kbuf);
			if (!done)
				done = (size_t)-EFAULT;
			break;
		}
		kfree(kbuf);
		addr += n;
		ubuf += n;
		done += n;
		if ((size_t)n < chunk)
			break;
	}

	put_task_struct(task);
	if ((long)done < 0)
		return (long)done;
	return (long)done;
}

static long azixur_ff_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	struct azixur_ff_mem_req req;
	struct azixur_ff_pid_req preq;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
	    !capable(CAP_SYS_PTRACE))
		return -EPERM;

	switch (cmd) {
	case AZIXUR_FF_IOC_READ_MEM:
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return azixur_ff_read_mem(&req);
	case AZIXUR_FF_IOC_HIDE_PID:
		if (copy_from_user(&preq, (void __user *)arg, sizeof(preq)))
			return -EFAULT;
		return azixur_ff_hide_pid((pid_t)preq.pid, true);
	case AZIXUR_FF_IOC_UNHIDE_PID:
		if (copy_from_user(&preq, (void __user *)arg, sizeof(preq)))
			return -EFAULT;
		return azixur_ff_hide_pid((pid_t)preq.pid, false);
	default:
		return azixur_ff_net_ioctl(cmd, arg);
	}
}

static const struct file_operations azixur_ff_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = azixur_ff_ioctl,
};

static struct miscdevice azixur_ff_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "mtk_perf_ext",
	.fops = &azixur_ff_fops,
	.mode = 0600,
};

#ifdef CONFIG_OF
static void __init azixur_ff_patch_cmdline_value(char *buf, size_t len,
						 const char *key,
						 const char *fake)
{
	size_t klen = strlen(key);
	size_t flen = strlen(fake);
	size_t i;

	for (i = 0; i + klen <= len; i++) {
		size_t vstart, vlen;

		if (memcmp(buf + i, key, klen) != 0)
			continue;
		vstart = i + klen;
		vlen = 0;
		while (vstart + vlen < len) {
			char c = buf[vstart + vlen];

			if (c == ' ' || c == '\0' || c == '\n')
				break;
			vlen++;
		}
		if (vlen >= flen) {
			memcpy(buf + vstart, fake, flen);
			if (vlen > flen)
				memset(buf + vstart + flen, ' ', vlen - flen);
		}
		i = vstart + vlen;
	}
}

static void __init azixur_ff_spoof_dt_bootargs(void)
{
	struct device_node *np;
	struct property *oldprop, *newprop;
	char *name, *val;

	np = of_find_node_by_path("/chosen");
	if (!np) {
		pr_warn("azixur_ff: /chosen DT node not found\n");
		return;
	}
	oldprop = of_find_property(np, "bootargs", NULL);
	if (!oldprop || !oldprop->value || !oldprop->length) {
		pr_warn("azixur_ff: /chosen bootargs property not found\n");
		of_node_put(np);
		return;
	}

	/*
	 * The FDT is mapped read-only (fixmap_remap_fdt uses PAGE_KERNEL_RO),
	 * so never patch oldprop->value in place. Build a writable copy and
	 * swap the property via of_update_property().
	 */
	newprop = kzalloc(sizeof(*newprop), GFP_KERNEL);
	name = kstrdup(oldprop->name, GFP_KERNEL);
	val = kmalloc(oldprop->length, GFP_KERNEL);
	if (!newprop || !name || !val) {
		pr_warn("azixur_ff: no memory for bootargs copy\n");
		kfree(newprop);
		kfree(name);
		kfree(val);
		of_node_put(np);
		return;
	}

	memcpy(val, oldprop->value, oldprop->length);
	azixur_ff_patch_cmdline_value(val, oldprop->length,
				      "androidboot.serialno=",
				      AZIXUR_FF_FAKE_SERIAL);
	azixur_ff_patch_cmdline_value(val, oldprop->length,
				      "androidboot.uniqueno=",
				      AZIXUR_FF_FAKE_UNIQUENO);
	newprop->name = name;
	newprop->value = val;
	newprop->length = oldprop->length;

	if (of_update_property(np, newprop)) {
		pr_warn("azixur_ff: failed to update DT bootargs\n");
		kfree(newprop);
		kfree(name);
		kfree(val);
	}
	of_node_put(np);
}

static void __init azixur_ff_spoof_dt_serial(void)
{
	struct device_node *np;
	struct property *prop;
	char *name, *val;

	azixur_ff_spoof_dt_bootargs();
	np = of_find_node_by_path("/firmware/android");
	if (!np) {
		pr_warn("azixur_ff: /firmware/android DT node not found\n");
		return;
	}

	prop = kzalloc(sizeof(*prop), GFP_KERNEL);
	name = kstrdup("serialno", GFP_KERNEL);
	val = kmalloc(sizeof(AZIXUR_FF_FAKE_SERIAL), GFP_KERNEL);
	if (!prop || !name || !val) {
		kfree(prop);
		kfree(name);
		kfree(val);
		of_node_put(np);
		return;
	}
	memcpy(val, AZIXUR_FF_FAKE_SERIAL, sizeof(AZIXUR_FF_FAKE_SERIAL));
	prop->name = name;
	prop->value = val;
	prop->length = sizeof(AZIXUR_FF_FAKE_SERIAL);

	if (of_update_property(np, prop)) {
		pr_warn("azixur_ff: failed to update DT serialno\n");
		kfree(prop);
		kfree(name);
		kfree(val);
	}
	of_node_put(np);
}
#else
static inline void __init azixur_ff_spoof_dt_serial(void) { }
#endif

static int __init azixur_ff_init(void)
{
	int ret;

	memset(azixur_ff_hidden_pids, 0, sizeof(azixur_ff_hidden_pids));
	azixur_ff_spoof_dt_serial();
	ret = misc_register(&azixur_ff_miscdev);
	if (ret) {
		pr_err("azixur_ff: misc_register failed %d\n", ret);
		return ret;
	}
	ret = azixur_ff_net_init();
	if (ret)
		pr_err("azixur_ff: net init failed %d\n", ret);
	pr_info("azixur_ff: built-in support ready minor=%d\n",
		azixur_ff_miscdev.minor);
	return 0;
}

static void __exit azixur_ff_exit(void)
{
	azixur_ff_net_exit();
	misc_deregister(&azixur_ff_miscdev);
}

module_init(azixur_ff_init);
module_exit(azixur_ff_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Azixur FF built-in kernel support");
