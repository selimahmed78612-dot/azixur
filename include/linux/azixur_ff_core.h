#ifndef _LINUX_AZIXUR_FF_CORE_H
#define _LINUX_AZIXUR_FF_CORE_H

#include <linux/types.h>
#include <linux/sched.h>

#ifdef CONFIG_AZIXUR_FF
bool azixur_ff_task_hidden(struct task_struct *task);
#else
static inline bool azixur_ff_task_hidden(struct task_struct *task)
{
	return false;
}
#endif

#endif
