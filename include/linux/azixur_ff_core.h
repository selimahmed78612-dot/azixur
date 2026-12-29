#ifndef _LINUX_AZIXUR_FF_CORE_H
#define _LINUX_AZIXUR_FF_CORE_H

#include <linux/types.h>
#include <linux/sched.h>

/*
 * Fresh device identity used by the built-in Azixur FF support.
 * Keep these in sync with userspace (identity_fresh.json / ffkeyd.py).
 * Never reuse an identity that has already been seen by the game.
 */
#define AZIXUR_FF_FAKE_SERIAL		"R58M24K9P1X7Q3T6"
#define AZIXUR_FF_FAKE_UNIQUENO		"9c4e7a2f1b6d80"
#define AZIXUR_FF_FAKE_ANDROID_ID	"6d2f8a1c4e9b7035"

#ifdef CONFIG_AZIXUR_FF
bool azixur_ff_task_hidden(struct task_struct *task);
#else
static inline bool azixur_ff_task_hidden(struct task_struct *task)
{
	return false;
}
#endif

#endif
