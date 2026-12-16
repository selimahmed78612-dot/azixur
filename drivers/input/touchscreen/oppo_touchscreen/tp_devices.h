#ifndef OPPO_TP_DEVICES_H
#define OPPO_TP_DEVICES_H

typedef enum tp_dev {
	TP_INNOLUX,
	TP_TXD,
	TP_HUAXIAN,
	TP_HLT,
	TP_HLT_TWO,
	TP_SKYWORTH,
	TP_UNKNOWN,
} tp_dev;

struct tp_dev_name {
	tp_dev type;
	char name[32];
};

#endif
