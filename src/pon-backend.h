/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef PON_BACKEND_H
#define PON_BACKEND_H
#include "pon-oam.h"

#define PON_BACKEND_VLAN_PORTS 4
#define PON_BACKEND_VLAN_MAX_BYTES 128

struct pon_backend {
	char device[512];
	unsigned int llid;
	uint64_t epoch;
	int management_error;
	uint64_t vlan_epoch;
	uint8_t vlan[PON_BACKEND_VLAN_PORTS][PON_BACKEND_VLAN_MAX_BYTES];
	size_t vlan_len[PON_BACKEND_VLAN_PORTS];
};
int pon_backend_init(struct pon_backend *backend, const char *mpcp_path);
void pon_backend_bind(struct pon_oam_identity *identity, struct pon_backend *backend);
#endif
