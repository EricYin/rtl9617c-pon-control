// SPDX-License-Identifier: GPL-2.0-or-later
/* CTC ONU Capabilities-3 (0xC7/0x000C) regression test. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pon-backend.h"
#include "pon-oam.h"

bool pon_oam_debug;

static void check_capabilities3(const char *dir, uint8_t expected_byte2)
{
	static const uint8_t get_cap3[] = {0x11, 0x11, 0x11, 1, 0xc7, 0x00, 0x0c, 0x00};
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_oam_session session = {};
	struct pon_backend backend = {};
	uint8_t input[PON_OAM_FRAME_MAX] = {}, output[PON_OAM_FRAME_MAX] = {};
	int len;

	if (dir)
		snprintf(backend.device, sizeof(backend.device), "%s", dir);
	pon_backend_bind(&identity, &backend);
	pon_oam_reset(&session);

	memcpy(input, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(input + 6, "\x00\x13\x25\0\0\0", 6);
	input[12] = 0x88;
	input[13] = 9;
	input[14] = 3;
	input[16] = 0x50;
	input[17] = 0xfe;
	memcpy(input + 18, get_cap3, sizeof(get_cap3));

	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	/* 18..20 OUI, 21 opcode=2 (GET response), 22..24 c7 00 0c, 25 width=3, 26..28 value */
	assert(output[21] == 2);
	assert(output[22] == 0xc7 && output[23] == 0x00 && output[24] == 0x0c);
	assert(output[25] == 3);
	assert(output[26] == 1);
	assert(output[27] == 0);
	assert(output[28] == expected_byte2);
	assert(output[29] == 0);
}

int main(void)
{
	char tmpl[] = "/tmp/pon-cap3-XXXXXX";
	char *dir = mkdtemp(tmpl);
	char path[544];
	FILE *f;

	assert(dir != NULL);

	/* Missing llid_count falls back safely to 1. */
	check_capabilities3(dir, 1);
	check_capabilities3(NULL, 1);

	/* Single-LLID device reports {1, 0, 1} (matches stock eponoamd & PonWRT). */
	snprintf(path, sizeof(path), "%s/llid_count", dir);
	f = fopen(path, "w");
	assert(f != NULL);
	fputs("1\n", f);
	fclose(f);
	check_capabilities3(dir, 1);

	/* Multi-LLID device reports actual llid_count. */
	f = fopen(path, "w");
	assert(f != NULL);
	fputs("4\n", f);
	fclose(f);
	check_capabilities3(dir, 4);

	unlink(path);
	rmdir(dir);
	puts("PASS: Capabilities-3 (0xC7/0x000C) returns {1, 0, llid_count} with fallback 1");
	return 0;
}
