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

static void init_ctc_frame(uint8_t *input, const uint8_t *payload, size_t payload_len)
{
	memset(input, 0, PON_OAM_FRAME_MAX);
	memcpy(input, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(input + 6, "\x00\x13\x25\0\0\0", 6);
	input[12] = 0x88;
	input[13] = 9;
	input[14] = 3;
	input[16] = 0x50;
	input[17] = 0xfe;
	memcpy(input + 18, payload, payload_len);
}

static void check_port_vlan_get_set(void)
{
	/* CTC 2.1 (0x36/0x0001) GET port 1 VLAN (0xC7/0x0021). */
	static const uint8_t get_p1_v21[] = {
		0x11, 0x11, 0x11, 1,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x00
	};
	/* CTC 3.0 (0x37/0x0001) GET port 2 VLAN (0xC7/0x0021). */
	static const uint8_t get_p2_v30[] = {
		0x11, 0x11, 0x11, 1,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x02,
		0xc7, 0x00, 0x21, 0x00
	};
	/* GET 0xC7/0x0021 without port object -> 0x86 Bad Parameters. */
	static const uint8_t get_no_obj[] = {
		0x11, 0x11, 0x11, 1,
		0xc7, 0x00, 0x21, 0x00
	};
	/* SET port 1 VLAN tag mode (0x01) + TCI 81 00 00 29 (VLAN 41). */
	static const uint8_t set_p1_tag[] = {
		0x11, 0x11, 0x11, 3,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 0x29, 0x00
	};
	/* SET invalid mode 0x05 -> 0x86 Bad Parameters. */
	static const uint8_t set_p1_bad[] = {
		0x11, 0x11, 0x11, 3,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x01, 0x05, 0x00
	};
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_oam_session session = {};
	struct pon_backend backend = {};
	uint8_t input[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	int len;

	pon_backend_bind(&identity, &backend);
	pon_oam_reset(&session);

	/* Default GET returns 1-byte transparent mode (0x00). */
	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x01\x00\x00", 11));

	/* CTC 3.0 8-byte port object also returns 0x00. */
	init_ctc_frame(input, get_p2_v30, sizeof(get_p2_v30));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(output[21] == 2);
	assert(!memcmp(output + 22, "\x37\x00\x01\x04\x01\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));

	/* Missing port object returns 0x86 Bad Parameters. */
	init_ctc_frame(input, get_no_obj, sizeof(get_no_obj));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(!memcmp(output + 22, "\xc7\x00\x21\x86\x00", 5));

	/* Invalid mode on SET returns 0x86. */
	init_ctc_frame(input, set_p1_bad, sizeof(set_p1_bad));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 4);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x86\x00", 10));

	/* Valid SET caches rule for port 1 read-back while port 2 stays transparent. */
	init_ctc_frame(input, set_p1_tag, sizeof(set_p1_tag));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 4);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x80\x00", 10));

	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x05\x01\x81\x00\x00\x29\x00", 15));

	init_ctc_frame(input, get_p2_v30, sizeof(get_p2_v30));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x37\x00\x01\x04\x01\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));

	/* Advancing MPCP epoch resets cached VLAN rules back to transparent mode. */
	backend.epoch = 1;
	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x01\x00\x00", 11));

	/* 0x37 port object with leading 0x00000002 (PonWRT/ZTE style) is also accepted. */
	{
		static const uint8_t get_p2_zero_type[] = {
			0x11, 0x11, 0x11, 1,
			0x37, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x02,
			0xc7, 0x00, 0x21, 0x00
		};

		init_ctc_frame(input, get_p2_zero_type, sizeof(get_p2_zero_type));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 2);
		assert(!memcmp(output + 22, "\x37\x00\x01\x04\x00\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));
	}

	/* Carrier/vendor extended SET 0xC7/0x8024 (size=3) is acknowledged with 0x80. */
	{
		static const uint8_t set_c7_8024[] = {
			0x11, 0x11, 0x11, 3,
			0xc7, 0x80, 0x24, 0x03, 0x11, 0x22, 0x33, 0x00
		};

		init_ctc_frame(input, set_c7_8024, sizeof(set_c7_8024));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\xc7\x80\x24\x80\x00", 5));
	}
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
	check_port_vlan_get_set();
	puts("PASS: Capabilities-3 (0xC7/0x000C) and Port VLAN GET/SET (0xC7/0x0021)");
	return 0;
}
