#include "globals.h"
#ifdef READER_TONGFANG
#include "oscam-work.h"
#include "reader-common.h"
#include <time.h>
#include "module-dvbapi-histb.h"

// returns 1 if cw_is_valid, returns 0 if cw is all zeros
static int32_t cw_is_valid(uint8_t *cw)
{
	int32_t i;

	for(i = 0; i < 8; i++)
	{
		if(cw[i] != 0) // test if cw = 00
		{
			return OK;
		}
	}
	return ERROR;
}

static void tongfang_restart_reader(struct s_reader *reader, uint16_t status)
{
	/* Call only after transport failure or a malformed multi-APDU response. */
	if(reader->card_status == CARD_NEED_INIT || !reader->client)
	{
		return;
	}

	rdr_log(reader,
			"Tongfang card session failed (status 0x%04X); scheduling a reader reinitialization.",
			status);
	reader->card_status = CARD_NEED_INIT;
	add_job(reader->client, ACTION_READER_RESTART, NULL, 0);
}

static int32_t tongfang_read_data(struct s_reader *reader, uint8_t size, uint8_t *cta_res, uint16_t *status)
{
	uint8_t read_data_cmd[] = {0x00, 0xc0, 0x00, 0x00, 0xff};
	uint16_t cta_lr;

	read_data_cmd[4] = size;
	write_cmd(read_data_cmd, NULL);

	if(cta_lr < 2)
	{
		*status = 0;
		return ERROR;
	}

	*status = (cta_res[cta_lr - 2] << 8) | cta_res[cta_lr - 1];

	return (cta_lr - 2);
}

static int32_t tongfang_log_paired_stbs(struct s_reader *reader)
{
	static const uint8_t query_cmd[] = {
		0x80, 0x46, 0x00, 0x00, 0x04, 0x01, 0x00, 0x3A, 0x1E
	};
	uint8_t data[30] = { 0 };
	uint16_t status = 0;
	int32_t data_len = 0;
	uint8_t paired_count = 0;
	uint8_t readsize = 0;
	int32_t i;
	int32_t j;
	def_resp;

	write_cmd(query_cmd, query_cmd + 5);

	if(cta_lr < 2)
	{
		rdr_log(reader, "error: querying paired Tongfang STBs returned no status.");
		return ERROR;
	}

	status = (cta_res[cta_lr - 2] << 8) | cta_res[cta_lr - 1];
	if(status == 0x9000 && cta_lr > 2)
	{
		data_len = cta_lr - 2;
		if(data_len > (int32_t)sizeof(data))
		{
			data_len = sizeof(data);
		}
		memcpy(data, cta_res, data_len);
	}
	else if((status & 0xFF00) == 0x6000 ||
			(status & 0xFF00) == 0x6100)
	{
		readsize = status & 0xFF;
		if(readsize > sizeof(data))
		{
			rdr_log(reader,
					"error: paired Tongfang STB response is too large (%u).",
					readsize);
			return ERROR;
		}
		data_len = tongfang_read_data(reader, readsize, data, &status);
	}

	if(status != 0x9000 || data_len < 0)
	{
		rdr_log(reader,
				"error: querying paired Tongfang STBs failed (status 0x%04X).",
				status);
		return ERROR;
	}

	for(i = 0; i + 6 <= data_len && paired_count < 5; i += 6)
	{
		for(j = 0; j < 6; j++)
		{
			if(data[i + j] != 0)
			{
				paired_count++;
				break;
			}
		}
	}

	rdr_log(reader,
			"card reports %u paired Tongfang STB%s; IDs are intentionally not logged.",
			paired_count, paired_count == 1 ? "" : "s");

	return OK;
}

static int32_t tongfang_card_init(struct s_reader *reader, ATR *newatr)
{
	const uint8_t get_ppua_cmdv1[] = {0x00, 0xa4, 0x04, 0x00, 0x05, 0xf9, 0x5a, 0x54, 0x00, 0x06};
	const uint8_t get_ppua_cmdv3[] = {0x80, 0x46, 0x00, 0x00, 0x04, 0x07, 0x00, 0x00, 0x08};
	uint8_t get_serial_cmdv1[] = {0x80, 0x32, 0x00, 0x00, 0x58};
	uint8_t get_serial_cmdv2[] = {0x80, 0x46, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x04};
	uint8_t get_serial_cmdv3[] = {0x80, 0x46, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x14};
	uint8_t get_commkey_cmd[17] = {0x80, 0x56, 0x00, 0x00, 0x0c};
	/* 本地改动：0x80 0x56 的报文体必须与本板固件逐字节一致，否则卡返回的
	 * EK1 对应的 TSK 与硬件梯级期望的 TSK 不同 —— 现象是卡回 70 字节（带 12 82 10
	 * 的 CW 块）、cmd2 返回 err=0、寄存器全对，但画面永远全黑。
	 * 本板（3 号板，efuse chip_id=0x0018055E）已验证的格式：
	 *   80 56 00 00 22 | 8B nonce | 01 B2 96 36 83 15 | chip_id(4,BE) | FF | 00 x 15
	 * 其中 01B29636 8315 是 CDCASTB_Init 的 movw/movt 构建号常量，原模板用的是
	 * 别家构建的 01 6E 6D 52 83 15，尾部也多了 c6 ff 两个字节。 */
	uint8_t get_sessionkey_cmdv4[39] = {0x80, 0x56, 0x00, 0x00, 0x22, 0xe4, 0xf4, 0x4c, 0x23, 0xb6, 0x90, 0x8f, 0xca, 0x01, 0xb2, 0x96, 0x36, 0x83, 0x15, 0x0, 0x18, 0x5, 0x5e, 0xff, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0};
	//uint8_t get_commkey_cmdv4[39] = {0x80, 0x56, 0x00, 0x00, 0x22, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0};
	uint8_t confirm_commkey_cmd[21] = {0x80, 0x4c, 0x00, 0x00, 0x10};
	uint8_t pairing_cmd[9] = {0x80, 0x4c, 0x00, 0x00, 0x04, 0xFF, 0xFF, 0xFF, 0xFF};

	uint8_t data[257];
	uint8_t card_id[20];
	uint16_t status = 0;
	uint8_t boxID[] = {0xFF, 0xFF, 0xFF, 0xFF};
	uint8_t zero[8] = {0};
	uint8_t deskey[8];
	int32_t i;
	uint32_t calibsn = 0;
	int8_t readsize = 0;
	char *tmp;

	get_atr;
	def_resp;

	if(atr_size == 8 && atr[0] == 0x3B && atr[1] == 0x64)
	{
		reader->tongfang_version = 1;
	}
	else if(atr_size > 9 && atr[0] == 0x3B && (atr[1] & 0xF0) == 0x60 && 0 == memcmp(atr + 4, "NTIC", 4))
	{
		reader->tongfang_version = atr[8] - 0x30 + 1;
	}
	else if((atr_size == ((uint32_t)(atr[1] & 0x0F) + 4)) && (atr[0] == 0x3B) && ((atr[1] & 0xF0) == 0x60) && (atr[2] == 0x00) && ((atr[3] & 0xF0) == 0x00))
	{
		reader->tongfang_version = 2;
	}
	else
	{
		return ERROR; //not yxsb/yxtf
	}

	uint32_t cas_version = reader->tongfang_version & 0x00FFFFL;

	reader->caid = 0x4A02;
	reader->nprov = 1;
	memset(reader->prid, 0x00, sizeof(reader->prid));
	memset(card_id, 0, sizeof(card_id));
	memset(reader->hexserial, 0, 8);

	if(reader->tongfang_boxid > 0)
	{
		for(i = 0; (size_t)i < sizeof(boxID); i++)
		{
			boxID[i] = (reader->tongfang_boxid >> (8 * (3 - i))) % 0x100;
		}
	}

	if(cas_version <= 2)
	{	//tongfang 1-2
		write_cmd(get_ppua_cmdv1, get_ppua_cmdv1 + 5);
		if((cta_res[cta_lr - 2] != 0x90) || (cta_res[cta_lr - 1] != 0x00))
		{
			return ERROR;
		}
		rdr_log(reader, "Tongfang %d card detected", cas_version);

		//get card serial
		if(atr[8] == 0x31)
		{	//degrade card from version 3
			write_cmd(get_serial_cmdv2, get_serial_cmdv2 + 5);
			if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
			{
				rdr_log(reader, "error: get card serial failed.");
				return ERROR;
			}
			readsize = cta_res[cta_lr - 1];
			if(readsize != tongfang_read_data(reader, readsize, data, &status) || status != 0x9000)
			{
				rdr_log(reader, "error: card get serial data failed.");
				return ERROR;
			}
			memcpy(reader->hexserial + 2, data, 4);
		}
		else
		{
			write_cmd(get_serial_cmdv1, get_serial_cmdv1 + 5);
			if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
			{
				rdr_log(reader, "error: get card serial failed.");
				return ERROR;
			}
			readsize = cta_res[cta_lr - 1];
			if(readsize != tongfang_read_data(reader, readsize, data, &status) || status != 0x9000)
			{
				rdr_log(reader, "error: card get serial data failed.");
				return ERROR;
			}
			memcpy(reader->hexserial + 2, cta_res, 4);
		}

		// check pairing
		write_cmd(pairing_cmd, pairing_cmd + 5);
		if((cta_res[cta_lr - 2] == 0x94) && (cta_res[cta_lr - 1] == 0xB1))
		{
			rdr_log_dbg(reader, D_READER, "the card needlessly pairing with any box.");
		}
		else if((cta_res[cta_lr - 2] == 0x94) && (cta_res[cta_lr - 1] == 0xB2))
		{
			if(reader->tongfang_boxid > 0)
			{
				memcpy(pairing_cmd + 5, boxID, sizeof(boxID));
				write_cmd(pairing_cmd, pairing_cmd + 5);

				if((cta_res[cta_lr - 2] != 0x90) ||
						(cta_res[cta_lr - 1] != 0x00))
				{
					rdr_log(reader,
							"error: this card rejected the configured BoxID (status 0x%02X%02X).",
							cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
				}
				else
				{
					rdr_log(reader,
							"Tongfang pairing succeeded with the configured BoxID.");
				}
			}
			else
			{
				rdr_log(reader,
						"card is paired with another STB; automatic PIN/BoxID guessing is disabled.");
				if(tongfang_log_paired_stbs(reader) != OK)
				{
					rdr_log(reader,
							"warning: paired STB information is unavailable; card initialization will continue.");
				}
			}
		}
		else
		{
			rdr_log(reader, "error: this card pairing failed with the box(return code:0x%02X%02X).", cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
		}

	}
	else if(cas_version == 3)
	{	//tongfang 3
		write_cmd(get_ppua_cmdv3, get_ppua_cmdv3 + 5);
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		if(readsize != tongfang_read_data(reader, readsize, data, &status))
		{
			rdr_log(reader, "error: get ppua v3 failed.");
			return ERROR;
		}

		rdr_log(reader, "Tongfang3 card detected");

		// get commkey
		if(!reader->tongfang3_deskey_length)
		{
			rdr_log(reader, "error: tongfang3_deskey must be configured.");
			return ERROR;
		}
		else
		{
			memcpy(deskey, reader->tongfang3_deskey, sizeof(reader->tongfang3_deskey));
		}
		memcpy(data, zero, sizeof(zero));
		des_ecb_encrypt(data, deskey, 8);
		memcpy(get_commkey_cmd + 5, data, 8);
		if(reader->tongfang3_calibsn > 0)
		{
			calibsn = reader->tongfang3_calibsn;
		}
		else
		{
			rdr_log(reader, "error: tongfang3_calibsn must be configured.");
			return ERROR;
		}
		get_commkey_cmd[5 + 8] = (calibsn >> 24) & 0xFF;
		get_commkey_cmd[5 + 8 + 1] = (calibsn >> 16) & 0xFF;
		get_commkey_cmd[5 + 8 + 2] = (calibsn >> 8) & 0xFF;
		get_commkey_cmd[5 + 8 + 3] = (calibsn) & 0xFF;
		write_cmd(get_commkey_cmd, get_commkey_cmd + 5);
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			rdr_log(reader,"error: get card commkey failed.");
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		if(readsize != tongfang_read_data(reader, readsize, data, &status))
		{
			rdr_log(reader, "error: get card seed failed.");
			return ERROR;
		}
		//rdr_log(reader, "card seed got.");
		memcpy(reader->tongfang3_commkey, data, 8);
		des_ecb_encrypt(reader->tongfang3_commkey, deskey, 8);

		rdr_log_dbg(reader, D_READER, "card commkey got(%llX)",(unsigned long long)b2ll(8,reader->tongfang3_commkey));

		//get card serial
		write_cmd(get_serial_cmdv3, get_serial_cmdv3 + 5);
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			rdr_log(reader, "error: get card serial failed.");
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		if(readsize != tongfang_read_data(reader, readsize, data, &status) || status != 0x9000)
		{
			rdr_log(reader, "error: card get serial failed.");
			return ERROR;
		}
		//rdr_log(reader, "card serial got.");

		memset(reader->hexserial, 0, 8);
		memcpy(reader->hexserial + 2, data, 4); // might be incorrect offset

		memcpy(card_id, data + 4, (readsize - 4) > ((int32_t)sizeof(card_id) - 1) ? (int32_t)sizeof(card_id) - 1 : readsize - 5);
		card_id[sizeof(card_id) - 1] = '\0';

		//confirm commkey and pairing
		memcpy(data, reader->stbid, sizeof(reader->stbid));
		des_ecb_encrypt(data, reader->tongfang3_commkey, 8);

		if(reader->tongfang_boxid > 0)
		{
			memcpy(zero + 2, boxID, 4);
		}
		memcpy(data + 8, zero, 8);
		des_ecb_encrypt(data + 8, reader->tongfang3_commkey, 8);

		memcpy(confirm_commkey_cmd + 5, data, 16);
		write_cmd(confirm_commkey_cmd, confirm_commkey_cmd + 5);

		if((cta_res[cta_lr - 2] & 0xf0) == 0x60)
		{
			readsize = cta_res[cta_lr - 1];
			if(readsize != tongfang_read_data(reader, readsize, data, &status))
			{
				rdr_log(reader, "error: confirm commkey failed(read response data failed).");
			}

			if(data[0] == 0x90 && data[1] == 0x00)
			{
				rdr_log_dbg(reader, D_READER, "the card pairing with any box succeed.");
			}
			else if(data[0] == 0x94 && data[1] == 0xB1)
			{
				rdr_log_dbg(reader, D_READER, "the card needlessly pairing with any box");
			}
			else if (data[0] == 0x94 && data[1] == 0xB2)
			{
				rdr_log(reader, "error: this card pairing failed with the box, please check your boxid setting.");
			}
		}
		else
		{
			if(cta_res[cta_lr - 2] == 0x90 && cta_res[cta_lr - 1] == 0x00)
			{
				rdr_log_dbg(reader, D_READER, "the card pairing with any box succeed.");
			}
			else if(cta_res[cta_lr - 2] == 0x94 && cta_res[cta_lr - 1] == 0xB1)
			{
				rdr_log_dbg(reader, D_READER, "the card needlessly pairing with any box");
			}
			else if(cta_res[cta_lr - 2] == 0x94 && cta_res[cta_lr - 1] == 0xB2)
			{
				rdr_log(reader, "error: this card pairing failed with the box, please check your boxid setting.");
			}
			else if(cta_res[cta_lr - 2] == 0x94 && cta_res[cta_lr - 1] == 0xB4)
			{
				rdr_log(reader, "error: this card initializing failed, please check your deskey setting, calibsn setting, and verify that stbid starts with 0000 or 0100.");
			}
			else
			{
				rdr_log(reader, "error: confirm commkey failed(return code:0x%02X%02X).", cta_res[cta_lr - 2], cta_res[cta_lr - 1]);
			}
		}
	}
	else if (cas_version == 4)
	{
		// tongfang 4 WIP
		//const uint8_t staticKeySchedule[96] = {0xe4, 0x33, 0xfb, 0x1a, 0xd1, 0xd7, 0xaf, 0xd1, 0x33, 0xf2, 0x8d, 0x3c, 0x18, 0xf9, 0x6b, 0xf4, 0xf4, 0x35, 0x4c, 0xbe, 0x3e, 0x26, 0x93, 0xcf, 0x9f, 0x93, 0x7c, 0xcd, 0xc8, 0xe7, 0x9a, 0x7d, 0xd7, 0xe8, 0x27, 0x1f, 0xf2, 0x19, 0x46, 0x5e, 0x67, 0xe4, 0xbc, 0x46, 0xe8, 0x6b, 0x35, 0xfa, 0x38, 0xd9, 0x66, 0x72, 0x22, 0x33, 0xe4, 0x66, 0xa7, 0xcb, 0x8b, 0x4c, 0x2c, 0x4e, 0x99, 0x8a, 0x28, 0xb2, 0x4f, 0x16, 0x91, 0x99, 0x99, 0xc8, 0x66, 0x22, 0x52, 0xe5, 0x73, 0x33, 0x59, 0x9c, 0xca, 0xd3, 0x15, 0x19, 0x33, 0x91, 0xcc, 0x45, 0xcd, 0x64, 0x64, 0xa9, 0x44, 0xe6, 0x97, 0x27};
		//uint8_t dynamicKeySchedule[96];
		//uint32_t chipID = 0x0018055E;
		//uint8_t sessionKey[16] = {0};
		reader->tongfang4_chipID = 0x0018055E;
		rdr_log(reader,"chipID got: %08X",reader->tongfang4_chipID);
		get_sessionkey_cmdv4[19]=(uint8_t)(reader->tongfang4_chipID>>24);
		get_sessionkey_cmdv4[20]=(uint8_t)(reader->tongfang4_chipID>>16);
		get_sessionkey_cmdv4[21]=(uint8_t)(reader->tongfang4_chipID>>8);
		get_sessionkey_cmdv4[22]=(uint8_t)reader->tongfang4_chipID;
		write_cmd(get_ppua_cmdv3, get_ppua_cmdv3 + 5);
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		if(readsize != tongfang_read_data(reader, readsize, data, &status))
		{
			rdr_log(reader, "error: get ppua v4 failed.");
			return ERROR;
		}

		rdr_log(reader, "Tongfang4 card detected");
		{
			char *tx = NULL;
			if (cs_malloc(&tx, 39 * 3 + 1))
			{
				rdr_log(reader, "HHSK send: %s",
					cs_hexdump(1, get_sessionkey_cmdv4, 39, tx, 39 * 3 + 1));
				NULLFREE(tx);
			}
		}
		write_cmd(get_sessionkey_cmdv4, get_sessionkey_cmdv4 + 5);
		//4号板 get sessionkey cmd: 80 56 00 00 22 56 81 44 b1 32 00 f5 bd be 01 6e 6d 52 83 15 00 0e ff c6 ff 00 00 00 00 00 00 00 00 00 00 00 00 00
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			rdr_log(reader,"error: get sessionkey failed.");
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		if(readsize == 0)
		{
			rdr_log(reader, "Warning: Card reports sessionkey size is 0 bytes, sessionkey maybe incorrect.");
		}
		if (readsize != tongfang_read_data(reader, readsize, data, &status))
		{
			rdr_log(reader, "error: get sessionkey failed.");
			return ERROR;
		}
		{
			char *rx = NULL;
			if (cs_malloc(&rx, 40 * 3 + 1))
			{
				rdr_log(reader, "HHSK recv len=%d: %s", readsize,
					cs_hexdump(1, data, readsize > 40 ? 40 : readsize, rx, 40 * 3 + 1));
				NULLFREE(rx);
			}
		}
		memcpy(reader->tongfang4_sessionKey, data + 11, 16);
		if (cs_malloc(&tmp, 49))
		{
			rdr_log(reader, "sessionkey: %s", cs_hexdump(1, reader->tongfang4_sessionKey, 16, tmp, 49));
			NULLFREE(tmp);
		}
		{
			FILE *sf = fopen("/tmp/hhsk.bin", "wb");
			if (sf)
			{
				fwrite(reader->tongfang4_sessionKey, 1, 16, sf);
				fclose(sf);
			}
		}
		if(histb_load_session_key(reader->tongfang4_sessionKey) == -1)
		{
			rdr_log(reader, "error: set sessionkey failed.");
			return ERROR;
		}
		else{
			rdr_log(reader, "set sessionkey success.");
		}
		//get card serial
		write_cmd(get_serial_cmdv3, get_serial_cmdv3 + 5);
		if((cta_res[cta_lr - 2] & 0xf0) != 0x60)
		{
			rdr_log(reader, "error: get card serial failed.");
			return ERROR;
		}
		readsize = cta_res[cta_lr - 1];
		
		if(readsize != tongfang_read_data(reader, readsize, data, &status) || status != 0x9000)
		{
			rdr_log(reader, "error: card get serial failed.");
			return ERROR;
		}
		memset(reader->hexserial, 0, 8);
		memcpy(reader->hexserial + 2, data, 4); // might be incorrect offset
		//card_id string losts last digit.
		if(cas_version == 3)
			memcpy(card_id, data + 4, (readsize - 4) > ((int32_t)sizeof(card_id) - 1) ? (int32_t)sizeof(card_id) - 1 : readsize - 5);
		else if(cas_version == 4)
			memcpy(card_id, data + 4, (readsize - 4) > ((int32_t)sizeof(card_id) - 1) ? (int32_t)sizeof(card_id) - 1 : readsize - 4);
		card_id[sizeof(card_id) - 1] = '\0';

	}
	else
	{
		rdr_log(reader, "error: NTIC%c card not support yet!", atr[8]);
		return ERROR;
	}
	if(cas_version == 3)
		rdr_log_sensitive(reader, "type: Tongfang, caid: %04X, serial: {%llu}, hex serial: {%llX}, Card ID: {%s}, BoxID: {%08X}", reader->caid, (unsigned long long) b2ll(6, reader->hexserial), (unsigned long long) b2ll(4, reader->hexserial + 2), card_id, b2i(4, boxID));
	else if(cas_version == 4)
		rdr_log_sensitive(reader, "type: Tongfang, caid: %04X, serial: {%llu}, hex serial: {%llX}, Card ID: {%s}", reader->caid, (unsigned long long) b2ll(6, reader->hexserial), (unsigned long long) b2ll(4, reader->hexserial + 2), card_id);
	return OK;
}
/*
Example ECM NTIC3:
80 3A 03 E9 4B 3A EF 22 C0 00 26 2A B0 47 27 A2
78 23 28 7F 3E 0A 03 E6 D3 33 01 CC 7F 81 7C AF
6C 6A 6A 7C 4C 16 02 09 00 01 00 01 2E B7 9E A8
C0 E6 E0 0D 6F D4 9A 0E F0 97 CD 88 0B 0B 0A 0F
FF 0A 02 BD 27 4D 0A 5D 41 06 19 54 CF 18 61 56
BF
*/
/*
Example ecm:
03 85 80 70 61 8E 2A 16 4F 00 12 0F 21 5A E5 6A
8F 4D C1 57 4E 24 2A 38 3C 26 8A 4C C2 74 A1 23
9F 12 43 80 3A 16 4F 3E 8E 2A C0 40 0F 22 94 E4
6A 89 F1 09 38 8F DF 3D 08 A6 29 1A 61 98 31 82
7F 34 55 74 0E A3 54 38 01 09 00 01 00 01 D9 31
A5 1B 8B CA A8 95 E0 D1 24 7D 36 8C F6 89 4A F7
B2 3A 74 3D D1 D4

Example ecm:
81 70 76 22 91 14 96 01 0C 17 C4 00 12 09 5A 00
98 80 B0 D8 65 32 1B 26 03 F0 21 3B 8C 07 15 12
58 80 3A 14 96 53 22 91 C0 04 17 C5 61 C0 FF 3A
D9 3C EE 51 CD 6E 70 A2 EC 71 FF 0F D6 E8 52 D6
69 C2 7F 07 0F 83 02 09 00 01 00 01 B5 AC C0 8D
7A B0 65
*/
/**
 * @brief 处理同方 ECM(授权控制信息)请求，获取控制字(CW)
 * 
 * 该函数负责处理来自客户端的 ECM 请求，通过智能卡进行解密运算，
 * 最终获取用于解扰的控制字。支持同方 CAS 版本 3 的加密处理。
 * 
 * @param reader 读卡器结构体指针，包含读卡器配置和状态信息
 *                - reader->tongfang_version: 同方 CAS 版本号
 *                - reader->tongfang3_commkey: 版本 3 通信密钥
 * @param er ECM 请求结构体指针，包含原始 ECM 数据
 *           - er->ecm: ECM 数据缓冲区
 *           - er->ecmlen: ECM 数据长度
 * @param ea ECM 响应结构体指针，用于存储返回的控制字
 *           - ea->cw: 控制字输出缓冲区(16 字节)
 * 
 * @return 操作状态码
 *         - OK: 成功获取有效的控制字
 *         - ERROR: 处理过程中出现错误，包括:
 *                  * ECM 数据长度校验失败
 *                  * ECM 数据格式无效
 *                  * 卡片通信失败
 *                  * 返回数据长度不足
 *                  * 控制字校验失败
 * 
 * @note 函数执行流程:
 *       1. 验证 ECM 数据长度和格式
 *       2. 定位并提取有效的 ECM 命令
 *       3. 发送命令到智能卡并读取响应
 *       4. 解析返回数据获取控制字
 *       5. 对版本 3 CAS 进行 DES 加密处理
 *       6. 验证控制字有效性
 */
static int32_t tongfang_do_ecm(struct s_reader *reader, const ECM_REQUEST *er, struct s_ecm_answer *ea)
{
	uint8_t ecm_buf[512];	//{0x80,0x3a,0x00,0x01,0x53};
	uint8_t *ecm_cmd = ecm_buf;
	int32_t ecm_len = 0;
	uint8_t data[256] = {0};
	char *tmp;
	int32_t i = 0;
	size_t write_len = 0;
	size_t read_size = 0;
	int32_t data_len = 0;
	uint16_t status = 0;

	uint32_t cas_version = reader->tongfang_version & 0x00FFFFL;

	def_resp;
	// 记录 ECM 原始数据用于调试
	if(cs_malloc(&tmp, er->ecmlen * 3 + 1))
	{
		rdr_log_dbg(reader, D_IFD, "ECM: %s", cs_hexdump(1, er->ecm, er->ecmlen, tmp, er->ecmlen * 3 + 1));
		NULLFREE(tmp);
	}
	// 验证 SCT 包长度是否合法
	if((ecm_len = check_sct_len(er->ecm, 3)) < 0)
	{
		rdr_log(reader, "error: check_sct_len failed, smartcard section too long %d > %zd", SCT_LEN(er->ecm), sizeof(er->ecm) - 3);
		return ERROR;
	}
	//rdr_log(reader, "ECM len: %d",ecm_len);
	// 在 ECM 数据中搜索有效的命令起始位置(特征码：0x80 0x3a)，且providerID=ECM[5],ECM[6]
	for(i = 0; i + 4 < ecm_len; i++)
	{
		if((er->ecm[i] == 0x80) && (er->ecm[i + 1] == 0x3a) && (er->ecm[i + 2] == er->ecm[5]) && (er->ecm[i + 3] == er->ecm[6]))
		{
			break;
		}
	}
	if(i + 4 >= ecm_len)
	{
		rdr_log(reader, "error: invalid ecm data...");
		return ERROR;
	}
	// 计算需要写入卡片的命令长度
	write_len = er->ecm[i + 4] + 5;
	if(write_len > (size_t)(ecm_len - i))
	{
		rdr_log(reader, "error: embedded ECM command exceeds section (%zd > %d).",
				write_len, ecm_len - i);
		return ERROR;
	}
	if(write_len > (sizeof(ecm_buf)))
	{
		if(write_len > MAX_ECM_SIZE || !cs_malloc(&ecm_cmd,write_len))
		{
			rdr_log(reader, "error: ecm data too long,longer than sizeof ecm_buf(%zd > %zd).", write_len, sizeof(ecm_buf));
			return ERROR;
		}
	}
	// 复制 ECM 命令并转换为卡片命令格式
	memcpy(ecm_cmd, er->ecm + i, write_len);
	if(card_write(reader, ecm_cmd, ecm_cmd + 5, cta_res, &cta_lr))
	{
		if(ecm_cmd != ecm_buf)
		{
			NULLFREE(ecm_cmd);
		}
		rdr_log(reader, "error: card transport failed while submitting ECM.");
		tongfang_restart_reader(reader, 0);
		return ERROR;
	}
	// 解析卡片返回的响应长度
	if(cta_lr >= 4)
	{
		read_size = cta_res[1];
	}
	else if(cta_lr >= 2)
	{
		status = (cta_res[cta_lr - 2] << 8) | cta_res[cta_lr - 1];
		if(cta_res[cta_lr - 2] == 0x60 || cta_res[cta_lr - 2] == 0x61)
		{
			read_size = cta_res[cta_lr - 1];
		}
		else
		{
			/* A valid status word rejects this ECM, not the established session. */
			rdr_log(reader,
					"error: card rejected the ECM command with status 0x%04X.",
					status);
			if(ecm_cmd != ecm_buf)
			{
				NULLFREE(ecm_cmd);
			}
			return ERROR;
		}
	}
	else
	{
		rdr_log(reader, "error: card returned no status for the ECM command.");
		if(ecm_cmd != ecm_buf)
		{
			NULLFREE(ecm_cmd);
		}
		tongfang_restart_reader(reader, 0);
		return ERROR;
	}

	if(ecm_cmd != ecm_buf)
	{
		NULLFREE(ecm_cmd);
	}
	// 验证读取数据长度是否超出缓冲区范围
	if(read_size > sizeof(data))
	{
		rdr_log(reader, "error: read_size is bigger than sizeof data.(%zd>%zd)", read_size, sizeof(data));
		return ERROR;
	}
	// 从卡片读取实际数据
	data_len = tongfang_read_data(reader, read_size, data, &status);
	if(data_len < 24 || status != 0x9000)
	{
		rdr_log(reader,
				"error: card return cw data failed, return data len=%d, status=0x%04X.",
				data_len, status);
		tongfang_restart_reader(reader, status);
		return ERROR;
	}
	{
		char *dbg = NULL;
		if(data_len > 0 && cs_malloc(&dbg, 301))
		{
			int32_t dn = data_len > 100 ? 100 : data_len;
			rdr_log(reader, "ECM resp len=%d: %s", data_len,
				cs_hexdump(1, data, dn, dbg, 301));
			NULLFREE(dbg);
		}
		{
			uint8_t kk[16], a[8], b[8], c[8], d[8];
			memcpy(kk, reader->tongfang4_sessionKey + 8, 8);
			memcpy(kk + 8, reader->tongfang4_sessionKey, 8);
			memcpy(a, data + 46, 8); des_ecb3_decrypt(a, reader->tongfang4_sessionKey);
			memcpy(b, data + 46, 8); des_ecb3_decrypt(b, kk);
			memcpy(c, data + 46, 8); des_ecb3_encrypt(c, reader->tongfang4_sessionKey);
			memcpy(d, data + 54, 8); des_ecb3_decrypt(d, reader->tongfang4_sessionKey);
			if(cs_malloc(&dbg, 201))
			{
				rdr_log(reader, "DEC[46]asis=%s swap=%s enc=%s  DEC[54]=%s",
					cs_hexdump(1, a, 8, dbg, 201),
					cs_hexdump(1, b, 8, dbg, 201),
					cs_hexdump(1, c, 8, dbg, 201),
					cs_hexdump(1, d, 8, dbg, 201));
				NULLFREE(dbg);
			}
		}
	}

	// 根据 ECM 类型提取控制字 (奇偶密钥处理方式不同)
	if(cas_version == 4)
	{
		if(!(er->ecm[0] & 0x01))
		{
			/* tid=0x80 = EVEN：前半是当前 even，后半是下一份 odd */
			memcpy(ea->cw, data + 46, 16);
			histb_stash_cw(er->caid, er->prid, er->pid, ea->cw);
			rdr_log(reader, "HHCW even分支 d46=%02X%02X%02X%02X%02X%02X%02X%02X cw=%02X%02X%02X%02X%02X%02X%02X%02X",
				data[46],data[47],data[48],data[49],data[50],data[51],data[52],data[53],
				ea->cw[0],ea->cw[1],ea->cw[2],ea->cw[3],ea->cw[4],ea->cw[5],ea->cw[6],ea->cw[7]);
			/* 本地改动：CW 不在这里写硬件。
			 * reader 只拿到 ECM，不知道它属于哪个 adapter（哪个频点），
			 * 写死槽号会让多频点互相覆盖。改为回传 CW，
			 * 由 module-dvbapi.c: dvbapi_send_dcw() 按 adapter 反查槽后统一写。 */
		}
		else
		{
			/* tid=0x81 = ODD：前半是当前 odd，后半是下一份 even */
			/* tid=0x81 = ODD：data+46 是当前 odd，data+54 是下一份 even。
			 * 但 OSCam 的 ea->cw 约定永远是 [0:8]=EVEN、[8:16]=ODD，
			 * 所以这里必须交换，否则奇偶写反，画面全黑。 */
			memcpy(ea->cw + 8, data + 46, 8);	/* odd  -> 后半 */
			memcpy(ea->cw, data + 54, 8);		/* even -> 前半 */
			histb_stash_cw(er->caid, er->prid, er->pid, ea->cw);
			rdr_log(reader, "HHCW odd分支 d46=%02X%02X%02X%02X d54=%02X%02X%02X%02X cw=%02X%02X%02X%02X%02X%02X%02X%02X",
				data[46],data[47],data[48],data[49],data[54],data[55],data[56],data[57],
				ea->cw[0],ea->cw[1],ea->cw[2],ea->cw[3],ea->cw[4],ea->cw[5],ea->cw[6],ea->cw[7]);
			/* 本地改动：同上，交给 dvbapi_send_dcw() 决定槽号。 */
		}
	}
	else if (cas_version == 3)
	{
		if(!(er->ecm[0] & 0x01))
		{
			memcpy(ea->cw, data + 8, 16);
		}
		else
		{
			memcpy(ea->cw, data + 16, 8);
			memcpy(ea->cw + 8, data + 8, 8);
		}			
	}
	else
	{
		rdr_log(reader,"error: card system unsupported.");
		return ERROR;
	}
	
	// CN：验证控制字有效性 (全零表示无效，可能是 boxid 错误导致)
	// All zeroes is no valid CW, can be a result of wrong boxid
	if(!cw_is_valid(ea->cw) || !cw_is_valid(ea->cw + 8))
	{
		rdr_log(reader,"error: cw is invalid.");
		return ERROR;
	}
	// 对 CAS 版本 3 的控制字进行 DES 加密处理
	if(cas_version == 3)
	{
		des_ecb_encrypt(ea->cw, reader->tongfang3_commkey, 8);
		des_ecb_encrypt(ea->cw + 8, reader->tongfang3_commkey, 8);
	}

	return OK;
}

static int32_t tongfang_do_emm(struct s_reader *reader, EMM_PACKET *ep)
{
	uint8_t emm_cmd[200];
	def_resp;
	int32_t section_len;
	size_t write_len;

	if(ep->emmlen < 16)
	{
		rdr_log(reader, "error: Tongfang EMM is too short (%d).", ep->emmlen);
		return ERROR;
	}

	section_len = SCT_LEN(ep->emm);
	if(section_len < 16 || section_len > ep->emmlen)
	{
		rdr_log(reader,
				"error: invalid Tongfang EMM section length (%d, buffer %d).",
				section_len, ep->emmlen);
		return ERROR;
	}

	write_len = ep->emm[15] + 5;
	if(write_len > sizeof(emm_cmd) || write_len > (size_t)(section_len - 11))
	{
		rdr_log(reader,
				"error: embedded Tongfang EMM command exceeds section or buffer (%zd).",
				write_len);
		return ERROR;
	}
	memcpy(emm_cmd, ep->emm + 11, write_len);

	if(card_write(reader, emm_cmd, emm_cmd + 5, cta_res, &cta_lr))
	{
		rdr_log(reader, "error: card transport failed while submitting EMM.");
		tongfang_restart_reader(reader, 0);
		return ERROR;
	}

	return OK;
}

static int32_t tongfang_card_info(struct s_reader *reader)
{
	static const uint8_t get_provider_cmd[] = {0x80, 0x44, 0x00, 0x00, 0x08};
	uint8_t get_subscription_cmd[] = {0x80, 0x48, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x13};
	static const uint8_t get_agegrade_cmd[] = {0x80, 0x46, 0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x09};
	def_resp;
	int32_t i;
	uint8_t data[256];
	uint16_t status = 0;

	write_cmd(get_provider_cmd, NULL);
	if((cta_res[cta_lr - 2] != 0x90) || (cta_res[cta_lr - 1] != 0x00))
	{
		return ERROR;
	}

	reader->nprov = 0;
	memset(reader->prid, 0x00, sizeof(reader->prid));

	for(i = 0; i < 4; i++)
	{
		if((cta_res[i * 2] != 0xFF) || (cta_res[i * 2 + 1] != 0xFF))
		{
			const int32_t default_provider =
				(cta_res[i * 2] == 0x00) &&
				(cta_res[i * 2 + 1] == 0x00);
			int j;
			int found = 0;
			for(j = 0; j < reader->nprov; j++)
			{
				if(reader->nprov > 0 && reader->prid[j][2] == cta_res[i * 2] && reader->prid[j][3] == cta_res[i * 2 + 1])
				{
					found = 1;
					break;
				}
			}

			if(found == 1)
			{
				continue;
			}

			memcpy(&reader->prid[reader->nprov][2], cta_res + i * 2, 2);
			if(!default_provider)
			{
				rdr_log(reader, "Provider:%06X", b2i(2, cta_res + i * 2));
			}
			reader->nprov ++;
		}
	}

	cs_clear_entitlement(reader);

	for(i = 0; i < reader->nprov; i++)
	{
		const int32_t default_provider =
			(reader->prid[i][2] == 0x00) &&
			(reader->prid[i][3] == 0x00);
		int32_t data_len;

		get_subscription_cmd[2] = reader->prid[i][2];
		get_subscription_cmd[3] = reader->prid[i][3];
		write_cmd(get_subscription_cmd, get_subscription_cmd + 5);
		if((cta_res[cta_lr - 2] & 0xF0) != 0x60)
		{
			continue;
		}
		data_len = tongfang_read_data(reader, cta_res[cta_lr - 1], data,
				&status);
		if(data_len < 3 || status != 0x9000)
		{
			continue;
		}

		uint16_t count = data[2];
		if(count > (data_len - 3) / 13)
		{
			rdr_log(reader,
					"rejecting truncated Tongfang subscription list "
					"(%d records, %d bytes).",
					count, data_len);
			continue;
		}
		int j;
		for(j = 0; j < count; j++)
		{
			if(!data[j * 13 + 4] && !default_provider)
			{
				continue;
			}

			time_t start_t, end_t;
			//946656000L = 2000-01-01 00:00:00
			start_t = 946656000L + b2i(2, data + j * 13 + 8) * 24 * 3600L;
			end_t = 946656000L + b2i(2, data + j * 13 + 12) * 24 * 3600L;
			uint64_t product_id = b2i(2, data + j * 13 + 5);

			struct tm tm_start, tm_end;
			char start_day[11], end_day[11];

			localtime_r(&start_t, &tm_start);
			localtime_r(&end_t, &tm_end);
			strftime(start_day, sizeof(start_day), "%Y/%m/%d", &tm_start);
			strftime(end_day, sizeof(end_day), "%Y/%m/%d", &tm_end);

			if(!j)
			{
				rdr_log(reader, "entitlements for provider: %d (%04X:%06X)", i, reader->caid, b2i(2, &reader->prid[i][2]));
			}

			rdr_log(reader, "    chid: %04"PRIX64"  date: %s - %s", product_id, start_day, end_day);

			cs_add_entitlement(reader, reader->caid, b2i(2, &reader->prid[i][2]), product_id, 0, start_t, end_t, 4, 1);
		}
	}

	write_cmd(get_agegrade_cmd, get_agegrade_cmd + 5);
	if((cta_res[cta_lr - 2] & 0xF0) != 0x60)
	{
		return OK;
	}

	tongfang_read_data(reader, cta_res[cta_lr - 1], data, &status);
	if(status != 0x9000)
	{
		return OK;
	}

	rdr_log(reader, "AgeGrade:%d", (data[0] + 3));

	return OK;
}

static int32_t tongfang_get_emm_type(EMM_PACKET *ep, struct s_reader *rdr)
{
	int32_t section_len;

	if(ep->emmlen < 3)
	{
		return 0;
	}

	section_len = SCT_LEN(ep->emm);
	if(section_len < 8 || section_len > ep->emmlen)
	{
		rdr_log_dbg(rdr, D_EMM,
				"rejecting invalid Tongfang EMM length (%d, buffer %d)",
				section_len, ep->emmlen);
		return 0;
	}

	switch(ep->emm[0])
	{
		case 0x82:
			ep->type = SHARED;
			memset(ep->hexserial, 0, 8);
			memcpy(ep->hexserial, ep->emm + 5, 3);
			return (!memcmp(rdr->hexserial + 2, ep->hexserial, 3));

		default:
			ep->type = UNKNOWN;
			return 1;
	}
}

static int32_t tongfang_get_emm_filter(struct s_reader *rdr, struct s_csystem_emm_filter **emm_filters, unsigned int *filter_count)
{
	if(*emm_filters == NULL)
	{
		const unsigned int max_filter_count = 1;
		if(!cs_malloc(emm_filters, max_filter_count * sizeof(struct s_csystem_emm_filter)))
		{
			return ERROR;
		}

		struct s_csystem_emm_filter *filters = *emm_filters;
		*filter_count = 0;

		int32_t idx = 0;

		filters[idx].type = EMM_SHARED;
		filters[idx].enabled = 1;
		filters[idx].filter[0] = 0x82;
		filters[idx].mask[0] = 0xFF;
		memcpy(&filters[idx].filter[3], rdr->hexserial + 2, 3);
		memset(&filters[idx].mask[3], 0xFF, 3);
		idx++;

		*filter_count = idx;
	}

	return OK;
}

const struct s_cardsystem reader_tongfang =
{
	.desc           = "tongfang",
	.caids          = (uint16_t[]){ 0x4A02, 0 },
	.do_emm         = tongfang_do_emm,
	.do_ecm         = tongfang_do_ecm,
	.card_info      = tongfang_card_info,
	.card_init      = tongfang_card_init,
	.get_emm_type   = tongfang_get_emm_type,
	.get_emm_filter = tongfang_get_emm_filter,
};

#endif
