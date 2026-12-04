#ifndef _MODULE_HISTB_H_
#define _MODULE_HISTB_H_

/*
 * HiSilicon Hi3798CV200 (histb) 解扰扩展。
 *
 * 全部通过标准 ca 节点 ioctl 与驱动交互，不再需要：
 *   /dev/cv200ca  —— 密钥梯 SMC 桥（已并入 histb-dmx.ko）
 *   /dev/regdump  —— 反查硬件槽号（驱动直接把槽号返回给调用方）
 *
 * 三个 ioctl 与 drivers/media/platform/hisilicon/histb-dmx.c 一一对应：
 *   CA_SET_PID(135)     { pid, index }        -> 返回该 PID 用的硬件槽号
 *   SET_DESCR_ENC(136)  { index, parity, cw } -> 密文 CW 经密钥梯写进组
 *   SET_SK(137)         { sk[16] }            -> 装会话密钥
 *
 * 注意：这里不定义任何 static 变量。头文件被多个 .c include，
 * static 会给每个编译单元各造一份互不相干的副本。
 */

void dvbapi_histb_init(void);

/* 装载卡端会话密钥（EL3 密钥梯）。返回 0 成功。 */
int histb_load_session_key(uint8_t *sk);

/* 把一组 ES PID 绑到 index 对应的解扰组，返回驱动给出的硬件槽号；失败 -1。 */
int histb_bind_pids(int adapter, const uint16_t *pids, int n, int index);

/* 把密文 CW（8 字节）写进 adapter/index/parity 对应的组。返回 0 成功。 */
int histb_write_cw(int adapter, int index, int parity, const uint8_t *cw);

/* reader 线程算出的 CW 与 dvbapi 线程取用的配对表。 */
void histb_stash_cw(uint16_t caid, uint32_t prid, uint16_t pid, const uint8_t *cw);
int histb_take_cw(uint16_t caid, uint32_t prid, uint16_t pid, uint8_t *out);

#endif
