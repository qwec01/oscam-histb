#include "globals.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/ioctl.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include "oscam-log.h"
#include "oscam-string.h"
#include "module-dvbapi-histb.h"

/*
 * histb 解扰：全部走标准 ca 节点 ioctl。
 *
 * 历史包袱（都已删除）：
 *   /dev/cv200ca   —— 用户态自己拼 SMC 参数调 EL3，只为了 cmd1/cmd2/cmd3；
 *                     现在驱动 histb-dmx.ko 内部直接 arm_smccc_smc()。
 *   /dev/regdump   —— 用户态读 PID_CTRL 反查槽号，把寄存器布局固化成 ABI；
 *                     现在 CA_SET_PID 直接把槽号返回。
 *   抢 16 个 ca 别名 —— 拿 fd 数量当互斥量；现在驱动 open 里按 tgid 独占。
 *   开机预占密钥组  —— 替驱动维持"组号==port"；现在驱动 slot=index。
 */

/* ===== 与驱动约定的 ABI ===== */
struct histb_ca_pid {
	uint32_t pid;
	int32_t  index;
};
#define HISTB_CA_SET_PID		_IOW('o', 135, struct histb_ca_pid)

struct histb_ca_descr_enc {
	uint32_t index;
	uint32_t parity;
	uint8_t  cw[8];
	uint32_t ca_type;
	uint32_t keyladder_level;
	uint32_t encrypted;
};
#define HISTB_CA_SET_DESCR_ENC	_IOW('o', 136, struct histb_ca_descr_enc)

struct histb_ca_sk {
	uint8_t sk[16];
};
#define HISTB_CA_SET_SK		_IOW('o', 137, struct histb_ca_sk)

#define HISTB_ADAPTERS 4

static int histb_ca_fd_cache[HISTB_ADAPTERS] = { -1, -1, -1, -1 };

static int histb_ca_fd(int adapter)
{
	char path[64];
	int fd;

	if (adapter < 0 || adapter >= HISTB_ADAPTERS)
		return -1;
	if (histb_ca_fd_cache[adapter] >= 0)
		return histb_ca_fd_cache[adapter];

	snprintf(path, sizeof(path), "/dev/dvb/adapter%d/ca0", adapter);
	fd = open(path, O_RDWR);
	if (fd < 0)
		return -1;
	histb_ca_fd_cache[adapter] = fd;
	return fd;
}

void dvbapi_histb_init(void)
{
	int a, got = 0;

	for (a = 0; a < HISTB_ADAPTERS; a++)
		if (histb_ca_fd(a) >= 0)
			got++;

	/* 每个 adapter 只占 1 个 ca 节点就够了：驱动侧 ca_exclusive 会按 tgid
	 * 拒绝其他进程，tvh 再也拿不到 CA，不需要用户态去抢满 16 个别名。 */
	cs_log("histb: 独占 CA 别名 %d/%d 个 adapter（每 adapter 1 个，驱动按 tgid 拒绝其他进程）",
		got, HISTB_ADAPTERS);
}

/* ================= 会话密钥 ================= */

int histb_load_session_key(uint8_t *sk)
{
	struct histb_ca_sk s;
	int a, done = 0;

	if (!sk)
		return -1;

	memcpy(s.sk, sk, 16);
	for (a = 0; a < HISTB_ADAPTERS; a++) {
		int fd = histb_ca_fd(a);

		if (fd < 0)
			continue;
		if (ioctl(fd, HISTB_CA_SET_SK, &s) == 0) {
			done++;
			break;	/* 密钥梯是 SoC 全局的，装一次就够 */
		}
		cs_log("histb: SET_SK(adapter%d) 失败: %s", a, strerror(errno));
	}

	if (!done) {
		cs_log("histb: 会话密钥装载失败（没有可用的 ca 节点）");
		return -1;
	}

	cs_log("histb: 会话密钥已装入密钥梯");
	/* EL3 的 cmd1 在两次 MISC 传输之后才把 CW_SECURE_FLAG 写满
	 * 0xFFFFFFFF 并打开 KL_SEC_EN，读回值由驱动打印到 dmesg；
	 * OSCam 这边不碰任何安全寄存器。 */
	cs_log("histb: CW_SECURE_FLAG 由 EL3 随 SK 统一置 0xFFFFFFFF");
	return 0;
}

/* ================= PID 绑定 ================= */

int histb_bind_pids(int adapter, const uint16_t *pids, int n, int index)
{
	int fd = histb_ca_fd(adapter);
	int i, ok = 0, slot = -1;

	if (fd < 0 || !pids || n <= 0)
		return -1;

	for (i = 0; i < n; i++) {
		struct histb_ca_pid cp;
		int r;

		memset(&cp, 0, sizeof(cp));
		cp.pid = pids[i] & 0x1FFF;
		cp.index = index;
		r = ioctl(fd, HISTB_CA_SET_PID, &cp);
		if (r < 0) {
			cs_log("histb: CA_SET_PID(ad%d) pid=%04X index=%d 失败: %s",
			       adapter, cp.pid, index, strerror(errno));
			continue;
		}
		ok++;
		/* 驱动返回真正分配到的硬件槽号。index 空闲时就是 index 本身，
		 * 被别的 input 占走时会退回第一个空槽 —— 只有驱动知道是哪个。 */
		slot = r;
	}

	if (!ok) {
		cs_log("histb: bind 全失败 adapter=%d n=%d index=%d", adapter, n, index);
		return -1;
	}

	cs_log("histb: bind ad%d ok=%d 槽=%d (请求 index %d)", adapter, ok, slot, index);
	return slot;
}

/* ================= 写 CW ================= */

int histb_write_cw(int adapter, int index, int parity, const uint8_t *cw)
{
	struct histb_ca_descr_enc d;
	int fd = histb_ca_fd(adapter);

	if (fd < 0 || !cw)
		return -1;

	memset(&d, 0, sizeof(d));
	d.index = index;
	d.parity = parity;
	memcpy(d.cw, cw, 8);
	d.encrypted = 1;	/* 卡给的是密文 CW，由 EL3 用 TSK 解 */

	if (ioctl(fd, HISTB_CA_SET_DESCR_ENC, &d) < 0) {
		cs_log("histb: SET_DESCR_ENC ad%d index%d par%d 失败: %s",
		       adapter, index, parity, strerror(errno));
		return -1;
	}
	return 0;
}

/* ================= CW 配对表 ================= */

/*
 * OSCam 在 reader 返回后会改写 er->cw 的部分字节
 * （实测第 4 字节 8D->F6、0E->85，原因在 cw_ex/AES128 那条路径），
 * 导致写进硬件的 CW 是错的、画面全黑。所以 reader 里另存一份给 dvbapi 用。
 *
 * ★ 必须按"哪一路"配对，不能只用一个全局缓冲。
 * 四路不同频点时，reader 线程和 dvbapi 线程是并发的：
 * A 路算完 CW 存进缓冲，B 路的 dvbapi 回调先跑，就会拿走 A 路的 CW，
 * 写进 B 路的密钥组 —— 表现为"四路只能出三路"，且黑的永远是最后起的那路。
 *
 * 键用 (caid, prid, ECM pid)：同一频点同一 CA 的 ECM 唯一，跨频点 ECM pid
 * 通常不同。只有一条记录时才允许不配对兜底（单路场景）。
 * er->ecmd5 不能当键：cacheex 未启用时它是全 0。
 */
#define HISTB_CW_SLOTS 16
struct histb_cw_ent {
	uint16_t caid;
	uint32_t prid;
	uint16_t pid;
	uint32_t seq;
	uint8_t  cw[16];
	uint8_t  used;
};
static struct histb_cw_ent histb_cw_tab[HISTB_CW_SLOTS];
static uint32_t histb_cw_seq;

void histb_stash_cw(uint16_t caid, uint32_t prid, uint16_t pid, const uint8_t *cw)
{
	int i, free_slot = -1, oldest = 0;

	if (!cw)
		return;

	for (i = 0; i < HISTB_CW_SLOTS; i++) {
		struct histb_cw_ent *e = &histb_cw_tab[i];

		if (e->used && e->caid == caid && e->prid == prid && e->pid == pid) {
			memcpy(e->cw, cw, 16);
			e->seq = ++histb_cw_seq;
			return;
		}
		if (!e->used && free_slot < 0)
			free_slot = i;
		if (e->used && e->seq < histb_cw_tab[oldest].seq)
			oldest = i;
	}

	i = free_slot >= 0 ? free_slot : oldest;
	histb_cw_tab[i].caid = caid;
	histb_cw_tab[i].prid = prid;
	histb_cw_tab[i].pid = pid;
	histb_cw_tab[i].seq = ++histb_cw_seq;
	histb_cw_tab[i].used = 1;
	memcpy(histb_cw_tab[i].cw, cw, 16);
}

/* 返回 1 表示取到与本次 ECM 配对的 CW；0 表示没有（调用方应跳过写硬件）。 */
int histb_take_cw(uint16_t caid, uint32_t prid, uint16_t pid, uint8_t *out)
{
	int i, only = -1, n = 0;

	for (i = 0; i < HISTB_CW_SLOTS; i++) {
		struct histb_cw_ent *e = &histb_cw_tab[i];

		if (!e->used)
			continue;
		n++;
		only = i;
		if (e->caid == caid && e->prid == prid && e->pid == pid) {
			if (out)
				memcpy(out, e->cw, 16);
			e->used = 0;
			return 1;
		}
	}

	/* 只有一条待用记录时允许兜底，避免单路场景因键不匹配而卡死。 */
	if (n == 1 && only >= 0) {
		if (out)
			memcpy(out, histb_cw_tab[only].cw, 16);
		histb_cw_tab[only].used = 0;
		cs_log("histb: CW 键不匹配，按唯一记录兜底（单路场景）");
		return 1;
	}
	return 0;
}
