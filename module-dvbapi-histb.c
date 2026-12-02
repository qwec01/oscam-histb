#include "globals.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/ioctl.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include "oscam-log.h"
#include "oscam-string.h"
#include "oscam-crypto.h"
#include "module-dvbapi-histb.h"

#define CV200CA_DEV "/dev/cv200ca"
static int cv200ca_fd = -1;
static int hh_ca_fd(int adapter);
static int hh_ca_fd_alias(int adapter, int alias);
int histb_bind_pids(int adapter, const uint16_t *pids, int n, int index);
static int hh_prealloc(int adapter, uint16_t pid, int index);   /* 定义在后，init 预占组 */
static uint8_t current_sk[16] = {0};
static int sk_loaded = 0;
static int sci_fd = -1;
/* ================= CV200CA SMC Bridge Definitions ================= */
#define CV200CA_DEV "/dev/cv200ca"
#define CV200CA_IOC_MAGIC 'C'
#define CV200CA_RUN _IOWR(CV200CA_IOC_MAGIC, 1, struct cv200ca_req)


// 你的原始初始化逻辑
/*
static void init_cv200ca_dev(void) {
    if (cv200ca_fd < 0) {
        cv200ca_fd = open(CV200CA_DEV, O_RDWR);
        if (cv200ca_fd < 0) {
            cs_log("ERROR: Cannot open %s", CV200CA_DEV);
        } else {
            cs_log("CV200CA: Device opened successfully");
        }
    }
}
*/
// 【新增】供 module-dvbapi.c 调用的公开初始化函数
/* Initialization Hook */
void dvbapi_histb_init(void) {
    cs_log("Initializing HiSilicon DVBApi HH Extension...");
    // Pre-open devices
    cv200ca_fd = open(CV200CA_DEV, O_RDWR);
    if (cv200ca_fd < 0) {
        cs_log("HH: Warning: Cannot open %s initially", CV200CA_DEV);
    }
    {
        uint8_t kat[16] = {0xE7,0x5E,0x3B,0x85,0x63,0x9E,0x16,0xEC,0xEE,0xCC,0xC9,0x80,0xF3,0x56,0x5B,0xDC};
        uint8_t root[16] = {0x85,0xAE,0x62,0x3C,0x51,0x88,0xD2,0x09,0xDA,0x1A,0xC8,0xC6,0x53,0xA8,0x64,0x11};
        char *kb = NULL;
        des_ecb3_decrypt(kat, root);
        des_ecb3_decrypt(kat + 8, root);
        if (cs_malloc(&kb, 49)) {
            cs_log("KAT K2=%s (expect E1A2F3E2458852435AA1222DE4181951)", cs_hexdump(1, kat, 16, kb, 49));
            NULLFREE(kb);
        }
    }
    /* 32 组全部设为 secure：跨频点每路各用一个槽 */
    histb_set_secure_flags(0xFFFFFFFFu);

    /* 抢占各 adapter 的 ca 节点，让 tvh 打不开。
     * 这样 CA_SET_PID / 槽分配 / CA_SET_DESCR 只有 OSCam 一个主体，
     * 不会出现"OSCam 想绑槽 0、tvh 把它改到槽 31"的互相覆盖。 */
    {
        int a, k, got = 0;
        for(a = 0; a < 4; a++)
            for(k = 0; k < 4; k++)
            {
                int fd = hh_ca_fd_alias(a, k);
                if(fd >= 0) got++;
            }
        cs_log("HH: 独占 CA 别名 %d/16 个（每 adapter 4 个），tvh 无法再插手", got);
    }
    /* 预分配密钥组：按 port 顺序各占一个，让「组号 == port」。
     *
     * 为什么必须这样：这块 DMX 的输入 0 **只认 0 号组的密钥**。
     * 实测 port0 + 组1/组2/组3 全部黑屏（寄存器 descr=1、读回的组号也对），
     * 只有组0 正常；port1/2/3 各组都能用。
     * 而驱动是"全局第一个空组"分配，谁先绑谁拿 0 —— tvh 的订阅顺序不可控，
     * 最后起的那一路常被分到组 3 又正好落在 port 0，表现为"四路只出三路"。
     * 开机先按 port0..3 顺序各占一组，之后真实绑定时驱动复用，组号就固定了。 */
    {
        int a;
        for(a = 0; a < 4; a++)
        {
            int ok = hh_prealloc(a, 0x1FFF, 0);   /* 空 PID，只占位 */
            cs_log("HH: 预占组 port%d -> %s", a, ok == 0 ? "OK" : "失败");
        }
    }
    cs_log("HH: %s init success.", CV200CA_DEV);
}




/* ================= Helper Functions ================= */

/* 
 * 2. Load Session Key into Hardware (EL3)
 * Uses cv200ca cmd1
 */
int histb_load_session_key(uint8_t *sk) {
    if (cv200ca_fd < 0) {
        cv200ca_fd = open(CV200CA_DEV, O_RDWR);
        if (cv200ca_fd < 0) {
            cs_log("histb: Cannot open %s", CV200CA_DEV);
            return -1;
        }
        cs_log("histb: %s opened.", CV200CA_DEV);
    }

    struct cv200ca_req req;
    memset(&req, 0, sizeof(req));
    req.cmd = 1; // Init SK
    req.key_addr = 0;
    req.extra = 0;
    // Copy 16 bytes SK into key[0..3]
    memcpy(req.key, sk, 16);

    if (ioctl(cv200ca_fd, CV200CA_RUN, &req) < 0) {
        cs_log("HH: ioctl cmd1 failed: %s", strerror(errno));
        return -1;
    }

    // Check CA_STATE in r[0]. If err bits are non-zero, it failed.
    if (req.r[0] & 0xF) {
        cs_log("HH: Load SK failed, CA_STATE err=0x%X", req.r[0] & 0xF);
        return -1;
    }

    memcpy(current_sk, sk, 16);
    sk_loaded = 1;
    cs_log_dbg(D_DVBAPI, "HH: Session Key loaded into HW successfully");
    return 0;
}


/* ================= 跨频点支持：新增两个函数 ================= */

/* 把 DMX 的 32 个密钥组全部标记为 secure（吃密文）。
 * CW_SECURE_FLAG(0xF9C03E10) 是「每组一位」的位图，不是全局开关：
 * 官方 hal_descrambler.c 的 DmxHalSetSecureKey() 就是 value |= (1 << KeyId)。
 * 只置 1 位时，其余组即使写了密文也不会解 —— 这是「只有组 0 能用」的根因。 */
int histb_set_secure_flags(uint32_t mask)
{
    struct cv200ca_req req;

    if (cv200ca_fd < 0) {
        cv200ca_fd = open(CV200CA_DEV, O_RDWR);
        if (cv200ca_fd < 0) {
            cs_log("histb: Cannot open %s", CV200CA_DEV);
            return -1;
        }
    }
    memset(&req, 0, sizeof(req));
    req.cmd = 3;                        /* cmd3: 安全态 读改写寄存器 */
    req.key_addr = 0xF9C03E10;          /* CW_SECURE_FLAG */
    req.key[0] = mask;
    if (ioctl(cv200ca_fd, CV200CA_RUN, &req) < 0) {
        cs_log("HH: set secure flags ioctl failed: %s", strerror(errno));
        return -1;
    }
    cs_log("HH: CW_SECURE_FLAG 0x%08X -> 0x%08X (handled=%u)",
           req.r[0], mask, req.r[1]);
    return 0;
}

static int hh_rd32(int fd, uint32_t addr)
{
    uint32_t v = 0xFFFFFFFFu;
    if (pread(fd, &v, 4, (off_t)addr) != 4)
        return -1;
    return (int)v;
}

/* 用 PID 反查它所在解扰槽号（PID_CTRL[6:2]），并且必须限定在同一个解扰输入上。
 *
 * 为什么必须带 port：96 个通道是全板共享的，各 adapter 的 PID 号完全可能重复
 * （不同频点都有 0x17DE 这种）。只按 PID 值扫，会扫到别的 adapter 的通道，
 * 拿到别人的槽号 —— 于是 CW 被写进别人的密钥组，把那一路冲黑。
 * 这正是"四路只能解三路"的根因。
 *
 * 通道归属怎么判断：驱动 set_channel_record_locked() 把 PID_EN[6:4] 写成 port+1，
 * 所以 (PID_EN >> 4) & 7 == port + 1。
 *
 * 返回 -1 表示"现在还不知道真实槽号"（通道还没建出来）。
 * 调用方**不能**拿请求的 index 顶替 —— 驱动给的是全局第一个空槽，
 * 两者经常不相等（实测 请求槽0 -> 实际槽1/2/3）。 */
int histb_slot_for_pid_on(uint32_t pid, int port)
{
    int fd, ch, slot = -1, fallback = -1, hits = 0;

    fd = open("/dev/regdump2", O_RDONLY);
    if (fd < 0)
        fd = open("/dev/regdump", O_RDONLY);
    if (fd < 0)
        return -1;

    for (ch = 0; ch < 96; ch++) {
        int v = hh_rd32(fd, 0xF9C03400u + (uint32_t)ch * 4);   /* PID_VALUE */
        int en, owner, ctrl;

        if (v < 0)
            break;
        if ((v & 0x1FFF) != (int)(pid & 0x1FFF))
            continue;

        ctrl = hh_rd32(fd, 0xF9C03000u + (uint32_t)ch * 4);     /* PID_CTRL */
        if (ctrl < 0)
            continue;
        en = hh_rd32(fd, 0xF9C03200u + (uint32_t)ch * 4);       /* PID_EN */
        owner = en < 0 ? 0 : ((en >> 4) & 7);                   /* port + 1 */
        hits++;
        if (port >= 0 && owner == port + 1) {
            slot = (ctrl >> 2) & 0x1F;
            break;
        }
        if (fallback < 0)
            fallback = (ctrl >> 2) & 0x1F;
    }
    close(fd);

    /* 同号 PID 只有一条通道时，可以放心用它；有多条又都不属于本 port，就别猜。 */
    if (slot >= 0)
        return slot;
    if (hits == 1)
        return fallback;
    return -1;
}


/* 把一组 ES PID 交给驱动自己的 CA_SET_PID 去分配 + 绑定。
 *
 * 为什么必须走驱动：
 *   1) 驱动用 ca_pid_slot[pid] 记账；直接改 PID_CTRL 时驱动不认账，
 *      之后 program_channel() 会认为"这个 PID 没配 CA"，把 DESCRAMBLE 又清掉。
 *   2) 驱动 set_channel_ca() 会同时把 CHAN_CW_TAB 该通道的 2 位清 0。
 *      芯片上电默认不是 0（实测 CHAN_CW_TAB=00000000 55555500，即表号 1），
 *      而 CSA2 只用表 0 —— 不清的话硬件查的是另一张表，
 *      CW 写得再对也永远解不开（这就是"寄存器全对但画面全黑"的真因）。
 *   3) histb_dmx_clear_sc() 只清 ca_pid_slot[pid]>=0 的 PID，靠的就是这份记账。
 *
 * 坑：驱动的 CA_SET_PID 结构体是 { u32 pid; s32 index; }，与标准 UAPI 的
 *     { index, pid } 相反，传反了直接 EINVAL。ioctl 号 _IOW('o',135,...)。
 *
 * 返回：驱动最终给该 PID 用的硬件槽号（读 PID_CTRL[6:2] 反查），失败 -1。
 */
struct hh_ca_pid {
	uint32_t pid;
	int32_t index;
};
#define HH_CA_SET_PID _IOW('o', 135, struct hh_ca_pid)

static int hh_ca_fd_cache[4][4] = {
	{ -1, -1, -1, -1 }, { -1, -1, -1, -1 },
	{ -1, -1, -1, -1 }, { -1, -1, -1, -1 }
};

/* ca 节点有 4 个别名 ca0..ca3（驱动 CA_ALIASES=4）。
 * 只要有一个别名还能打开，tvh 就能拿到 CA 并改写 PID_CTRL / 槽分配，
 * 所以必须把 4 个全占住。 */
static int hh_ca_fd_alias(int adapter, int alias)
{
	char path[64];
	int fd;

	if (adapter < 0 || adapter > 3 || alias < 0 || alias > 3)
		return -1;
	if (hh_ca_fd_cache[adapter][alias] >= 0)
		return hh_ca_fd_cache[adapter][alias];

	snprintf(path, sizeof(path), "/dev/dvb/adapter%d/ca%d", adapter, alias);
	fd = open(path, O_RDWR | O_NONBLOCK);
	if (fd < 0)
		return -1;
	hh_ca_fd_cache[adapter][alias] = fd;
	return fd;
}

static int hh_ca_fd(int adapter)
{
	return hh_ca_fd_alias(adapter, 0);
}

/* 只做"占位"：让驱动给这个 port 分配一个密钥组，不涉及任何通道。
 * 开机按 port 顺序调用，使 组号 == port（端口 0 只认 0 号组）。 */
static int hh_prealloc(int adapter, uint16_t pid, int index)
{
    struct hh_ca_pid cp;
    int fd = hh_ca_fd(adapter);

    if (fd < 0)
        return -1;
    memset(&cp, 0, sizeof(cp));
    cp.pid = pid;
    cp.index = index;
    return ioctl(fd, HH_CA_SET_PID, &cp) < 0 ? -1 : 0;
}

int histb_bind_pids(int adapter, const uint16_t *pids, int n, int index)
{
	int fd, i, ch, slot = -1, ok = 0;
	struct hh_ca_pid cp;

	if (!pids || n <= 0)
		return -1;

	fd = hh_ca_fd(adapter);
	if (fd < 0)
		return -1;

	for (i = 0; i < n; i++)
	{
		memset(&cp, 0, sizeof(cp));
		cp.pid = pids[i] & 0x1FFF;
		cp.index = index;
		if (ioctl(fd, HH_CA_SET_PID, &cp) < 0)
		{
			cs_log("HH: CA_SET_PID(ad%d/fd%d) pid=%04X index=%d 失败: %s",
			       adapter, fd, cp.pid, index, strerror(errno));
			continue;
		}
		ok++;
	}
	if (!ok)
	{
		cs_log("HH: bind 全失败 adapter=%d n=%d index=%d", adapter, n, index);
		return -1;
	}

	/* 驱动可能把逻辑号映射到别的硬件槽，一律以寄存器实际值为准 */
	slot = histb_slot_for_pid_on(pids[0], adapter);
	if (slot < 0 && n > 1)
		slot = histb_slot_for_pid_on(pids[1], adapter);
	cs_log("HH: bind ad%d ok=%d 反查槽=%d (请求 %d)", adapter, ok, slot, index);
	if (slot < 0)
	{
		/* 通道还没建出来，真实槽号未知。这里以前用 index 顶替，
		 * 而 index 恒为调用方请求的 0，于是 CW 被写进 0 号组，
		 * 把占 0 号组那一路冲黑 —— 四路只出三路的直接原因。
		 * 现在明确返回 -1，让调用方跳过本次写 CW，等下一次 ECM 重试。 */
		return -1;
	}

	/* 反查驱动最终分配的硬件槽号，并把通道寄存器归一：
	 *   - CHAN_CW_TAB 的 2 位必须清 0（芯片默认是 1 = 表 1，CSA2 只用表 0）；
	 *   - PID_CTRL 的 CW_INDEX 指向该槽、DESCRAMBLE 置 1。
	 * 驱动 set_channel_ca() 本该做这两件事，但通道若在 CA_SET_PID 之前
	 * 就已编程，那次清理不会补做，实测会一直停在表 1。 */
	{
		int rfd = open("/dev/regdump2", O_RDWR);
		if (rfd < 0)
			rfd = open("/dev/regdump", O_RDWR);
		if (rfd >= 0)
		{
			for (ch = 0; ch < 96; ch++)
			{
				uint32_t v, c, tab, shift;
				int j, hit = 0;

				if (pread(rfd, &v, 4, (off_t)(0xF9C03400u + (uint32_t)ch * 4)) != 4)
					break;
				for (j = 0; j < n; j++)
					if ((v & 0x1FFF) == (uint32_t)(pids[j] & 0x1FFF))
						hit = 1;
				if (!hit)
					continue;

				/* CW 表号清 0 */
				shift = (uint32_t)(ch % 16) * 2;
				if (pread(rfd, &tab, 4, (off_t)(0xF9C03BE0u + (uint32_t)(ch / 16) * 4)) == 4)
				{
					tab &= ~(3u << shift);
					pwrite(rfd, &tab, 4, (off_t)(0xF9C03BE0u + (uint32_t)(ch / 16) * 4));
				}
				/* 槽号 + DESCRAMBLE */
				if (pread(rfd, &c, 4, (off_t)(0xF9C03000u + (uint32_t)ch * 4)) == 4)
				{
					c = (c & ~0x7Cu) | (((uint32_t)slot & 0x1F) << 2) | 0x80u;
					pwrite(rfd, &c, 4, (off_t)(0xF9C03000u + (uint32_t)ch * 4));
				}
			}
			close(rfd);
		}
	}

	return slot;
}


/* OSCam 在 reader 返回后会改写 er->cw 的部分字节
 * （实测第 4 字节 8D->F6、0E->85，原因在 cw_ex/AES128 那条路径），
 * 导致写进硬件的 CW 是错的、画面全黑。所以 reader 里另存一份给 dvbapi 用。
 *
 * ★ 必须按"哪一路"配对，不能只用一个全局缓冲。
 * 四路不同频点时，reader 线程和 dvbapi 线程是并发的：
 * A 路算完 CW 存进缓冲，B 路的 dvbapi 回调先跑，就会拿走 A 路的 CW，
 * 写进 B 路的密钥组 —— 表现为"四路只能出三路"，且黑的永远是最后起的那路。
 * 实测日志里出现过 dvbapi 写 CW 的紧邻位置没有任何 reader 产出，就是这种串台。
 *
 * 键用 (caid, prid, ECM pid)：同一频点同一 CA 的 ECM 唯一，跨频点 ECM pid
 * 通常不同。只有一条记录时才允许不配对兜底（单路场景）。
 * er->ecmd5 不能当键：cacheex 未启用时它是全 0。 */
#define HH_CW_SLOTS 16
struct hh_cw_ent {
    uint16_t caid;
    uint32_t prid;
    uint16_t pid;
    uint32_t seq;
    uint8_t cw[16];
    uint8_t used;
};
static struct hh_cw_ent hh_cw_tab[HH_CW_SLOTS];
static uint32_t hh_cw_seq;
static int hh_cw_count;

void histb_stash_cw(uint16_t caid, uint32_t prid, uint16_t pid, const uint8_t *cw)
{
    int i, free_slot = -1, oldest = 0;

    if (!cw)
        return;

    for (i = 0; i < HH_CW_SLOTS; i++) {
        struct hh_cw_ent *e = &hh_cw_tab[i];
        if (e->used && e->caid == caid && e->prid == prid && e->pid == pid) {
            memcpy(e->cw, cw, 16);
            e->seq = ++hh_cw_seq;
            return;
        }
        if (!e->used && free_slot < 0)
            free_slot = i;
        if (e->used && e->seq < hh_cw_tab[oldest].seq)
            oldest = i;
    }

    i = free_slot >= 0 ? free_slot : oldest;
    if (!hh_cw_tab[i].used)
        hh_cw_count++;
    hh_cw_tab[i].caid = caid;
    hh_cw_tab[i].prid = prid;
    hh_cw_tab[i].pid = pid;
    hh_cw_tab[i].seq = ++hh_cw_seq;
    hh_cw_tab[i].used = 1;
    memcpy(hh_cw_tab[i].cw, cw, 16);
}

/* 返回 1 表示取到与本次 ECM 配对的 CW；0 表示没有（调用方应跳过写硬件）。 */
int histb_take_cw(uint16_t caid, uint32_t prid, uint16_t pid, uint8_t *out)
{
    int i, only = -1, n = 0;

    for (i = 0; i < HH_CW_SLOTS; i++) {
        struct hh_cw_ent *e = &hh_cw_tab[i];
        if (!e->used)
            continue;
        n++;
        only = i;
        if (e->caid == caid && e->prid == prid && e->pid == pid) {
            if (out)
                memcpy(out, e->cw, 16);
            e->used = 0;
            if (hh_cw_count > 0)
                hh_cw_count--;
            return 1;
        }
    }

    /* 只有一条待用记录时允许兜底，避免单路场景因键不匹配而卡死。 */
    if (n == 1 && only >= 0) {
        if (out)
            memcpy(out, hh_cw_tab[only].cw, 16);
        hh_cw_tab[only].used = 0;
        if (hh_cw_count > 0)
            hh_cw_count--;
        cs_log("HH: CW 键不匹配，按唯一记录兜底（单路场景）");
        return 1;
    }
    return 0;
}

/* 
 * 3. Write CW to Hardware Slot
 * Uses cv200ca cmd2
 * slot: 0..31
 * parity: 0=EVEN, 1=ODD
 * cw: 8 bytes
 */
int histb_write_cw_slot(int slot, int parity, uint8_t *cw) {
    struct cv200ca_req req;
    memset(&req, 0, sizeof(req));
    req.cmd = 2; // Set CW
    req.key_addr = (slot * 2) + parity;
    req.extra = 0; // Default Level 3
    
    // CW is 8 bytes, pad with zeros to 16 bytes
    memset(req.key, 0, 16);
    memcpy(req.key, cw, 8);

    if (ioctl(cv200ca_fd, CV200CA_RUN, &req) < 0) {
        cs_log("HH: ioctl cmd2 failed: %s", strerror(errno));
        return -1;
    }
    
    if (req.r[0] & 0xF) {
        cs_log_dbg(D_DVBAPI, "HH: Write CW slot %d par %d failed, err=0x%X", slot, parity, req.r[0] & 0xF);
        return -1;
    }
    return 0;
}

/* 
 * Main Entry Point called by module-dvbapi.c
 * Handles the full flow: Check SK -> Get CW -> Write HW
 */
/*
void dvbapi_hh_process_ecm(int demux_id, int pid_index, uint8_t *ecm_data, int ecm_len) {
    // 1. Ensure SK is loaded
    if (!sk_loaded || cv200ca_fd < 0) {
        uint8_t new_sk[16];
        if (hh_smartcard_reset_and_get_sk(new_sk) == 0) {
            hh_load_session_key(new_sk);
        } else {
            cs_log("HH: Critical error getting SK");
            return;
        }
    }

    // 2. Prepare APDU for CW request
    // Note: Real implementation needs to construct the full 80 3A ... packet 
    // based on the ECM data provided by OSCam. 
    // For this example, we assume ecm_data contains the necessary payload.
    
    uint8_t cw_apdu[100];
    memcpy(cw_apdu, CMD_GET_CW, sizeof(CMD_GET_CW));
    // Append ECM payload (simplified, real logic depends on Tongfang protocol)
    if (ecm_len > 5) {
        memcpy(cw_apdu + sizeof(CMD_GET_CW), ecm_data + 5, ecm_len - 5);
    }
    
    uint8_t resp[100];
    int len = hh_smartcard_apdu(cw_apdu, sizeof(CMD_GET_CW) + (ecm_len > 5 ? ecm_len - 5 : 0), resp, sizeof(resp));

    // 3. Parse CW from Response
    // Tongfang V4 returns [Current CW | Next CW] in specific offsets
    // Assuming offset 46 for Current Odd, 54 for Current Even (based on manual)
    // This offset needs to be verified against actual card response
    
    if (len >= 62) {
        uint8_t cw_odd[8], cw_even[8];
        
        // Extract CWs (Offsets are hypothetical based on manual description, adjust as needed)
        memcpy(cw_odd, resp + 46, 8);
        memcpy(cw_even, resp + 54, 8);

        // 4. Write to Hardware Slots (Slot 0 used for demo)
        // Write Odd to Slot 0, Parity 1
        hh_write_cw_slot(0, 1, cw_odd);
        // Write Even to Slot 0, Parity 0 (Pre-write for next cycle)
        hh_write_cw_slot(0, 0, cw_even);
        
        cs_log_dbg(D_DVBAPI, "HH: CWs written to Slot 0 (Odd/Even pre-loaded)");
    } else {
        cs_log("HH: Failed to parse CW from card response");
    }
}*/


