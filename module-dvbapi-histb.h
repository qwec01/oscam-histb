#ifndef _MODULE_HISTB_H_
#define _MODULE_HISTB_H_


struct cv200ca_req {
    uint32_t cmd;       /* 0=status, 1=init(SK), 2=setcw, 3=wreg */
    uint32_t key_addr;  /* slot*2 + parity (for cmd2) */
    uint32_t extra;     /* bit31=enable extended mode */
    uint32_t key[4];    /* 16 bytes payload (SK or CW+padding) */
    uint32_t r[4];      /* return values: r[0]=status/old_val, r[1]=hit_flag */
};

#define CV200CA_DEV "/dev/cv200ca"
static int cv200ca_fd;
static uint8_t current_sk[16];
static int sk_loaded;
static int sci_fd;
/* ================= CV200CA SMC Bridge Definitions ================= */
#define CV200CA_DEV "/dev/cv200ca"
#define CV200CA_IOC_MAGIC 'C'
#define CV200CA_RUN _IOWR(CV200CA_IOC_MAGIC, 1, struct cv200ca_req)


void dvbapi_histb_init(void);
int histb_load_session_key(uint8_t *sk);
int histb_write_cw_slot(int slot, int parity, uint8_t *cw);
int histb_set_secure_flags(uint32_t mask);
int histb_slot_for_pid_on(uint32_t pid, int port);
int histb_bind_pids(int adapter, const uint16_t *pids, int n, int index);
void histb_stash_cw(uint16_t caid, uint32_t prid, uint16_t pid, const uint8_t *cw);
int histb_take_cw(uint16_t caid, uint32_t prid, uint16_t pid, uint8_t *out);

#endif