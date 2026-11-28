#include "globals.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include "module-dvbapi.h"

#define CV200CA_DEV "/dev/cv200ca"
static int cv200ca_fd = -1;

// 你的原始初始化逻辑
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

// 【新增】供 module-dvbapi.c 调用的公开初始化函数
void dvbapi_histb_init(void) {
    cs_log("Initializing HiSilicon DVBApi extensions...");
    init_cv200ca_dev();
}

// 你的其他 HH 特定逻辑...