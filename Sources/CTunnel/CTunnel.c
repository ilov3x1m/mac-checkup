// These three things need C, because Swift cannot use the system's macros for them.
#include "CTunnel.h"
#include <fcntl.h>
#include <net/if_utun.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

int ct_open_device(char *name, int size) {
    int device = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (device < 0) return -1;
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof info.ctl_name);
    struct sockaddr_ctl address = {.sc_len = sizeof address, .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL};
    socklen_t length = (socklen_t)size;
    if (ioctl(device, CTLIOCGINFO, &info) == 0) {
        address.sc_id = info.ctl_id;      // sc_unit stays 0, so macOS picks a free number
        if (connect(device, (struct sockaddr *)&address, sizeof address) == 0 &&
            getsockopt(device, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &length) == 0) {
            fcntl(device, F_SETFD, FD_CLOEXEC);
            return device;
        }
    }
    close(device);
    return -1;
}

int ct_send(int socket, const void *bytes, long count, int file) {
    struct iovec part = {.iov_base = (void *)bytes, .iov_len = (size_t)count};
    union { struct cmsghdr header; char space[CMSG_SPACE(sizeof(int))]; } extra;
    memset(&extra, 0, sizeof extra);
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1};
    if (file >= 0) {
        message.msg_control = extra.space;
        message.msg_controllen = sizeof extra.space;
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &file, sizeof file);
    }
    return sendmsg(socket, &message, 0) == count ? 0 : -1;
}

long ct_receive(int socket, void *bytes, long count, int *file) {
    struct iovec part = {.iov_base = bytes, .iov_len = (size_t)count};
    union { struct cmsghdr header; char space[CMSG_SPACE(sizeof(int))]; } extra;
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = extra.space, .msg_controllen = sizeof extra.space};
    *file = -1;
    long received = recvmsg(socket, &message, 0);
    if (received < 0) return received;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS && header->cmsg_len == CMSG_LEN(sizeof(int)) && *file < 0) {
            memcpy(file, CMSG_DATA(header), sizeof *file);
            fcntl(*file, F_SETFD, FD_CLOEXEC);
        }
    }
    return received;
}
