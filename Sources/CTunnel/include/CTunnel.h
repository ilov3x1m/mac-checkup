#ifndef CTUNNEL_H
#define CTUNNEL_H
#include <sys/types.h>

/// Creates a VPN device ("utun5") and writes its name. Only an administrator may do this. Returns -1 if it fails.
int ct_open_device(char *name, int size);

/// Sends bytes to another program together with an open file, which then belongs to both (file -1: only the bytes).
int ct_send(int socket, const void *bytes, long count, int file);

/// Receives bytes and, if there is one, the open file that came with them (otherwise *file is -1).
long ct_receive(int socket, void *bytes, long count, int *file);

#endif
