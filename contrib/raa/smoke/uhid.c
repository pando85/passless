// For smoke-sync.sh: passless gets a socket of pc.py in place of /dev/uhid, so that a container needs no
// device, and nothing appears on the host. Preloaded with LD_PRELOAD.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int open64(const char *path, int flags, ...) {
	if (!strcmp(path, "/dev/uhid")) {
		struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "/run/pc/uhid"};
		int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
		if (fd >= 0 && connect(fd, (struct sockaddr *)&address, sizeof address)) {
			close(fd);
			return -1;
		}
		return fd;
	}
	va_list arguments;
	va_start(arguments, flags);
	mode_t mode = flags & (O_CREAT | O_TMPFILE) ? va_arg(arguments, mode_t) : 0;
	va_end(arguments);
	int (*real)(const char *, int, ...) = dlsym(RTLD_NEXT, "open64");
	return real(path, flags, mode);
}
