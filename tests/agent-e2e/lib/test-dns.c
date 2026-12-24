// Preloaded into raa-gateway only (lib/gateway.js): the gateway looks up the host of every page it opens, and the
// scenarios' `.test` hosts exist only for the browser (--host-resolver-rules, lib/tls.js). They get a fixed address of
// a documentation network (RFC 5737) here, so that no scenario depends on the DNS server of the machine. Every other
// name is looked up as usual.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <string.h>
#include <strings.h>

static int is_test_name(const char *name) {
  size_t len = strlen(name);
  if (len > 0 && name[len - 1] == '.') len--;
  return len > 5 && strncasecmp(name + len - 5, ".test", 5) == 0;
}

int getaddrinfo(const char *restrict name, const char *restrict service, const struct addrinfo *restrict hints,
                struct addrinfo **restrict result) {
  int (*next)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = dlsym(RTLD_NEXT, "getaddrinfo");
  if (!next) return EAI_FAIL;
  return next(name && is_test_name(name) ? "192.0.2.1" : name, service, hints, result);
}
