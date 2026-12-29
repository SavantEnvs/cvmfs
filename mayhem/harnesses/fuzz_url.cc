// URL parsing (cvmfs/url.cc): Url::Parse with the defaults and with explicit default protocol/port.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string>
#include "url.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string s(reinterpret_cast<const char *>(data), size);
  Url::ValidateHost(s);
  for (int variant = 0; variant < 2; ++variant) {
    Url *u = variant == 0 ? Url::Parse(s) : Url::Parse(s, "https", 8080);
    if (u == NULL) continue;
    // A parsed URL must have a non-empty, valid host, and its address must embed the host.
    if (!Url::ValidateHost(u->host())) abort();
    if (u->address().find(u->host()) == std::string::npos) abort();
    (void)u->protocol(); (void)u->path(); (void)u->port();
    delete u;
  }
  return 0;
}
