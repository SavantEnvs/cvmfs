// Whitelist parsing and validation (cvmfs/whitelist.cc).
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "crypto/signature.h"
#include "whitelist.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  signature::SignatureManager sm;
  sm.Init();
  {
    whitelist::Whitelist wl("fuzz.cern.ch", NULL, &sm);
    if (wl.LoadMem(std::string(reinterpret_cast<const char *>(data), size))
        == whitelist::kFailOk) {
      wl.IsExpired();
      wl.expires();
    }
  }
  sm.Fini();
  return 0;
}
