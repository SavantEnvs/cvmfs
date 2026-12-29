// Hash string parsing (cvmfs/crypto/hash.cc): MkFromHexPtr / MkFromSuffixedHexPtr.
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "crypto/hash.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  std::string s(reinterpret_cast<const char *>(data + 1), size - 1);
  shash::Any h;
  switch (data[0] % 3) {
    case 0: h = shash::MkFromHexPtr(shash::HexPtr(s)); break;
    case 1: h = shash::MkFromSuffixedHexPtr(shash::HexPtr(s)); break;
    default: h = shash::MkFromHexPtr(shash::HexPtr(s), shash::kSuffixCatalog); break;
  }
  if (!h.IsNull()) {
    std::string r = h.ToString(true);
    shash::Any h2 = shash::MkFromSuffixedHexPtr(shash::HexPtr(r));
    if (!(h2 == h)) abort();
  }
  return 0;
}
