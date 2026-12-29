// Input sanitizers (cvmfs/sanitizer.cc). First byte picks the sanitizer class.
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "sanitizer.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  std::string s(reinterpret_cast<const char *>(data + 1), size - 1);
  switch (data[0] % 11) {
    case 0: { sanitizer::AlphaNumSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 1: { sanitizer::UuidSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 2: { sanitizer::CacheInstanceSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 3: { sanitizer::RepositorySanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 4: { sanitizer::AuthzSchemaSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 5: { sanitizer::BranchSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 6: { sanitizer::TagSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 7: { sanitizer::IntegerSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 8: { sanitizer::PositiveIntegerSanitizer x; x.IsValid(s); x.Filter(s); break; }
    case 9: { sanitizer::Base64Sanitizer x; x.IsValid(s); x.Filter(s); break; }
    default: { sanitizer::UriSanitizer x; x.IsValid(s); x.Filter(s); break; }
  }
  return 0;
}
