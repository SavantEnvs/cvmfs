// Remote .cvmfspublished manifest parser (cvmfs/manifest.cc).
#include <stdint.h>
#include <stddef.h>
#include "manifest.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  manifest::Manifest *m = manifest::Manifest::LoadMem(data, size);
  if (m) {
    delete m;
  }
  return 0;
}
