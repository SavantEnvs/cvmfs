// Catalog xattr blob parser (cvmfs/xattr.cc), incl. v2 (64k values).
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include "xattr.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  XattrList *x = XattrList::Deserialize(data, size);
  if (!x) return 0;
  std::vector<std::string> keys = x->ListKeys();
  for (size_t i = 0; i < keys.size(); ++i) {
    std::string v;
    x->Get(keys[i], &v);
  }
  x->ListKeysPosix("");
  unsigned char *out = NULL;
  unsigned out_size = 0;
  x->Serialize(&out, &out_size);
  XattrList *y = XattrList::Deserialize(out, out_size);
  delete y;
  free(out);
  delete x;
  return 0;
}
