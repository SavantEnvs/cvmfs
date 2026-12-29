// Object pack deserializer (cvmfs/pack.cc): header index parsing (hash, size, base64 name) and payload.
// Input: [u16 header_size][u8 piece_size][pack stream]. A real caller knows the digest and size of the
// header out of band (ObjectPackConsumer contract: "verify the header digest"), so the digest handed to the
// consumer is the SHA-1 of the first header_size stream bytes; the header and payload content are fuzzed.
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <algorithm>
#include <string>
#include "crypto/hash.h"
#include "pack.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3) return -1;
  unsigned header_size = data[0] | (data[1] << 8);
  unsigned piece = 1 + data[2];
  data += 3; size -= 3;
  if (header_size == 0 || header_size > size) return -1;
  shash::Any digest(shash::kSha1);
  shash::HashMem(data, header_size, &digest);
  ObjectPackConsumer consumer(digest, header_size);
  size_t pos = 0;
  while (pos < size) {
    unsigned n = std::min<size_t>(piece, size - pos);
    ObjectPackBuild::State st = consumer.ConsumeNext(n, data + pos);
    if (st != ObjectPackBuild::kStateContinue) break;
    pos += n;
  }
  return 0;
}
