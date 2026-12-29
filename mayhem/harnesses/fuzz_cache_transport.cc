// Cache plugin RPC framing (cvmfs/cache_transport.cc): protobuf MsgRpc parsing.
#include <stdint.h>
#include <stdio.h>
#include <vector>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "cache_transport.h"
#include "crypto/hash.h"

static int Run(const uint8_t *data, size_t size) {
  void *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  {
    CacheTransport::Frame frame;
    if (frame.ParseMsgRpc(buf, size)) {
      frame.IsMsgOutOfBand();
      google::protobuf::MessageLite *m = frame.GetMsgTyped();
      (void)m;
    }
  }
  free(buf);
  return 0;
}

// File-input target (Mayhem `cmd: ... @@`), not libFuzzer: an empty message parses as a MsgRpc with no payload set, and cache_transport.cc:275 PANICs on it,
// so the very first (empty) input of a libFuzzer run always aborts. Delivered as a file, the target keeps running
// on the seeds and on every input that gets past that upstream check.
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  std::vector<uint8_t> buf;
  uint8_t chunk[4096];
  size_t n;
  while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) buf.insert(buf.end(), chunk, chunk + n);
  fclose(f);
  return Run(buf.data(), buf.size());
}
