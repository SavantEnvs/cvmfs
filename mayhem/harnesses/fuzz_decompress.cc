// zlib object decompression (cvmfs/compression/compression.cc): one-shot and streaming into a sink.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include "compression/compression.h"
#include "network/sink_mem.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  void *out = NULL;
  uint64_t out_size = 0;
  if (zlib::DecompressMem2Mem(data, size, &out, &out_size)) free(out);

  // streaming decompression in 7-byte pieces
  z_stream strm;
  zlib::DecompressInit(&strm);
  cvmfs::MemSink sink(0);
  size_t pos = 0;
  while (pos < size) {
    size_t n = std::min<size_t>(7, size - pos);
    zlib::StreamStates st = zlib::DecompressZStream2Sink(data + pos, n, &strm, &sink);
    if (st != zlib::kStreamContinue) break;
    pos += n;
  }
  zlib::DecompressFini(&strm);

  // round trip: compress the input, decompress, expect identical bytes
  void *cbuf = NULL; uint64_t csize = 0;
  if (zlib::CompressMem2Mem(data, size, &cbuf, &csize)) {
    void *dbuf = NULL; uint64_t dsize = 0;
    if (!zlib::DecompressMem2Mem(cbuf, csize, &dbuf, &dsize)
        || dsize != size || (size && memcmp(dbuf, data, size) != 0))
      abort();
    free(dbuf);
    free(cbuf);
  }
  return 0;
}
