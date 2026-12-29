// Config file parser (cvmfs/options.cc): SimpleOptionsParser on a file + template expansion.
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string>
#include "options.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *tmpdir = getenv("TMPDIR");
  std::string path = std::string(tmpdir ? tmpdir : "/tmp") + "/fuzz_options_XXXXXX";
  int fd = mkstemp(&path[0]);
  if (fd < 0) return 0;
  FILE *f = fdopen(fd, "w");
  fwrite(data, 1, size, f);
  fclose(f);
  {
    SimpleOptionsParser parser(new DefaultOptionsTemplateManager("fuzz.repo.org"));
    parser.set_taint_environment(false);  // as libcvmfs does: no process-global setenv state
    parser.TryParsePath(path);
    std::string v;
    parser.GetValue("CVMFS_HTTP_PROXY", &v);
    parser.Dump();
  }
  unlink(path.c_str());
  return 0;
}
