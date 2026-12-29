// Pathspec glob parsing/matching and .cvmfsdirtab parsing (cvmfs/pathspec, cvmfs/path_filters).
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "path_filters/dirtab.h"
#include "pathspec/pathspec.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string s(reinterpret_cast<const char *>(data), size);
  size_t nl = s.find('\n');
  std::string spec = s.substr(0, nl);
  std::string rest = nl == std::string::npos ? "" : s.substr(nl + 1);
  Pathspec p(spec);
  if (p.IsValid()) {
    p.IsMatching(rest);
    p.IsMatchingRelaxed(rest);
    p.IsAbsolute();
    p.GetGlobString();
  }
  catalog::Dirtab dt;
  if (dt.Parse(s)) {
    dt.IsMatching("/a/b/c");
    dt.IsOpposing("/a/b/c");
    dt.IsMatching(rest);
  }
  return 0;
}
