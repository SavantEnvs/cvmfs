// Known-answer functional self-test of cvmfs parsers (built with normal flags by build.sh).
// Prints one "PASS <name>" / "FAIL <name>" line per check; mayhem/test.sh counts them.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include "compression/compression.h"
#include "crypto/hash.h"
#include "json_document.h"
#include "manifest.h"
#include "options.h"
#include "pathspec/pathspec.h"
#include "sanitizer.h"
#include "xattr.h"

static void Check(const char *name, bool ok) { printf("%s %s\n", ok ? "PASS" : "FAIL", name); }

int main() {
  {  // sha1 known answer + hex round trip
    shash::Any h(shash::kSha1);
    shash::HashString("abc", &h);
    Check("sha1_abc", h.ToString() == "a9993e364706816aba3e25717850c26c9cd0d89d");
    shash::Any p = shash::MkFromHexPtr(shash::HexPtr("a9993e364706816aba3e25717850c26c9cd0d89d"));
    Check("hex_roundtrip", p == h && p.algorithm == shash::kSha1);
    shash::Any bad = shash::MkFromHexPtr(shash::HexPtr("zz"));
    Check("hex_invalid_is_null", bad.IsNull());
  }
  {  // json
    JsonDocument *d = JsonDocument::Create("{\"b\": 2, \"a\": [1, true, \"x\"]}");
    Check("json_canonical", d && d->PrintCanonical() == "{\"a\":[1,true,\"x\"],\"b\":2}");
    const JSON *b = d ? JsonDocument::SearchInObject(d->root(), "b", JSON_INT) : NULL;
    Check("json_search", b && b->get<int>() == 2);
    delete d;
    JsonDocument *bad = JsonDocument::Create("{\"a\": ");
    Check("json_invalid_rejected", bad == NULL);
    delete bad;
  }
  {  // xattr round trip
    XattrList x;
    x.Set("user.foo", "bar");
    x.Set("user.big", std::string(1000, 'v'));
    unsigned char *buf = NULL; unsigned size = 0;
    x.Serialize(&buf, &size);
    XattrList *y = XattrList::Deserialize(buf, size);
    std::string v1, v2;
    Check("xattr_roundtrip", y && y->Get("user.foo", &v1) && v1 == "bar"
                             && y->Get("user.big", &v2) && v2.size() == 1000 && buf[0] == XattrList::kVersionBig);
    free(buf); delete y;
    unsigned char junk[] = {1, 5, 0};
    Check("xattr_truncated_rejected", XattrList::Deserialize(junk, 3) == NULL);
  }
  {  // compression round trip
    std::string in(5000, 'q');
    void *c = NULL, *d = NULL; uint64_t cs = 0, ds = 0;
    bool ok = zlib::CompressMem2Mem(in.data(), in.size(), &c, &cs) && cs < 200
              && zlib::DecompressMem2Mem(c, cs, &d, &ds) && ds == in.size() && !memcmp(d, in.data(), ds);
    Check("zlib_roundtrip", ok);
    free(c); free(d);
    Check("zlib_garbage_rejected", !zlib::DecompressMem2Mem("not zlib data", 13, &d, &ds));
  }
  {  // pathspec
    Pathspec p("/foo/*/bar");
    Check("pathspec_match", p.IsValid() && p.IsMatching("/foo/x/bar") && !p.IsMatching("/foo/x/baz"));
  }
  {  // sanitizers
    sanitizer::IntegerSanitizer i;
    Check("sanitizer_integer", i.IsValid("-42") && !i.IsValid("4x2") && i.Filter("a1b2") == "12");
  }
  {  // manifest
    std::string m =
        "C0123456789abcdef0123456789abcdef01234567\n"
        "B4096\n"
        "Rd41d8cd98f00b204e9800998ecf8427e\n"
        "Nfoo.cern.ch\n"
        "D240\n"
        "S42\n"
        "--\n"
        "0000000000000000000000000000000000000000\n";
    manifest::Manifest *mf = manifest::Manifest::LoadMem(
        reinterpret_cast<const unsigned char *>(m.data()), m.size());
    Check("manifest_fields", mf && mf->repository_name() == "foo.cern.ch" && mf->revision() == 42
                             && mf->catalog_size() == 4096
                             && mf->catalog_hash().ToString() == "0123456789abcdef0123456789abcdef01234567");
    delete mf;
  }
  {  // options
    const char *path = "selftest_options.conf";
    FILE *f = fopen(path, "w");
    fputs("CVMFS_QUOTA_LIMIT=4000\n# comment\nCVMFS_HTTP_PROXY='DIRECT'\n", f);
    fclose(f);
    SimpleOptionsParser opt;
    std::string a, b;
    bool ok = opt.TryParsePath(path) && opt.GetValue("CVMFS_QUOTA_LIMIT", &a) && a == "4000"
              && opt.GetValue("CVMFS_HTTP_PROXY", &b) && b == "DIRECT";
    Check("options_parse", ok);
    remove(path);
  }
  return 0;
}
