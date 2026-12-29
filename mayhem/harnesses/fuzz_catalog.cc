// SQLite catalog files (cvmfs/catalog.cc, catalog_sql.cc): attach, lookup, listing, nested catalogs, chunks.
// The input is the catalog database file itself, written to a scratch file.
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string>
#include <vector>
#include "catalog.h"
#include "sqlite_guard.h"
#include "crypto/hash.h"
#include "directory_entry.h"
#include "file_chunk.h"
#include "shortstring.h"
#include "xattr.h"

static int Run(const uint8_t *data, size_t size) {
  const char *tmpdir = getenv("TMPDIR");
  std::string path = std::string(tmpdir ? tmpdir : "/tmp") + "/fuzz_catalog_XXXXXX";
  int fd = mkstemp(&path[0]);
  if (fd < 0) return 0;
  FILE *f = fdopen(fd, "w");
  fwrite(data, 1, size, f);
  fclose(f);

  static const char *const kNeeded[] = {
    "SELECT key, value FROM properties",
    "SELECT md5path_1, md5path_2, parent_1, parent_2, hardlinks, hash, size, mode, mtime, mtimens, flags, name, symlink, uid, gid, xattr FROM catalog",
    "SELECT md5path_1, md5path_2, offset, size, hash FROM chunks",
    "SELECT path, sha1, size FROM nested_catalogs",
    "SELECT counter, value FROM statistics", NULL};
  catalog::Catalog *cat = SchemaHas(path, kNeeded) ? catalog::Catalog::AttachFreely("", path, shash::Any(shash::kSha1)) : NULL;
  if (cat) {
    const char *paths[] = {"", "/", "/dir", "/dir/file", "/file", "/link", "/dir/sub"};
    for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
      PathString p(paths[i]);
      catalog::DirectoryEntry dirent;
      if (cat->LookupPath(p, &dirent)) {
        dirent.name();
        dirent.symlink();
        dirent.checksum();
      }
      catalog::DirectoryEntryList listing;
      cat->ListingPath(p, &listing);
      FileChunkList chunks;
      cat->ListPathChunks(p, shash::kSha1, &chunks);
      XattrList xattrs;
      cat->LookupXattrsPath(p, &xattrs);
      LinkString raw;
      cat->LookupRawSymlink(p, &raw);
    }
    cat->ListNestedCatalogs();
    cat->GetTTL();
    cat->GetRevision();
    cat->GetNumEntries();
    cat->GetCounters();
    delete cat;
  }
  unlink(path.c_str());
  return 0;
}

// File-input target (Mayhem `cmd: ... @@`), not libFuzzer: upstream asserts on table-less SQLite files (sql.cc:21), so inputs lacking the tables cvmfs queries are skipped by sqlite_guard.h before Open; the empty input of the regression phase would otherwise abort the run.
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
