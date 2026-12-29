// SQLite tag-history databases (cvmfs/history_sqlite.cc, history_sql.cc). The input is the database file.
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string>
#include <vector>
#include "history_sqlite.h"
#include "sqlite_guard.h"

static int Run(const uint8_t *data, size_t size) {
  const char *tmpdir = getenv("TMPDIR");
  std::string path = std::string(tmpdir ? tmpdir : "/tmp") + "/fuzz_history_XXXXXX";
  int fd = mkstemp(&path[0]);
  if (fd < 0) return 0;
  FILE *f = fdopen(fd, "w");
  fwrite(data, 1, size, f);
  fclose(f);

  static const char *const kNeeded[] = {
    "SELECT key, value FROM properties",
    "SELECT name, hash, revision, timestamp, channel, description, size, branch FROM tags",
    "SELECT hash, flags FROM recycle_bin",
    "SELECT branch, parent, initial_revision FROM branches", NULL};
  history::SqliteHistory *h = SchemaHas(path, kNeeded) ? history::SqliteHistory::Open(path) : NULL;
  if (h) {
    h->GetNumberOfTags();
    std::vector<history::History::Tag> tags;
    h->List(&tags);
    history::History::Tag tag;
    h->GetByName("latest", &tag);
    h->GetByName("v1", &tag);
    h->GetByDate(1700000000, &tag);
    std::vector<history::History::Branch> branches;
    h->ListBranches(&branches);
    std::vector<shash::Any> bin;
    h->ListRecycleBin(&bin);
    h->fqrn();
    delete h;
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
