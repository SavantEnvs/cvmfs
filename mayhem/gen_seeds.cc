// One-shot generator for the SQLite seeds in mayhem/fuzz_{catalog,history}/testsuite (not built by build.sh).
//   clang++ ... gen_seeds.cc <build-fuzz objs> && ./a.out <catalog-out> <history-out>
// The catalog is then extended with a few rows by mayhem/gen_seeds.py.
#include <stdio.h>
#include <string>
#include "catalog_sql.h"
#include "crypto/hash.h"
#include "history_sqlite.h"

int main(int argc, char **argv) {
  if (argc < 3) return 1;
  {
    catalog::CatalogDatabase *db = catalog::CatalogDatabase::Create(argv[1]);
    if (!db || !db->InsertInitialValues("", false, "")) return 2;
    delete db;
  }
  {
    history::SqliteHistory *h = history::SqliteHistory::Create(argv[2], "fuzz.cern.ch");
    if (!h) return 3;
    shash::Any root(shash::kSha1);
    shash::HashString("root", &root);
    h->Insert(history::History::Tag("v1", root, 4096, 1, 1700000000, "first", ""));
    h->Insert(history::History::Tag("latest", root, 4096, 2, 1700000100, "second", ""));
    delete h;
  }
  return 0;
}
