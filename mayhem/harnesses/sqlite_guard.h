// Pre-check for the SQLite-file targets: cvmfs asserts (sql.cc:21) when it prepares its first statement against a
// database that lacks the expected tables, which kills every run on the empty/table-less inputs that Mayhem's
// regression phase and every fuzzer start with. Only inputs that have the tables and columns cvmfs queries are passed on.
#pragma once
#include <sqlite3.h>
#include <string>

static bool SchemaHas(const std::string &path, const char *const *queries) {
  sqlite3 *db = NULL;
  if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
    sqlite3_close(db);
    return false;
  }
  bool ok = true;
  for (; ok && *queries; ++queries) {
    sqlite3_stmt *st = NULL;
    ok = sqlite3_prepare_v2(db, *queries, -1, &st, NULL) == SQLITE_OK;
    sqlite3_finalize(st);
  }
  sqlite3_close(db);
  return ok;
}
