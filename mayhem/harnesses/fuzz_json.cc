// JSON parsing + traversal (cvmfs/json_document.cc), used for gateway leases and config.
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "json_document.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string text(reinterpret_cast<const char *>(data), size);
  JsonDocument *doc = JsonDocument::Create(text);
  if (!doc) return 0;
  doc->PrintCanonical();
  const JSON *root = doc->root();
  if (root && root->is_object()) {
    JsonDocument::SearchInObject(root, "token", JSON_STRING);
    JsonDocument::SearchInObject(root, "key_id", JSON_STRING);
    JsonDocument::SearchInObject(root, "max_api_version", JSON_INT);
    for (auto it = root->begin(); it != root->end(); ++it)
      JsonDocument::SearchInObject(root, it.key(), JSON_OBJECT);
  }
  delete doc;
  return 0;
}
