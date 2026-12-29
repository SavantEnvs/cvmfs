// Certificate / key / signature parsing and verification (cvmfs/crypto/signature.cc).
//
// Input layout (structure-aware, so a real certificate plus a real signature mutate independently):
//   byte 0      operation selector
//   bytes 1..2  big-endian length of the certificate part (taken modulo the remaining size)
//   then        certificate part (PEM), then the payload part
// The certificate part is loaded with LoadCertificateMem, the way a client loads the repository
// certificate before it verifies anything; the payload goes to the verification / key-loading call.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include "crypto/signature.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3) return -1;
  const unsigned op = data[0] % 6;
  const size_t rest = size - 3;
  const size_t cert_size = rest ? ((size_t(data[1]) << 8 | data[2]) % (rest + 1)) : 0;
  const uint8_t *cert = data + 3;
  const uint8_t *payload = cert + cert_size;
  const size_t payload_size = rest - cert_size;
  const size_t half = payload_size / 2;

  signature::SignatureManager sm;
  sm.Init();
  const bool have_cert = sm.LoadCertificateMem(cert, cert_size);
  switch (op) {
    case 0:
      if (have_cert) {
        sm.FingerprintCertificate(shash::kSha1);
        sm.HashCertificate(shash::kRmd160);
        sm.Whois();
        sm.VerifyCaChain();
        unsigned char *pem = NULL; unsigned pem_size = 0;
        if (sm.WriteCertificateMem(&pem, &pem_size)) free(pem);
      }
      break;
    case 1:
      sm.Verify(payload, half, payload + half, payload_size - half);
      break;
    case 2:
      sm.VerifyLetter(payload, payload_size, false);
      break;
    case 3: {
      unsigned char *content = NULL; unsigned content_size = 0;
      std::vector<std::string> alt;
      if (sm.VerifyPkcs7(payload, payload_size, &content, &content_size, &alt)) free(content);
      break;
    }
    case 4:
      sm.VerifyRsa(payload, half, payload + half, payload_size - half);
      break;
    default:
      if (sm.LoadPrivateKeyMem(std::string(reinterpret_cast<const char *>(payload), payload_size))) {
        sm.KeysMatch();
      }
      break;
  }
  sm.Fini();
  return 0;
}
