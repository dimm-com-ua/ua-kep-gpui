# Test data

Synthetic files made with OpenSSL for this project. The people and companies do not exist,
the keys are public: never use them for real documents.

- `seller.p12`: key with its certificate, password `example`
- `seller.pk8`: the same key without protection
- `buyer.pk8` and `buyer.cer` (`buyer-pem.cer` in PEM): unprotected key with a separate certificate
- `both.p7b`: both certificates in one bundle
- `levels/`: signatures of every level by a synthetic provider with its root certificate. Made by
  `UPDATE_LEVELS=1 cargo test --lib every_level_with_a_local_provider -- --ignored`, its keys are not kept
- `contract.txt`, `contract.pdf`: a document to sign
