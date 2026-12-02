;; L14: HKDF/PBKDF2 vectors and AES-GCM seal/open/tamper
(println "hkdf" (crypto/hex (crypto/hkdf-sha256
  (crypto/unhex "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
  (crypto/unhex "000102030405060708090a0b0c")
  (crypto/unhex "f0f1f2f3f4f5f6f7f8f9") 42)))
(println "pbkdf2" (crypto/hex (crypto/pbkdf2-sha1 (str->u8 "password") (str->u8 "salt") 4096 20)))
(def key (u8-array 16))
(def nonce (u8-array 12))
(def ct (crypto/aead-seal :aes128gcm key nonce (u8-array 0) (u8-array 0)))
(println "aead" (crypto/hex ct) (len (crypto/aead-open :aes128gcm key nonce ct (u8-array 0))))
(println "tamper" (is-err? (crypto/aead-open :aes128gcm key nonce
  (crypto/unhex "58e2fccefa7e3061367f1d57a4e7455b") (u8-array 0))))
(println "done")
