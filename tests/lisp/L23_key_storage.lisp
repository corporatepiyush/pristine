;; L23: encrypted PKCS#8 PEM import/export, opaque key objects, redaction.
;; File-store behaviour (0600/0700, XDG_DATA_HOME) is covered by
;; tests/key_store.sh and tests/asymmetric/ because this runner does not
;; mutate HOME/XDG_DATA_HOME.
(def kp (crypto/p256-keygen))
(def priv (get kp :private))
(def pub (get kp :public))

(def enc (crypto/pem-export-private priv "correct horse battery staple"))
(println "encrypted"
  (str/starts-with? enc "-----BEGIN ENCRYPTED PRIVATE KEY-----")
  (str/contains? enc "-----BEGIN PRIVATE KEY-----"))

(def key (crypto/pem-import-private enc "correct horse battery staple"))
(println "redacted" key (crypto/key-public key))
(println "no-leak"
  (str/contains? (str key) "PRIVATE KEY")
  (str/contains? (str (crypto/key-public key)) "PUBLIC KEY"))

(def msg (str->u8 "key storage round trip"))
(def sig (crypto/p256-sign key msg))
(println "roundtrip" (crypto/p256-verify (crypto/key-public key) msg sig))

(println "wrong-pass" (is-err? (crypto/pem-import-private enc "wrong passphrase")))
(println "empty-pass"
  (is-err? (crypto/pem-export-private priv ""))
  (is-err? (crypto/pem-import-private enc "")))

(def public-key (crypto/key-from-pem pub))
(println "public-only" public-key (crypto/key-public public-key))
(println "public-sign" (is-err? (crypto/p256-sign public-key msg)))
(println "encrypted-import" (is-err? (crypto/key-from-pem enc)))
(println "re-export"
  (str/starts-with? (crypto/pem-export-private key "second pass")
                    "-----BEGIN ENCRYPTED PRIVATE KEY-----"))
(println "done")
