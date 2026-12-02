;; L20: scrypt RFC 7914 vector
(println "scrypt" (crypto/hex (crypto/scrypt (str->u8 "password") (str->u8 "NaCl") 1024 8 16 64)))
(println "bad-n" (is-err? (crypto/scrypt (str->u8 "p") (str->u8 "s") 1000 8 1 32)))
(println "done")
