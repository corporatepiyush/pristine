;; L11: memory stream write/read
(def rt (fn [text]
  (let [s (sys.io/open "mem://rt" 3u32)
        payload (str->u8 text)]
    (do (sys.io/write s payload 0u64 (len payload))
        (let [buf (u8-array 64u64)
              n (sys.io/read s buf 0u64 64u64)]
          [n (u8->str buf n)])))))
(println "short" (rt "hello stream"))
(println "empty" (rt ""))
(println "done")
