;; L11: file create/truncate/append/read using a runner-provided unique path
(def path "file://__TEST_TMP__/data.txt")
(def write-all (fn [p flags text]
  (let [s (sys.io/open p flags) buf (str->u8 text)]
    (sys.io/write s buf 0u64 (len buf)))))
(def read-all (fn [p]
  (let [s (sys.io/open p 1u32) buf (u8-array 128u64) n (sys.io/read s buf 0u64 128u64)]
    [n (u8->str buf n)])))
(println "write" (write-all path 6u32 "line-one"))
(println "append" (write-all path 22u32 "-two"))
(println "read" (read-all path))
(println "truncate" (write-all path 14u32 "fresh"))
(println "read2" (read-all path))
(println "missing" (is-err? (sys.io/open (str path ".nope") 1u32)))
(println "done")
