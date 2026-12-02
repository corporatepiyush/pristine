;; L27: declarative resource lifecycle — read, read-bytes, lines, connect.
;; Files are created through the trusted escape hatch (sys.io/open) so the
;; declarative surface below only acquires and consumes. No sys.io/close is
;; used for a read/lines value; the runtime owns those descriptors.

(def base "file://__TEST_TMP__")

(defn put [name text]
  (let [s (sys.io/open (str base "/" name) 14u32) buf (str->u8 text)]
    (sys.io/write s buf 0u64 (len buf))
    (sys.io/close s)
    :ok))

(defn put-bytes [name bytes]
  (let [s (sys.io/open (str base "/" name) 14u32)]
    (sys.io/write s bytes 0u64 (len bytes))
    (sys.io/close s)
    :ok))

;; --- whole-file string and byte reads ------------------------------------
(put "basic.txt" "alpha\nbeta\n")
(println "read-len" (len (read (str base "/basic.txt"))))
(println "read-eq" (= (read (str base "/basic.txt")) "alpha\nbeta\n"))
(println "read-twice" (= (read (str base "/basic.txt")) (read (str base "/basic.txt"))))
(println "bytes" (len (read-bytes (str base "/basic.txt")))
         (= (u8->str (read-bytes (str base "/basic.txt")) 11u64) "alpha\nbeta\n"))

;; --- lazy lines: LF, CRLF, missing final newline, empty, blank ----------
(put "crlf.txt" "one\r\ntwo\r\n")
(put "tail.txt" "a\nb")
(put "empty.txt" "")
(put "blank.txt" "\n\nx\n")
(println "lines-lf" (iter/into-array (lines (str base "/basic.txt"))))
(println "lines-crlf" (iter/into-array (lines (str base "/crlf.txt"))))
(println "lines-tail" (iter/into-array (lines (str base "/tail.txt"))))
(println "lines-empty" (iter/into-array (lines (str base "/empty.txt"))))
(println "lines-blank" (iter/into-array (lines (str base "/blank.txt"))))

;; --- iterators are values; dropping one needs no close ------------------
(def early (lines (str base "/basic.txt")))
(println "early-take" (iter/into-array (iter/take 1u64 early)))
(def early nil)
(println "early-dropped" true)

;; --- error paths --------------------------------------------------------
(println "missing" (is-err? (read (str base "/nope.txt")))
         (is-err? (lines (str base "/nope.txt"))))
(println "directory" (is-err? (read base)))
(println "scheme" (is-err? (read "mem://scratch")))

(def bad (u8-array 4u64))
(buf-set! bad 0u64 0x61u8)
(buf-set! bad 1u64 0xFFu8)
(buf-set! bad 2u64 0x0Au8)
(buf-set! bad 3u64 0x62u8)
(put-bytes "bad.txt" bad)
(println "bad-utf8" (is-err? (read (str base "/bad.txt"))))
(println "bad-lines" (iter/into-array (lines (str base "/bad.txt"))))

;; --- explicit limits ----------------------------------------------------
(println "limit-read" (is-err? (read (str base "/basic.txt") {:limit 3}))
         (is-err? (read-bytes (str base "/basic.txt") {:limit 3})))
(println "limit-eq" (= (read (str base "/basic.txt") {:limit 11}) "alpha\nbeta\n"))
(println "limit-lines" (is-err? (lines (str base "/basic.txt") {:limit 3})))
(println "limit-invalid" (is-err? (read (str base "/basic.txt") {:limit 0}))
         (is-err? (read (str base "/basic.txt") {:limit :nope}))
         (is-err? (read (str base "/basic.txt") {:bogus 1})))

;; --- local TCP echo through connect -------------------------------------
(def info (net/listen "tcp://127.0.0.1:0"))
(def port (get info :port))
(def listener (get info :stream))
(def client (connect (str "tcp://127.0.0.1:" (to-str port))))
(def server (net/accept listener))
(println "tcp-ok" (is-err? client) (is-err? server))
(sys.io/write client (str->u8 "ping") 0u64 4u64)
(def rbuf (u8-array 16u64))
(def n (sys.io/read server rbuf 0u64 16u64))
(println "tcp-echo" n (u8->str rbuf n))
(sys.io/close client)
(println "tcp-eof" (sys.io/read server rbuf 0u64 16u64))

;; --- connect ownership soak: 300 connect/accept/close cycles -------------
(defn connect-soak [n]
  (loop [i 0]
    (if (< i n)
      (let [c (connect (str "tcp://127.0.0.1:" (to-str port)))]
        (sys.io/close c)
        (sys.io/close (net/accept listener))
        (recur (+ i 1)))
      :done)))
(println "connect-soak" (connect-soak 300u64))

(def scoped (with [c (connect (str "tcp://127.0.0.1:" (to-str port)))] c))
(println "with-scope" (is-err? scoped))
(sys.io/close server)
(sys.io/close listener)
(println "connect-errors" (is-err? (connect "http://example.com"))
         (is-err? (connect (str "tcp://127.0.0.1:" (to-str port)) {:limit 1})))

;; --- descriptor soak: 300 acquire/consume/release cycles ----------------
(defn soak [n]
  (loop [i 0]
    (if (< i n)
      (do (len (read (str base "/basic.txt")))
          (len (iter/into-array (lines (str base "/basic.txt"))))
          (recur (+ i 1)))
      :done)))
(println "soak" (soak 300u64))
(println "done")
