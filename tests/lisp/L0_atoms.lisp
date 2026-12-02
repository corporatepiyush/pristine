;; L0: reader, atoms, printing
(println "ints" 0 1 -1 42 2147483647 -2147483648 9223372036854775807)
(println "suffix" 42u8 255u8 65535u16 4294967295u32 18446744073709551615u64 127i8 -128i8 32767i16 -32768i16 2147483647i32 -2147483648i32 123456789i64 -987654321i64)
(println "hex" 0x0 0xFF 0xdeadBEEF 0xFFFFFFFFFFFFFFFFu64)
(println "floats" 0.0 1.0 -1.5 3.14159 2.5f32 1.25f64)
(println "bool-nil" true false nil)
(println "keywords" :alpha :beta-2 :with? :x/y)
(println "strings" "plain" "tab\there" "nl\nline" "quote\"inside" "back\\slash")
(println "empty" "" (len ""))
(println "quote" 'foo '(1 2 (3 4)) '[a b] '{:k v})
(println "quasiquote" `(1 ~(+ 1 1) ~@[3 4]))
(println "vec-literal" [1 2 3] (len [1 2 3]))
(println "comment" 7) ;; trailing comment
; full line comment
(println "done")
