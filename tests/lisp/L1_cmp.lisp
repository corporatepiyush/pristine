;; L1: comparisons and equality across numeric types
(println "ints" (= 1 1) (= 1 2) (< 1 2) (<= 2 2) (> 1 2) (>= 3 3))
(println "cross" (= (+ 0 1) (+ 0u8 1u8)) (= (+ 0u8 1u8) (+ 0 1)) (= (+ 0 1) (+ 0.0 1.0)) (= (+ 0.5 1.0) 1.5) (< 1 2u8) (> 2.0 1))
(println "unsigned-big" (< 18446744073709551615u64 1) (> 18446744073709551615u64 1))
(println "strings" (= "abc" "abc") (= "abc" "abd") (< "abc" "abd"))
(println "bool-nil" (= true true) (= nil nil) (= true false))
(println "done")
