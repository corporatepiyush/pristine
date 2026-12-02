;; L1: division / modulo semantics
(println "int-div" (/ 7 2) (/ -7 2) (/ 7 -2) (/ -7 -2))
(println "int-mod" (% 7 2) (% -7 2) (% 7 -2) (% -7 -2))
(println "float-div" (/ 7.0 2.0) (/ 1.0 4.0) (/ 1.0 0.0) (/ -1.0 0.0))
(println "unsigned" (/ 7u8 2u8) (% 7u8 2u8) (/ 100u64 7u64))
(println "done")
