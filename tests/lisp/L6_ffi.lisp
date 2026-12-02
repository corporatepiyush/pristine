;; L6: dynamic C FFI via def-c-lib
(def-c-lib cstd nil
  [strlen :i32 [:cstr] "strlen"]
  [abs :i32 [:i32] "abs"]
  [pow :f64 [:f64 :f64] "pow"])
(println "strlen" (cstd/strlen "") (cstd/strlen "hello") (cstd/strlen "hello world"))
(println "abs" (cstd/abs -42) (cstd/abs 7))
(println "pow" (cstd/pow 2.0 10.0) (cstd/pow 9.0 0.5))
(println "done")
