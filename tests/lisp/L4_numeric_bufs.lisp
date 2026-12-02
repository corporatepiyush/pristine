;; L4: i64/f64 buffers
(def ia (i64-array 10 20 30))
(def fa (f64-array 1.5 2.5))
(println "i64" (len ia) (get ia 0) (get ia 1) (get ia 5))
(println "f64" (len fa) (get fa 0) (get fa 1) (get fa 9))
(def empty-i (i64-array))
(println "empty" (len empty-i) (get empty-i 0))
(println "done")
