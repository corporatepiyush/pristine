;; L2: self tail calls and shallow non-tail recursion
(def count-up (fn self [n acc] (if (= n 0) acc (self (- n 1) (+ acc 1)))))
(println "self-tail" (count-up 100000 0))
(def sum-down (fn self [n acc] (if (= n 0) acc (self (- n 1) (+ acc n)))))
(println "sum" (sum-down 10000 0))
(def shallow (fn self [n] (if (= n 0) 0 (+ 1 (shallow (- n 1))))))
(println "nontail" (shallow 500))
(println "done")
