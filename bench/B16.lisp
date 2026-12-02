;; B16: deep tail recursion 1M  (tailCall / frame reuse)
(def count-up (fn self [n acc] (if (= n 0) acc (self (- n 1) (+ acc 1)))))
(println "RESULT" (count-up 1000000 0))
