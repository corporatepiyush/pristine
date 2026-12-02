;; B03: iterative fib called 60k times, n=60  (call/return, loops)
(def fib-iter (fn [n] (loop [i 0 a 0 b 1] (if (= i n) a (recur (+ i 1) b (+ a b))))))
(def run (fn [k acc] (if (= k 0) acc (run (- k 1) (+ acc (fib-iter 60))))))
(println "RESULT" (run 60000 0))
