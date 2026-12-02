;; B02: naive recursive fib(30)  (calls, frames, globals)
(def fib (fn [n] (if (< n 2) n (+ (fib (- n 1)) (fib (- n 2))))))
(println "RESULT" (fib 30))
