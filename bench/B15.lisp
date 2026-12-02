;; B15: allocation churn, small arrays and strings  (ARC, allocator)
(def run (fn [n] (loop [i 0 acc 0]
  (if (= i n) acc
    (recur (+ i 1) (+ acc (+ (len (array i i)) (len (str "s" i)))))))))
(println "RESULT" (run 500000))
