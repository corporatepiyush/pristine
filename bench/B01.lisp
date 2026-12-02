;; B01: tight i64 loop, 5M iterations, sum  (dispatch, add, jmp, recur)
(def loop-sum (fn [n] (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc i))))))
(println "RESULT" (loop-sum 5000000))
