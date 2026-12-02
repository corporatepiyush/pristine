;; B05: array push + index sum, 1M  (ArrayObj, builtin dispatch)
(def run (fn [n]
  (let [a (array)]
    (do (loop [i 0] (if (= i n) :filled (do (array/push! a i) (recur (+ i 1)))))
        (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc (get a i)))))))))
(println "RESULT" (run 1000000))
