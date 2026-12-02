;; B06: map insert then lookup, 200k  (Val hash/equality, MapObj)
(def run (fn [n]
  (let [m (hash-map)]
    (do (loop [i 0] (if (= i n) :filled (do (assoc m i (* i 2)) (recur (+ i 1)))))
        (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc (get m i 0)))))))))
(println "RESULT" (run 200000))
