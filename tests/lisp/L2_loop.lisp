;; L2: loop/recur in a def+fn and at top level
(def sum-to (fn [n] (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc i))))))
(println "loop" (sum-to 100) (sum-to 0) (sum-to 1))
(println "top-loop" (loop [i 0 acc 1] (if (= i 5) acc (recur (+ i 1) (* acc 2)))))
(def nested (fn [n] (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc (loop [j 0 s 0] (if (= j i) s (recur (+ j 1) (+ s j))))))))))
(println "nested" (nested 5) (nested 1))
(println "done")
