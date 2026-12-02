;; L12: deep tail recursion and large-ish array churn (bounded)
(def count-up (fn self [n acc] (if (= n 0) acc (self (- n 1) (+ acc 1)))))
(println "tail-200k" (count-up 200000 0))
(def fill-sum (fn [n]
  (let [a (array)]
    (do (loop [i 0] (if (= i n) :filled (do (array/push! a i) (recur (+ i 1)))))
        (loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc (get a i)))))))))
(println "array-100k" (fill-sum 100000))
(println "done")
