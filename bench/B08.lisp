;; B08: string build/compare, 1M  (StrObj, formatting)
(def run (fn [n] (loop [i 0 acc 0]
  (if (= i n) acc
    (let [s (str "key-" i) t (str "key-" i)]
      (recur (+ i 1) (+ acc (if (= s t) (len s) 0))))))))
(println "RESULT" (run 1000000))
