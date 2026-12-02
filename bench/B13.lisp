;; B13: struct field get/set, 1M  (StructObj, offsets, tags)
(def-struct P [x :u64] [y :u64])
(def run (fn [n]
  (let [p (P 0u64 0u64)]
    (loop [i 0 acc 0]
      (if (= i n) acc
        (do (struct/set! p :x i)
            (struct/set! p :y (+ i 1))
            (recur (+ i 1) (+ acc (get p :x)))))))))
(println "RESULT" (run 1000000))
