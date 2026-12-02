;; B10: AVL insert 100k + in-order walk  (TreeObj, comparisons)
(def run (fn [n]
  (let [t (make-tree)]
    (do (loop [i 0] (if (= i n) :done (do (tree/insert t i (* i 3)) (recur (+ i 1)))))
        (let [pairs (tree/in-order t) m (len pairs)]
          (loop [i 0 acc 0] (if (= i m) acc (recur (+ i 1) (+ acc (get (get pairs i) 0))))))))))
(println "RESULT" (run 200000))
