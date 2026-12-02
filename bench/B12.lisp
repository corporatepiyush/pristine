;; B12: iterator map/filter/reduce over 400k generated items  (IterObj, closure calls)
(def gen (fn [n] (let [i {:v 0}] (iter/from-fn (fn [] (let [v (get i :v)] (if (< v n) (do (assoc i :v (+ v 1)) v) :iter/done)))))))
(def run (fn [n]
  (iter/reduce (fn [a x] (+ a x)) 0
    (iter/filter (fn [x] (= 0 (% x 2)))
      (iter/map (fn [x] (* x 3)) (gen n))))))
(println "RESULT" (run 400000))
