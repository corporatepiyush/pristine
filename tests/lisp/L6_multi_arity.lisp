;; L6: multi-arity dispatch, guarded clauses, variadic rest, wrong arity
(defn f
  ([x] (+ x 1))
  ([x y] (+ x y))
  ([x y & rest] (+ (+ x y) (len rest))))
(println "one" (f 10))
(println "two" (f 10 20))
(println "rest" (f 1 2 3 4))
(println "rest-empty" (f 1 2))

(defn sign
  ([x] :when (< x 0) :neg)
  ([x] :when (= x 0) :zero)
  ([x] :pos))
(println "guards" (sign -2) (sign 0) (sign 5))

(defn fixed [x] x)
(println "wrong" (is-err? (f)) (is-err? (fixed 1 2)) (is-err? (fixed)))
(println "done")
