;; L2: match on literals, ok/err, vector and map patterns
(println "lit" (match 2 1 :one 2 :two :else :other))
(println "ok" (match (ok 5) (ok v) (+ v 1) (err e) :err))
(println "err" (match (err :bad "boom") (ok v) v (err e) e))
(println "fallthrough" (match 9 1 :one 2 :two :else :other))
(println "nested-match" (match (ok (ok 3)) (ok (ok n)) (+ n 10) (ok other) :inner-other (err e) :err))
(println "done")
