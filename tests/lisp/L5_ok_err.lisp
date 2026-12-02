;; L5: ok/err values and is-err?
(println "vals" (ok 42) (err :code "msg"))
(println "pred" (is-err? (ok 1)) (is-err? (err :bad "x")) (is-err? 5) (is-err? nil))
(println "nested" (is-err? (ok (err :inner "deep"))))
(println "match" (match (ok 5) (ok v) (+ v 1) (err e) :err)
                  (match (err :x "y") (ok v) v (err e) e))
(println "done")
