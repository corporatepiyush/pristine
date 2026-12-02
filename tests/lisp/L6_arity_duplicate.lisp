;; L6: an unguarded clause followed by the same arity is unreachable
(defn bad ([x] 1) ([x] 2))
(println "unreachable")
