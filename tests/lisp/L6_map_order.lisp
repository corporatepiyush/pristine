;; L6: map iteration is insertion-ordered and deterministic
(def m (hash-map :a 1 :b 2 :c 3 :d 4))
(println "keys" (iter/into-array (iter/map (fn [p] (get p 0)) m)))
(println "vals" (iter/into-array (iter/map (fn [p] (get p 1)) m)))
(println "assoc" (get (assoc m :b 20) :b) (len m))
(println "fmt" m)
(println "done")
