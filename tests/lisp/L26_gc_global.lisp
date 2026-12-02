;; L26: global-assignment edges and registry hygiene.
;; `def` writes a global root slot. It does not mutate the previous value, so
;; the reviewer's alias-only sample is acyclic (A is only referenced by B; B is
;; dropped and both are ARC-released). The registry must still drain. The
;; second and third cases are real two-object cycles where the non-mutated
;; member is reachable only through its global assignment, which is exactly
;; what `VM.setGlobal` must register.
(def a (array))
(def b (array a))
(def w (weak a))
(def a b)
(def b nil)
(def a nil)
(let [s0 (gc/collect)]
  (println "global-alias"
           (= (get s0 :collected 0) 0u64)
           (= (get s0 :cycles 0) 0u64)
           (= (get s0 :registry 0) 0u64)
           (= (deref w) nil)))

;; True two-array cycle: d is never mutated, only globally assigned.
(def c (array))
(def d (array c))
(array/push! c d)
(def c nil)
(def d nil)
(let [s1 (gc/collect)]
  (println "global-array-cycle"
           (= (get s1 :collected 0) 2u64)
           (= (get s1 :cycles 0) 1u64)
           (= (get s1 :registry 0) 0u64)))

;; Same for maps: n is never mutated, only globally assigned.
(def m (hash-map))
(def n (hash-map :m m))
(assoc m :n n)
(def m nil)
(def n nil)
(let [s2 (gc/collect)]
  (println "global-map-cycle"
           (= (get s2 :collected 0) 2u64)
           (= (get s2 :cycles 0) 1u64)
           (= (get s2 :registry 0) 0u64)))

;; The overwritten old value must be registered even when the new value is an
;; opaque data/* container. Only one weak-entry check is added per def.
(def oa (array))
(def od (data/deque oa))
(def oa od)
(let [s3 (gc/collect)]
  (println "global-old-value"
           (>= (get s3 :registry 0) 1u64)
           (= (get s3 :collected 0) 0u64)))
(def od nil)
(def oa nil)
(let [s4 (gc/collect)]
  (println "global-old-drop" (= (get s4 :registry 0) 0u64)))

;; Real core-container/data-structure bridge cycle: oa <-> od.
(def ca (array))
(def cd (data/deque ca))
(array/push! ca cd)
(def ca cd)
(def cd nil)
(def ca nil)
(let [s5 (gc/collect)]
  (println "global-deque-cycle"
           (= (get s5 :collected 0) 1u64)
           (= (get s5 :cycles 0) 1u64)
           (= (get s5 :registry 0) 0u64)))
(println "done")
