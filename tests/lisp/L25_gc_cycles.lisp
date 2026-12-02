;; L25: ARC cycle policy — mutable container cycles are collected at safe
;; points. Outputs are booleans/counts, not byte estimates, so they are
;; deterministic across allocators.
(def make-holder (fn [x] (fn [] x)))

;; 1. Self-referential array: (array/push! a a).
(def a (array))
(array/push! a a)
(def a nil)
(def s1 (gc/collect))
(println "array"
         (= (get s1 :collected 0) 1u64)
         (= (get s1 :cycles 0) 1u64)
         (= (get s1 :retained 0) 0u64))

;; 2. Map whose value (and key) contains the map itself.
(def m (hash-map))
(assoc m :self m)
(def m nil)
(def s2 (gc/collect))
(println "map"
         (= (get s2 :collected 0) 1u64)
         (= (get s2 :cycles 0) 1u64)
         (= (get s2 :retained 0) 0u64))

;; 3. Closure captures a container that holds the closure.
(def c (array))
(def f (make-holder c))
(array/push! c f)
(def c nil)
(def f nil)
(def s3 (gc/collect))
(println "closure"
         (= (get s3 :collected 0) 2u64)
         (= (get s3 :cycles 0) 1u64))

;; 4. A reachable cycle is not cleared; dropping both roots reclaims it.
(def ra (array))
(def rf (make-holder ra))
(array/push! ra rf)
(def s4 (gc/collect))
(println "reachable"
         (= (get s4 :collected 0) 0u64)
         (= (len ra) 1u64))
(def ra nil)
(def rf nil)
(def s5 (gc/collect))
(println "reachable-drop" (= (get s5 :collected 0) 2u64))

;; 5. Soak: 10,000 unreachable closure<->array cycles. The registry must not
;; grow without bound and every cycle must be reclaimed.
(defn make-cycle []
  (let [a (array)]
    (let [f (make-holder a)]
      (do (array/push! a f) a))))
(loop [i 0]
  (if (= i 10000)
    :done
    (do (make-cycle) (recur (+ i 1)))))
(def soak-reset 0)
(def s6 (gc/collect))
(println "soak"
         (>= (get s6 :total-collected 0) 20000u64)
         (< (get s6 :registry 0) 64u64)
         (= (get s6 :retained 0) 0u64))
(println "done")
