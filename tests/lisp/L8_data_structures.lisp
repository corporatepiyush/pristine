;; L8: data/* structures (deque, queue, stack, heap, bitset, ring, union-find, lru)

(println "deque" (let [d (data/deque 2 3)]
  (do (data/deque/push-front! d 1)
      (data/deque/push-back! d 4)
      [(data/deque/pop-front d)
       (data/deque/pop-back d)
       (data/deque/peek-front d)
       (data/deque/peek-back d)
       (data/deque/get d 1)
       (len d)
       (data/deque/to-array d)])))

(println "queue" (let [q (data/queue 1 2)]
  (do (data/queue/push! q 3)
      [(data/queue/pop! q) (data/queue/pop! q) (data/queue/peek q) (data/queue/len q)])))

(println "stack" (let [s (data/stack 1 2)]
  (do (data/stack/push! s 3)
      [(data/stack/pop! s) (data/stack/pop! s) (data/stack/peek s) (data/stack/len s)])))

(println "heap-min" (let [h (data/heap)]
  (do (data/heap/push! h 5)
      (data/heap/push! h 1)
      (data/heap/push! h 3)
      [(data/heap/pop! h)
       (data/heap/pop! h)
       (data/heap/pop! h)
       (data/heap/pop! h)
       (data/heap/peek h)])))

(println "heap-max" (let [h (data/heap :max)]
  (do (data/heap/push! h 5)
      (data/heap/push! h 1)
      (data/heap/push! h 3)
      [(data/heap/pop! h) (data/heap/pop! h) (data/heap/pop! h) (data/heap/pop! h)])))

(println "bitset" (let [a (data/bitset 8) b (data/bitset 8)]
  (do (data/bitset/set! a 0)
      (data/bitset/set! a 3)
      (data/bitset/set! a 5)
      (data/bitset/set! b 3)
      (data/bitset/set! b 6)
      [(data/bitset/count a)
       (data/bitset/test? a 5)
       (data/bitset/test? a 4)
       (data/bitset/to-array (data/bitset/and a b))
       (data/bitset/to-array (data/bitset/or a b))
       (data/bitset/to-array (data/bitset/xor a b))
       (data/bitset/to-array (data/bitset/shift-left a 2))
       (data/bitset/to-array (data/bitset/shift-right a 2))])))

(println "ring" (let [r (data/ring-buffer 3)]
  (do (data/ring-buffer/push! r 1)
      (data/ring-buffer/push! r 2)
      (data/ring-buffer/push! r 3)
      (let [evicted (data/ring-buffer/push! r 4)]
        [evicted
         (data/ring-buffer/to-array r)
         (data/ring-buffer/peek r)
         (data/ring-buffer/len r)
         (data/ring-buffer/capacity r)]))))

(println "union-find" (let [u (data/union-find :a :b :c :d)]
  (do (data/union-find/union u :a :b)
      (data/union-find/union u :c :d)
      [(data/union-find/find u :b)
       (data/union-find/connected? u :a :b)
       (data/union-find/connected? u :a :c)
       (data/union-find/components u)
       (data/union-find/len u)])))

(println "lru" (let [c (data/lru-cache 2)]
  (do (data/lru-cache/put! c :a 1)
      (data/lru-cache/put! c :b 2)
      (data/lru-cache/get c :a)
      (data/lru-cache/put! c :c 3)
      [(data/lru-cache/keys c)
       (data/lru-cache/get c :b :miss)
       (data/lru-cache/peek c :a)
       (len c)
       (data/lru-cache/capacity c)
       (data/lru-cache/stats c)])))

(println "iter" (iter/into-array (data/deque 1 2 3)) (iter/into-array (data/stack 4 5 6)))

(println "fmt" (data/deque 1 2 3) (data/queue 4 5) (data/stack 6 7) (data/heap :max)
         (data/bitset 8) (data/ring-buffer 2) (data/union-find :a :b) (data/lru-cache 3))

(println "type-error" (data/deque/pop-front 42))
(println "bounds-error" (data/bitset/set! (data/bitset) -1))
(println "done")
