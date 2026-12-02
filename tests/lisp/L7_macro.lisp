;; L7: def-syntax hygienic explicit-renaming macros
(def-syntax twice (fn [form rename compare] `(+ ~(get form 1) ~(get form 1))))
(println "twice" (twice 7) (twice (+ 1 2)))
(def-syntax my-unless (fn [form rename compare]
  `(~(rename 'if) ~(get form 1) nil ~(get form 2))))
(println "my-unless" (my-unless false :no) (my-unless true :no))
(def-syntax hygienic-same (fn [form rename compare]
  (if (compare (rename 'x) 'x) :same :diff)))
(def-syntax hygienic-diff (fn [form rename compare]
  (if (compare (rename 'x) 'y) :same :diff)))
(println "hygiene" (hygienic-same) (hygienic-diff))
(def-syntax kw-of (fn [form rename compare] (get form 1)))
(println "ident" (kw-of :payload) (kw-of 42))
(println "done")
