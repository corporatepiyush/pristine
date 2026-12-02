;; L7: quasiquote, unquote, splice and thread-last
(println "qq" `(1 2 ~(+ 2 3) ~@[7 8] 9))
(println "qq-list" `(a b ~(str "c" "d")))
(println "qq-nested" `(x ~`(y ~(+ 1 2))))
(def inc (fn [x] (+ x 1)))
(def dbl (fn [x] (* x 2)))
(println "thread" (~> 5 (inc) (dbl)) (~> 5 inc dbl))
(println "quote" '(a b) (quote (1 2)))
(println "done")
