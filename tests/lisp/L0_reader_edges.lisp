;; L0: nested forms, separators, dispatch literals, multiline strings
(println "nested" '((1 2) (3 (4 5))))
(println "commas" [1, 2, 3] (len [1,2,3]))
(println "multiline" (str "a"
                          "b"))
(println "dispatch" (len #u8[1 2 3]) (len #i64[1 2 3]) (len #f64[1.0 2.0]))
(println "graph-lit" (len (query #graph{:a [[:b 1u64]] :b []} :bfs :a)))
(println "empty-forms" () [] {})
(println "nested-quote" ''x '(quote y))
(println "deep" (+ 1 (+ 2 (+ 3 (+ 4 (+ 5 6))))))
(println "dashes" (- 5 3) '-> 'foo->bar)
(println "done")
