;; L12: math, string, and array stdlib extras
(println "math" (math/abs -5) (math/sqrt 9.0) (math/min 3 1 2) (math/max 3 1 2))
(println "str" (str/join (str/split "a,b,c" ",") "-") (str/upper "hi") (str/trim "  x "))
(println "str2" (str/replace "a-b-a" "a" "x") (str/index-of "abcdef" "cd"))
(println "array" (array/sort (array 3 1 2)) (array/reverse (array 1 2 3)) (array/concat (array 1) (array 2 3)))
(println "arr2" (array/contains? (array 1 2) 2) (array/index-of (array 1 2) 2) (array/distinct (array 1 1 2 3 2)))
(println "strp" (str/starts-with? "abc" "ab") (str/ends-with? "abc" "bc") (str/contains? "abc" "b"))
(println "done")
