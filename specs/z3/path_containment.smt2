; Path-containment model for SecurityPolicy.path (Sources/PristineCore/SafeMode.swift).
;
; The implementation is:
;
;   for root in roots {
;       if root == "/" { return path.hasPrefix("/") }
;       if path == root { return true }
;       if path.hasPrefix(root) &&
;          path.dropFirst(root.count).first == "/" { return true }
;   }
;   return false
;
; This model abstracts a path as a sequence of characters (Seq Int) and proves
; the single-root branch equivalent to
;
;   path == root  OR  path starts with root + "/"
;
; for arbitrary sequences. It also checks the sibling case ("/a" must not
; accept "/a2") and the positive case ("/a" accepts "/a/b"). Character-set
; equivalence is the abstraction boundary: the proof is over sequences, not
; Swift's Character/UTF-8 view, and it does not model realpath, symlinks, or
; the filesystem. Those are covered by N8's openat/TOCTOU work.
;
; Expected: unsat, unsat, unsat, unsat.

(set-logic QF_SLIA)

(define-fun slash () (Seq Int) (seq.unit 47))

(define-fun impl ((p (Seq Int)) (r (Seq Int))) Bool
  (ite (= r slash)
       (seq.prefixof slash p)
       (or (= p r)
           (and (seq.prefixof r p)
                (< (seq.len r) (seq.len p))
                (= (seq.nth p (seq.len r)) 47)))))

(define-fun spec ((p (Seq Int)) (r (Seq Int))) Bool
  (ite (= r slash)
       (seq.prefixof slash p)
       (or (= p r)
           (seq.prefixof (seq.++ r slash) p))))

; 1. Implementation and specification agree for every pair of sequences.
(declare-const root1 (Seq Int))
(declare-const path1 (Seq Int))
(assert (not (= (impl path1 root1) (spec path1 root1))))
(check-sat)
(reset-assertions)

; 2. Root "/a" must not accept the sibling "/a2".
(declare-const a (Seq Int))
(assert (= a (seq.++ slash (seq.unit 97))))
(assert (impl (seq.++ a (seq.unit 50)) a))
(check-sat)
(reset-assertions)

; 3. Root "/a" accepts the descendant "/a/b".
(declare-const a2 (Seq Int))
(assert (= a2 (seq.++ slash (seq.unit 97))))
(assert (not (impl (seq.++ a2 (seq.++ slash (seq.unit 98))) a2)))
(check-sat)
(reset-assertions)

; 4. Root "/" accepts any path beginning with "/" (here "/x").
(assert (not (impl (seq.++ slash (seq.unit 120)) slash)))
(check-sat)

; Boundary, not a proof obligation: because the implementation is a string
; prefix check, it also accepts "/a/../b" for root "/a". Canonicalization
; (realpath) is what makes that unreachable; the model records the dependency
; instead of pretending the string check resolves "..".
; (assert (impl (seq.++ slash (seq.unit 97) (seq.++ slash (seq.unit 46)
;                 (seq.++ slash (seq.unit 46) (seq.++ slash (seq.unit 98)))))
;               (seq.++ slash (seq.unit 97))))
; (check-sat)   ; expected sat
