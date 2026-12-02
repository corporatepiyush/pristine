# Data-oriented design (DOD) crawler for the PRISTINE Swift sources.
#
# The scanner is deliberately conservative: it points a reviewer at code where
# the Swift compiler cannot prove a cache/alloc/ARC win. It is not a compiler
# and every finding is a prompt, not a proof.
#
# Usage:
#   gawk -f tools/scan/lib.gawk -f tools/scan/dod_scan.gawk -- $(find Sources -name '*.swift')
#   gawk -v selftest=1 -f tools/scan/lib.gawk -f tools/scan/dod_scan.gawk
#
# Output: Markdown findings section, per-pattern summary table, and a ranked
# "top opportunities" list. Exit status is 0 unless the self-test is missing an
# expected rule id.
#
# PATTERN_DOC (the authoritative pattern catalog)
# ---------------------------------------------------------------------------
# DOD01 AoS vs SoA                  arrays of multi-field records traversed by field subset
# DOD02 pointer chasing             next/left/right/children/recursive node traversal
# DOD03 per-iteration allocation    Array/String/Data/Set/class init inside loops
# DOD04 ARC traffic in loops        class refs, self captures, weak/unowned, COW writes
# DOD05 dict/set hashing in loops   subscripts/contains on Dictionary/Set/intern table
# DOD06 string/UTF-8 churn          interpolation, concat, utf8, unicodeScalars in loops
# DOD07 boxing/existentials         Any/AnyObject/as?/as!/protocol arrays in loops
# DOD08 enum/optional layout        indirect enums, payload-heavy enums, nested optionals
# DOD09 COW copy triggers           shared array/dict mutation, append w/o reserve, removeFirst
# DOD10 fixed-size dynamic arrays   small [UInt8]/[Val] buffers that never grow
# DOD11 bounds-check opportunities  indexed loops with repeated array[i]
# DOD12 struct copies               large structs passed/returned/constructed repeatedly
# DOD13 class-for-data              final data-only class that could be a struct
# DOD14 closure dispatch in loops   map/filter/reduce/forEach in interpreter hot paths
# DOD15 sort comparator allocation  sorted {}/sort {} per call
# DOD16 repeated count/isEmpty      loop conditions recomputing count/isEmpty, lazy chains
# DOD17 pooling/arena               repeated node/object allocation in loops
# DOD18 cache-unfriendly indirection [Class]/[AnyObject]/nested arrays
# DOD19 branchy dispatch            large switch/if chains over opcode/type
# DOD20 SIMD/vectorization          independent arithmetic/index loops
# DOD21 bulk memcpy/Data bridging   Data(bytes:), Array(data), per-element withUnsafeBytes
# DOD22 key interning/hashing       intern()/symName() inside loops or formatting
# DOD23 cache-line/field order      padding from field order, >64-byte hot records
# DOD24 atomic/shared contention    locks/atomics/@unchecked Sendable around hot data
# DOD25 allocation-free reader      reader/compiler loops allocating per token/char
# DODB1 reserveCapacity missing     append growth in a loop without reserveCapacity
# DODB2 removeFirst O(n)            removeFirst shifts every element
# DODB3 insert(at: 0)                insert-at-zero shifts every element
# DODB4 array contains in loop      linear contains on [T] inside a loop
# DODB5 map+filter chain            intermediate arrays from fused higher-order calls
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Pattern documentation table. PD_* is the single source of truth for names,
# base severity, what to look for, and the concrete Swift suggestion.
# ---------------------------------------------------------------------------
function add_pattern(id, name, sev, what, fix) {
    PD_N++
    PD_ID[PD_N] = id
    PD_NAME[id] = name
    PD_SEV[id] = sev
    PD_WHAT[id] = what
    PD_FIX[id] = fix
}

function init_patterns() {
    add_pattern("DOD01", "AoS vs SoA", "medium",
        "arrays of structs/classes where hot loops use only a subset of fields",
        "split hot fields into parallel arrays (SoA) or pack them into a fixed-layout record; keep cold fields in a side table")
    add_pattern("DOD02", "pointer chasing", "medium",
        "linked-list/tree/class-graph traversal (next, left, right, children, recursive node classes)",
        "store nodes in a contiguous [Node] arena and link by Int32 index; iterate the arena instead of following pointers")
    add_pattern("DOD03", "per-iteration heap allocation", "high",
        "Array(...), String(...), Data(...), Set(...), [T](repeating:), or class init inside for/while/closure iteration",
        "hoist scratch buffers, reuse with removeAll(keepingCapacity: true), reserveCapacity once before the loop")
    add_pattern("DOD04", "ARC traffic in loops", "medium",
        "class references, closures capturing self, weak/unowned access, COW writes inside loops",
        "capture self once outside, copy class refs to locals, avoid per-iteration COW mutation, use withExtendedLifetime")
    add_pattern("DOD05", "dictionary/set hashing in hot loops", "high",
        "subscript or contains on [K: V]/Set/intern-table with string keys inside loops",
        "key by integer/symbol id into an array; cache the last lookup; use open addressing or a small linear map")
    add_pattern("DOD06", "string/UTF-8 churn", "medium",
        "interpolation, concatenation, .utf8, unicodeScalars, String(decoding:) inside loops",
        "write bytes into [UInt8] with reserveCapacity, use withUTF8, defer formatting to the output boundary")
    add_pattern("DOD07", "boxing/existentials", "medium",
        "Any/AnyObject, as?/as!, protocol-typed arrays inside loops",
        "use a concrete generic or a tagged enum payload; keep a type tag beside a raw pointer instead of repeated as?")
    add_pattern("DOD08", "enum/optional layout", "low",
        "indirect enums, payload-heavy enums, nested Optional",
        "box only cold cases, move large payloads to a side table, avoid nested optionals; assert MemoryLayout")
    add_pattern("DOD09", "COW copy triggers", "medium",
        "mutating shared Array/Dictionary in loops, append without reserve, removeFirst",
        "reserveCapacity before growth; mutate a uniquely-owned local and assign once; use an index head instead of removeFirst")
    add_pattern("DOD10", "fixed-size data in dynamic arrays", "low",
        "small [UInt8]/[Val] buffers that never grow",
        "use InlineArray/tuple/SIMD/withUnsafeTemporaryAllocation for fixed sizes")
    add_pattern("DOD11", "bounds-check opportunities", "medium",
        "indexed loops with repeated array[i]",
        "hoist withUnsafeBufferPointer outside the loop or use Span/withContiguousStorageIfAvailable; keep one bounds check")
    add_pattern("DOD12", "struct copies", "low",
        "large structs (>=4 words) constructed/passed/returned repeatedly",
        "pass inout, store in a contiguous buffer, split hot/cold fields; measure MemoryLayout<T>.size")
    add_pattern("DOD13", "class-for-data", "low",
        "final class with only stored value fields and no methods/lifecycle",
        "make it a struct unless identity/ARC sharing is required; classes add allocation and retain traffic")
    add_pattern("DOD14", "closure/dynamic dispatch in loops", "high",
        "map/filter/reduce/forEach/contains(where:) in interpreter hot paths",
        "replace with an explicit for over a buffer and reserveCapacity; closures inhibit specialization")
    add_pattern("DOD15", "sorting/comparison closure allocation", "low",
        "sorted {}/sort {}/sort(by:) comparator closures per call",
        "sort integer keys (radix/counting) or hoist a static comparator; avoid re-sorting stable data")
    add_pattern("DOD16", "repeated count/isEmpty/indices/lazy", "low",
        "loop conditions recomputing .count/.isEmpty or .lazy chains",
        "hoist the count into a local, iterate indices once, materialize lazy chains used more than once")
    add_pattern("DOD17", "memory pooling/arena", "medium",
        "repeated allocation of the same node/object class inside loops",
        "freelist/slab per form, reuse nodes, or index a contiguous arena; reset between top-level forms")
    add_pattern("DOD18", "cache-unfriendly indirection", "medium",
        "[Class], [AnyObject], nested arrays, pointer-heavy containers",
        "flatten to [Struct]/SoA, use ContiguousArray for value types, replace nested arrays with offset+flat buffer")
    add_pattern("DOD19", "branchy dispatch", "medium",
        "large switch/if chains over opcode/type",
        "table-driven dispatch, jump table, or a state machine; keep generated registration tables out")
    add_pattern("DOD20", "SIMD/vectorization", "low",
        "independent arithmetic/index loops",
        "use SIMD4/8, vDSP/Accelerate, or manual unrolling; verify aliasing and stride")
    add_pattern("DOD21", "bulk memcpy/Data bridging", "medium",
        "Data(bytes:), Array(data), withUnsafeBytes per element",
        "copy once with memcpy/copyMemory, bridge Data once at the boundary, avoid per-element conversions")
    add_pattern("DOD22", "key interning/hashing", "high",
        "intern(...)/symName(...) inside loops or formatting",
        "cache the UInt32 symbol id, compare ids, resolve names only for diagnostics")
    add_pattern("DOD23", "cache-line/field order", "low",
        "struct field order causing padding or >64-byte hot records",
        "order fields largest-alignment first, split hot/cold, assert with MemoryLayout")
    add_pattern("DOD24", "atomic/shared-state contention", "medium",
        "locks/atomics/@unchecked Sendable around hot data",
        "single-owner per task, batch updates, or thread-local arenas; keep locks off the interpreter loop")
    add_pattern("DOD25", "allocation-free parsing/reader", "high",
        "reader/compiler loops allocating Array/String per token or character",
        "operate on [UInt8]/UnsafeBufferPointer slices, reuse token buffers, avoid String per char")
    add_pattern("DODB1", "reserveCapacity missing", "low",
        "append grows an array in a loop without reserveCapacity",
        "reserve the known bound before the loop")
    add_pattern("DODB2", "removeFirst O(n)", "medium",
        "removeFirst() shifts the whole buffer",
        "advance an index head or use a deque/ring buffer")
    add_pattern("DODB3", "insert(at: 0)", "medium",
        "insert(_, at: 0) shifts every element",
        "append and reverse, use a deque, or build back-to-front")
    add_pattern("DODB4", "array contains in loop", "low",
        "linear contains on an Array inside a loop",
        "use a Set/bitset or sort + binary search")
    add_pattern("DODB5", "map+filter chain", "low",
        "chained map/filter materializes intermediate arrays",
        "fuse into one loop with reserveCapacity")
}

# ---------------------------------------------------------------------------
# Small helpers.
# ---------------------------------------------------------------------------
function sev_weight(s) {
    if (s == "high") return 40
    if (s == "medium") return 25
    if (s == "low") return 10
    return 3
}

function is_hot(fn) {
    if (fn == "exec" || fn == "iterStep" || fn == "iterStepStackless") return 1
    if (fn == "readForm" || fn == "readString" || fn == "readAtom" ||
        fn == "readNumber" || fn == "skipWhitespace" || fn == "parse") return 1
    if (fn == "compileExpr" || fn == "compileFunction" || fn == "compile" ||
        fn == "compileExprList" || fn == "evalSource" || fn == "eval") return 1
    if (fn == "formatVal" || fn == "invokeCFfi" || fn == "intern" ||
        fn == "symName" || fn == "valCompare" || fn == "hash") return 1
    if (fn ~ /^(vmArith|valAdd|valSub|valMul|valDiv|valCompare)/) return 1
    return 0
}

function is_cold(fn) {
    return fn == "deinit" || fn ~ /^register/ || fn ~ /^install/ ||
           fn ~ /^(make|build).*Fixture/ || fn ~ /TestCase/
}

function bump_sev(s) {
    if (s == "high") return "medium"
    if (s == "medium") return "low"
    return "info"
}

# Fast brace delta. lib.gawk's count_char is a per-character loop; at ~13k
# lines the scanner called it twice per line and spent most of its budget
# there. gsub's C-level scan is materially faster in gawk.
function brace_delta(s,    t) {
    t = s
    return gsub(/\{/, "", t) - gsub(/\}/, "", t)
}

# True when receiver.prop is a stored Array/Dictionary/Set. Uses the local
# variable's declared type when available (so `task.frames` on VMTask is not a
# COW candidate), and falls back to the global property-name table only for
# `self` or an unknown receiver.
function is_coll_prop(recv, prop,    t, idx, ft) {
    if (recv != "self" && (recv in DECL_TYPE)) {
        t = DECL_TYPE[recv]
        gsub(/[?!]$/, "", t)
        if (t in TYPE_KIND) {
            idx = TYPE_FIELD_INDEX[t SUBSEP prop]
            if (idx != "") {
                ft = TYPE_FIELD_TYPE[t SUBSEP idx]
                return (ft ~ /^\[/ || ft ~ /^(Set|Dictionary|ContiguousArray)</)
            }
            return 0
        }
    }
    return (prop in PROP_COLL)
}

function trunc(s, n) {
    s = trim(s)
    if (length(s) > n) s = substr(s, 1, n - 3) "..."
    return s
}

# ---------------------------------------------------------------------------
# Brace/string/comment masking. lib.gawk's strip_code intentionally does not
# carry block-comment state across lines; Swift sources here contain multi-line
# banner comments, so the DOD scanner needs a stateful mask to keep brace depth
# and function tracking honest. String contents (including interpolation) are
# replaced with "" for structural analysis; raw lines are still used for
# string-churn evidence.
# ---------------------------------------------------------------------------
function mask_line(s,    out, i, n, c, t) {
    # Fast path: no block comment, no multiline string delimiter. Strip string
    # bodies with a regex, then the line comment. The slow character loop is
    # reserved for stateful block comments and """ literals.
    if (!BLOCK && !MLSTR && s !~ /\/\*|"""|"/) {
        t = s
        sub(/\/\/.*$/, "", t)
        return t
    }
    out = ""
    i = 1
    n = length(s)
    while (i <= n) {
        if (MLSTR) {
            if (substr(s, i, 3) == "\"\"\"") { MLSTR = 0; i += 3 } else i++
            continue
        }
        if (BLOCK) {
            if (substr(s, i, 2) == "*/") { BLOCK = 0; i += 2 } else i++
            continue
        }
        c = substr(s, i, 1)
        if (c == "/" && substr(s, i, 2) == "//") break
        if (c == "/" && substr(s, i, 2) == "/*") { BLOCK = 1; i += 2; continue }
        if (c == "\"") {
            if (substr(s, i, 3) == "\"\"\"") { MLSTR = 1; i += 3; continue }
            i++
            while (i <= n) {
                c = substr(s, i, 1)
                if (c == "\\") { i += 2; continue }
                if (c == "\"") { i++; break }
                i++
            }
            out = out "\"\""
            continue
        }
        if (c == "\\" && substr(s, i, 2) == "\\\"") { out = out c; i += 2; continue }
        out = out c
        i++
    }
    return out
}

function mask_all(n,    i, raw) {
    BLOCK = 0
    MLSTR = 0
    for (i = 1; i <= n; i++) {
        raw = RAW[i]
        CODE[i] = mask_line(raw)
        DELTA[i] = brace_delta(CODE[i])
        if (trim(CODE[i]) == "" && raw ~ /^[ \t]*(\/\/|\/\*|\*)/)
            INCOMMENT[i] = 1
        else
            INCOMMENT[i] = 0
    }
}

# Swift function name on this line, or "". Deliberately does not use
# lib.gawk's def_name because that helper treats any "init(" call as a
# definition and would attribute the rest of a caller body to a fake init.
function swift_def_name(code,    m) {
    if (match(code, /(^|[ \t])func[ \t]+([A-Za-z_][A-Za-z0-9_]*)/, m))
        return m[2]
    if (match(code, /(^|[ \t])init[ \t]*\(/, m)) return "init"
    if (match(code, /(^|[ \t])deinit[ \t]*\{/, m)) return "deinit"
    return ""
}

# ---------------------------------------------------------------------------
# Type/struct analysis prepass.
# ---------------------------------------------------------------------------
function type_bytes(t,    x) {
    x = trim(t)
    gsub(/[ \t]+$/, "", x)
    gsub(/\?$|!$/, "", x)
    if (x ~ /^Bool$/ || x ~ /^(UInt8|Int8|CChar)$/) return 1
    if (x ~ /^(UInt16|Int16)$/) return 2
    if (x ~ /^(UInt32|Int32|Float)$/) return 4
    if (x ~ /^(UInt64|Int64|UInt|Int|Double|off_t|time_t|OpaquePointer)$/) return 8
    if (x ~ /^Val$/) return 24
    if (x ~ /^String$/) return 16
    if (x ~ /^\[/) return 8
    if (x ~ /^(Set|Dictionary|Array|ContiguousArray)</) return 8
    if (x ~ /^Unsafe|^RawPointer|^AnyObject|^Any$/) return 8
    if (x ~ /->/) return 16
    if (x in TYPE_KIND) {
        if (TYPE_KIND[x] == "struct") {
            if (x in TYPE_WORDS) return TYPE_WORDS[x] * 8
            return 8
        }
        if (TYPE_KIND[x] == "enum") {
            if (x in TYPE_PAYLOAD_CASES && TYPE_PAYLOAD_CASES[x] > 0) return 8
            return 1
        }
        return 8
    }
    if (x ~ /^[A-Z][A-Za-z0-9_]*$/) return 8
    return 8
}

function type_align(t,    b, x) {
    b = type_bytes(t)
    x = trim(t)
    if (x ~ /^(Bool|UInt8|Int8|CChar)$/) return 1
    if (x ~ /^(UInt16|Int16)$/) return 2
    if (x ~ /^(UInt32|Int32|Float)$/) return 4
    if (b >= 8) return 8
    return b
}

function type_words(t,    b) {
    b = type_bytes(t)
    if (b <= 8) return 1
    if (b <= 16) return 2
    if (b <= 24) return 3
    return int((b + 7) / 8)
}

function finalize_type(t,    n, f, ft, words, off, maxal, al, sz, gap, pad, total, kind, nm) {
    nm = TS_NAME[t]
    kind = TS_KIND[t]
    n = TS_FIELDS[t]
    words = 0
    off = 0
    maxal = 1
    pad = 0
    TYPE_KIND[nm] = kind
    if (!(nm in TYPE_LINE)) TYPE_LINE[nm] = TS_LINE[t]
    if (!(nm in TYPE_FILE)) TYPE_FILE[nm] = fname
    TYPE_FIELD_N[nm] = n
    TYPE_METHODS[nm] = TS_METHODS[t]
    TYPE_FINAL[nm] = TS_FINAL[t]
    TYPE_INHERIT[nm] = TS_INHERIT[t]
    TYPE_PAYLOAD_CASES[nm] = TS_PAYLOAD_CASES[t]
    TYPE_INDIRECT[nm] = TS_INDIRECT[t]
    TYPE_CHAINY[nm] = TS_CHAINY[t]

    for (f = 1; f <= n; f++) {
        ft = TS_FTYPE[t SUBSEP f]
        if (ft == "") continue
        TYPE_FIELD_NAME[nm SUBSEP f] = TS_FNAME[t SUBSEP f]
        TYPE_FIELD_TYPE[nm SUBSEP f] = ft
        TYPE_FIELD_INDEX[nm SUBSEP TS_FNAME[t SUBSEP f]] = f
        PROP_NAME[TS_FNAME[t SUBSEP f]] = 1
        if (ft ~ /^\[/ || ft ~ /^(Set|Dictionary|ContiguousArray)</)
            PROP_COLL[TS_FNAME[t SUBSEP f]] = 1
        words += type_words(ft)
        sz = type_bytes(ft)
        al = type_align(ft)
        off = int((off + al - 1) / al) * al
        if (al > maxal) maxal = al
        off += sz
    }
    if (maxal < 1) maxal = 1
    total = int((off + maxal - 1) / maxal) * maxal
    if (total > 0) TYPE_WORDS[nm] = int((total + 7) / 8)

    # DOD12: large value type. Declaration-only findings are info/low because
    # call sites are checked separately by the line scanner.
    if (kind == "struct" && n >= 4 && TYPE_WORDS[nm] >= 4) {
        emit("info", "DOD12", TS_LINE[t],
            sprintf("%s is ~%d bytes (%d words, %d stored fields); audit pass-by-value, returns, and array storage",
                nm, total, TYPE_WORDS[nm], n),
            TS_NAME[t] " struct", 0)
    }

    # DOD23: padding/field order. Recompute with gaps so the message is concrete.
    off = 0; maxal = 1; pad = 0; gap = 0
    for (f = 1; f <= n; f++) {
        ft = TS_FTYPE[t SUBSEP f]
        if (ft == "") continue
        sz = type_bytes(ft); al = type_align(ft)
        gap = int((off + al - 1) / al) * al - off
        if (gap > 0) pad += gap
        off = int((off + al - 1) / al) * al + sz
        if (al > maxal) maxal = al
    }
    total = int((off + maxal - 1) / maxal) * maxal
    if (kind == "struct" && pad >= 4) {
        emit("low", "DOD23", TS_LINE[t],
            sprintf("%s has ~%d bytes of alignment padding across %d fields; order 8-byte fields first (largest-alignment-first) and assert MemoryLayout<%s>.size == %d",
                nm, pad, n, nm, total), nm " layout", 0)
    } else if (kind == "class" && pad >= 8) {
        emit("info", "DOD23", TS_LINE[t],
            sprintf("%s has ~%d bytes of alignment padding across %d fields; class layout is ABI-sensitive, so review hot-field grouping before reordering",
                nm, pad, n), nm " layout", 0)
    } else if (total >= 64) {
        emit("info", "DOD23", TS_LINE[t],
            sprintf("%s is ~%d bytes and crosses a cache line; split hot/cold fields or index parallel arrays",
                nm, total), nm " layout", 0)
    }

    # DOD08: enum layout.
    if (kind == "enum") {
        if (TS_INDIRECT[t])
            emit("medium", "DOD08", TS_LINE[t],
                nm " is an indirect enum; every recursive case is a heap box. Consider an index-linked arena or a class node with explicit pooling",
                "indirect enum " nm, 0)
        else if (TS_PAYLOAD_CASES[t] >= 6)
            emit("low", "DOD08", TS_LINE[t],
                sprintf("%s has %d payload cases; check stride/size and consider a tag + side payload table for cold cases",
                    nm, TS_PAYLOAD_CASES[t]), nm " enum", 0)
    }

    # DOD13: final data-only class. Only unambiguous candidates: no methods,
    # no deinit, no inheritance, no weak/class/closure/array/dictionary fields,
    # and a name that is not a Lisp heap-object wrapper. Classes whose identity
    # is used through AnyObject are intentionally excluded.
    if (kind == "class" && TS_FINAL[t] && TS_METHODS[t] == 0 && TS_DEINIT[t] == 0 &&
        n >= 2 && !TS_WEAK[t] && TS_INHERIT[t] !~ /[A-Za-z]/ &&
        nm !~ /(Obj|Box|Node|Entry|Item|Task|Frame|Container|Session|State|Desc|Policy|Reader|Cache|Stack|Store|Key)$/ &&
        !TS_HASREF[t]) {
        emit("low", "DOD13", TS_LINE[t],
            sprintf("final class %s has %d plain stored value field(s) and no methods/deinit; a struct removes allocation + ARC unless identity is required",
                nm, n), "final class " nm, 0)
    }

    # DOD02: recursive node class. Report the declaration once; traversal call
    # sites are handled by the line scanner.
    if (TS_CHAINY[t] && (kind == "class" || kind == "struct")) {
        emit("info", "DOD02", TS_LINE[t],
            nm " contains a self-referential child pointer; traversal is pointer-chasing. Consider [Node] + Int32 links",
            "recursive " kind " " nm, 0)
    }
}

function analyze_types(n,    i, code, m, im, fm, d, t, bodyD, kind, name, fname2, ftype) {
    d = 0
    tsN = 0
    for (i = 1; i <= n; i++) {
        code = CODE[i]
        if (match(code, /(^|[ \t])(final[ \t]+)?(struct|class|enum|actor)[ \t]+([A-Za-z_][A-Za-z0-9_]*)/, m)) {
            kind = m[3]; name = m[4]
            tsN++
            TS_NAME[tsN] = name
            TS_KIND[tsN] = kind
            TS_DEPTH[tsN] = d
            TS_LINE[tsN] = i
            TS_FINAL[tsN] = (m[2] != "")
            TS_FIELDS[tsN] = 0
            TS_METHODS[tsN] = 0
            TS_DEINIT[tsN] = 0
            TS_INIT[tsN] = 0
            TS_WEAK[tsN] = 0
            TS_CHAINY[tsN] = 0
            TS_HASREF[tsN] = 0
            TS_PAYLOAD_CASES[tsN] = 0
            TS_INDIRECT[tsN] = (kind == "enum" && code ~ /(^|[ \t])indirect[ \t]+enum/)
            TS_INHERIT[tsN] = ""
            if (match(code, /:[ \t]*([A-Za-z_][A-Za-z0-9_,. \t]*)/, im))
                TS_INHERIT[tsN] = trim(im[1])
        }

        if (tsN > 0) {
            t = tsN
            bodyD = TS_DEPTH[t] + 1
            if (d == bodyD) {
                if (code ~ /(^|[ \t])func[ \t]+/) TS_METHODS[t]++
                if (code ~ /(^|[ \t])subscript[ \t]*[<(]/) TS_METHODS[t]++
                if (code ~ /(^|[ \t])deinit[ \t]*\{/) TS_DEINIT[t] = 1
                if (code ~ /(^|[ \t])init[ \t]*\(/) TS_INIT[t] = 1
                if (code ~ /(^|[ \t])(weak|unowned)[ \t]+(var|let)[ \t]/) TS_WEAK[t] = 1
                if (code ~ /(^|[ \t])case[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\(/)
                    TS_PAYLOAD_CASES[t]++

                if (code !~ /(^|[ \t])static[ \t]+/ &&
                    match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*([^={]+)/, fm)) {
                    fname2 = fm[3]
                    ftype = trim(fm[4])
                    if (code !~ /\{/) {
                        TS_FIELDS[t]++
                        TS_FTYPE[t SUBSEP TS_FIELDS[t]] = ftype
                        TS_FNAME[t SUBSEP TS_FIELDS[t]] = fname2
                        if (ftype ~ ("(^|[^A-Za-z0-9_])" TS_NAME[t] "([^A-Za-z0-9_]|$)") ||
                            ftype ~ /(^|[^A-Za-z0-9_])(Self|Node|next|prev|left|right|parent|children)([^A-Za-z0-9_]|$)/)
                            TS_CHAINY[t] = 1
                        if (ftype ~ /^\[/ || ftype ~ /^(Set|Dictionary|ContiguousArray)</ ||
                            ftype ~ /(^|[^A-Za-z0-9_])(Val|AnyObject|Any)([^A-Za-z0-9_]|$)/ ||
                            ftype ~ /->/ ||
                            (ftype in TYPE_KIND && TYPE_KIND[ftype] == "class"))
                            TS_HASREF[t] = 1
                    }
                }
                # Stored property without an explicit type suffix.
                if (code !~ /(^|[ \t])static[ \t]+/ &&
                    match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=/, fm)) {
                    if (code !~ /\{/ && fm[3] !~ /^(self|super)$/) {
                        # only count when the RHS is not a computed expression
                        if (code !~ /\.(count|first|last|isEmpty|indices)[ \t]*$/) {
                            TS_FIELDS[t]++
                            TS_FTYPE[t SUBSEP TS_FIELDS[t]] = "Int"
                            TS_FNAME[t SUBSEP TS_FIELDS[t]] = fm[3]
                        }
                    }
                }
            }
        }

        d += DELTA[i]
        if (d < 0) d = 0
        while (tsN > 0 && d <= TS_DEPTH[tsN]) {
            finalize_type(tsN)
            tsN--
        }
    }
    while (tsN > 0) { finalize_type(tsN); tsN-- }
}

# ---------------------------------------------------------------------------
# Declaration collection: map local/property names to array element types,
# dictionary/set names, and array names. File-local to avoid cross-file name
# collisions; type metadata stays global.
# ---------------------------------------------------------------------------
function collect_decls(n,    i, code, m, im, name, elem, key, val, t) {
    delete DECL_ELEM
    delete DECL_TYPE
    delete DICT_NAME
    delete SET_NAME
    delete ARRAY_NAME
    delete NESTED_ARRAY_NAME

    for (i = 1; i <= n; i++) {
        code = CODE[i]
        # Plain value type for receiver-aware property checks.
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*([A-Za-z_][A-Za-z0-9_.]*)[ \t]*[?!]?([ \t]|=|$)/, m))
            DECL_TYPE[m[3]] = m[4]
        # Function parameter types (first line of a signature is enough for
        # receiver checks such as `task.frames`).
        if (code ~ /(^|[ \t])(func|init)[ \t]*\(/) {
            t = code
            while (match(t, /[,(_][ \t]*(_[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*([A-Z][A-Za-z0-9_.]*)/, m)) {
                DECL_TYPE[m[3]] = m[4]
                t = substr(t, RSTART + RLENGTH)
                if (RLENGTH == 0) break
            }
        }
        # Declarations only: `var/let name: [Elem]`. Do not match call
        # arguments such as `items: [AstNode(...)]`, which would poison the
        # dictionary/array maps with expression syntax.
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[([A-Za-z_][A-Za-z0-9_.]*)[ \t]*\]/, m)) {
            name = m[3]; elem = m[4]
            DECL_ELEM[name] = elem
            ARRAY_NAME[name] = 1
            if (elem in TYPE_KIND && TYPE_KIND[elem] == "class")
                emit_scoped("info", "DOD18", i,
                    sprintf("[%s] stores class references; each element is a pointer chase + ARC traffic. Prefer [Struct] or an index into a contiguous arena",
                        elem), "[ " elem " ]", "declarray:" elem)
        }
        # name: [K: V]
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[([^]:]+):[ \t]*([^]]+)\]/, m)) {
            DICT_NAME[m[3]] = 1
            DICT_KEY[m[3]] = trim(m[4])
            DICT_VAL[m[3]] = trim(m[5])
        }
        # name: Set<T> / Set(
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*Set[ \t]*</, m))
            SET_NAME[m[3]] = 1
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*Set[ \t]*</, m))
            SET_NAME[m[3]] = 1
        # name: [[T]]
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[[ \t]*\[([A-Za-z_][A-Za-z0-9_.]*)\]/, m)) {
            NESTED_ARRAY_NAME[m[3]] = 1
            emit("medium", "DOD18", i,
                "[[" m[4] "]] is a nested array: outer buffer holds pointers to inner buffers. Flatten to [T] + offsets or use ContiguousArray",
                "[[ " m[4] " ]]", 0)
        }
        # protocol-typed arrays
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[[ \t]*any[ \t]+([A-Za-z_][A-Za-z0-9_.]*)[ \t]*\]/, m))
            emit("low", "DOD07", i,
                "[" m[3] "] is an array of existentials; each element is boxed and dispatched dynamically. Use a concrete generic or tagged storage",
                "[any " m[4] "]", 0)
        # dictionary with Any values
        if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[[^]]*:[ \t]*Any[ \t]*\]/, m))
            emit_scoped("low", "DOD07", i,
                "[K: Any] boxes every value; use Val or a concrete enum payload with a type tag",
                "[K: Any]", "anydict")
    }
}

# ---------------------------------------------------------------------------
# Finding emission with scope dedupe. One finding per (file, rule, function);
# repeated evidence updates the first finding's message with a count. This
# keeps the report readable without losing the hot-scope signal.
# ---------------------------------------------------------------------------
function emit_scoped(sev, rid, line, msg, evidence, scope) {
    EMIT_SCOPE = scope
    emit(sev, rid, line, msg, evidence, 0)
    EMIT_SCOPE = ""
}

function emit(sev, rid, line, msg, evidence, scoreonly,    key, base, ev, added) {
    key = fname SUBSEP rid SUBSEP (EMIT_SCOPE != "" ? EMIT_SCOPE : (fn == "" ? ("@" line) : fn))
    if (key in SEEN) {
        SEEN_EXTRA[key]++
        base = SEEN_BASE[key]
        if (SEEN_IDX[key] > 0)
            F_MSG[SEEN_IDX[key]] = base " (+" SEEN_EXTRA[key] " more in " (EMIT_SCOPE != "" ? EMIT_SCOPE : (fn == "" ? "file" : fn)) ")"
        return
    }
    SEEN[key] = 1
    SEEN_EXTRA[key] = 0
    ev = trim(evidence)
    if (ev != "") {
        gsub(/`/, "", ev)
        ev = trunc(ev, 100)
        msg = msg ". Evidence: `" ev "`"
    }
    SEEN_BASE[key] = msg
    added = add_finding(sev, rid " " PD_NAME[rid], fname, line, msg, rid)
    if (added) {
        SEEN_IDX[key] = findings
        F_RID[findings] = rid
        F_SCORE[findings] = sev_weight(sev) * 10 + (is_hot(fn) ? 7 : 0) + (loopN > 0 ? 4 : 0)
        RULE_COUNT[rid]++
        RULE_SEV[rid SUBSEP sev]++
    } else {
        SEEN_IDX[key] = 0
    }
}

# ---------------------------------------------------------------------------
# Function / loop / switch scope tracking.
# ---------------------------------------------------------------------------
function open_function(name, d, line) {
    if (fn != "" && FN_OPENED[FNK]) {
        fnN++
        FNSTACK_NAME[fnN] = fn
        FNSTACK_DEPTH[fnN] = fnDepth
        FNSTACK_KEY[fnN] = FNK
    }
    fn = name
    fnDepth = d
    FN_START = line
    FNK = fname SUBSEP name SUBSEP line
    FN_OPENED[FNK] = 0
    FN_RESERVE[FNK] = 0
    FN_APPEND[FNK] = 0
    FN_APPEND_LINE[FNK] = 0
    FN_LOOP[FNK] = 0
    FN_ELSEIF[FNK] = 0
    FN_HAS_ALLOC[FNK] = 0
}

function finish_function(    n, sev, nm) {
    if (fn == "" || is_cold(fn)) return
    nm = fn
    if (FN_APPEND[FNK] >= 1 && !FN_RESERVE[FNK] && FN_LOOP[FNK]) {
        sev = is_hot(nm) ? "medium" : "low"
        emit(sev, "DODB1", FN_APPEND_LINE[FNK],
            sprintf("%s appends %d time(s) in a loop without reserveCapacity; growth copies the whole buffer", nm, FN_APPEND[FNK]),
            nm " append", 0)
    }
    if (FN_ELSEIF[FNK] >= 6) {
        sev = is_hot(nm) ? "low" : "info"
        emit(sev, "DOD19", FN_START,
            sprintf("%s has %d else-if arms; consider a switch/table or early returns", nm, FN_ELSEIF[FNK]),
            nm " else-if chain", 0)
    }
}

function close_functions_at_depth(    sev) {
    while (fn != "" && FN_OPENED[FNK] && depth <= fnDepth) {
        finish_function()
        if (fnN > 0) {
            fn = FNSTACK_NAME[fnN]
            fnDepth = FNSTACK_DEPTH[fnN]
            FNK = FNSTACK_KEY[fnN]
            fnN--
        } else {
            fn = ""
            fnDepth = 0
            FNK = ""
        }
    }
}

function open_loop(code, line, d,    k, m, v, a) {
    loopN++
    k = loopN
    LOOP_AT[k] = d
    LOOP_LINE[k] = line
    LOOP_FN[k] = fn
    LOOP_OPENED[k] = (index(code, "{") > 0)
    LOOP_DISPATCH[k] = (code ~ /(^|[ \t])while[ \t]+(true|1|budget[ \t]*>[ \t]*0)[ \t]*\{/ ||
                        code ~ /for[ \t]*\([ \t]*;[ \t]*;[ \t]*\)/) ? 1 : 0
    LOOP_VAR[k] = ""
    LOOP_ARR[k] = ""
    LOOP_TYPE[k] = ""
    LOOP_FIELDS[k] = 0
    LOOP_INDEXED[k] = 0
    LOOP_SUBS[k] = 0
    LOOP_COLD[k] = is_cold(fn)
    if (fn != "") FN_LOOP[FNK] = 1

    if (match(code, /(^|[ \t])for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+([A-Za-z_][A-Za-z0-9_.]*)/, m)) {
        v = m[2]; a = m[3]
        LOOP_VAR[k] = v
        sub(/^self\./, "", a)
        if (a ~ /^0\.\.</ || a ~ /^1\.\.</ || a ~ /^[0-9]+\.\.</) {
            LOOP_INDEXED[k] = 1
        } else {
            LOOP_ARR[k] = a
            if (a in DECL_ELEM) LOOP_TYPE[k] = DECL_ELEM[a]
        }
        if (code ~ /for[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in[ \t]+0[ \t]*\.\.</)
            LOOP_INDEXED[k] = 1
    }
    if (LOOP_VAR[k] == "" && match(code, /for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+0[ \t]*\.\.</, m)) {
        LOOP_VAR[k] = m[1]
        LOOP_INDEXED[k] = 1
    }
    if (LOOP_INDEXED[k] == 0 &&
        match(code, /for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+[0-9]+[ \t]*\.\.</, m)) {
        LOOP_VAR[k] = m[1]
        LOOP_INDEXED[k] = 1
    }
    if (match(code, /\.(forEach|map|filter|compactMap|flatMap)[ \t]*\{[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+in/, m))
        LOOP_VAR[k] = m[2]
    if (code ~ /\.indices[ \t]*\{/) LOOP_INDEXED[k] = 1
}

function update_loop_evidence(code,    k, t, m, fm2, fld, n) {
    for (k = 1; k <= loopN; k++) {
        if (LOOP_COLD[k]) continue
        if (LOOP_VAR[k] != "") {
            t = code
            while (match(t, "(^|[^A-Za-z0-9_])" LOOP_VAR[k] "\\.[A-Za-z_][A-Za-z0-9_]*", m)) {
                match(m[0], /\.[A-Za-z_][A-Za-z0-9_]*$/, fm2)
                if (fm2[0] != "") {
                    fld = substr(fm2[0], 2)
                    if (!((k SUBSEP fld) in LOOP_FIELD_SEEN)) {
                        LOOP_FIELD_SEEN[k SUBSEP fld] = 1
                        LOOP_FIELDS[k]++
                    }
                }
                t = substr(t, RSTART + RLENGTH)
                if (RLENGTH == 0) break
            }
        }
        if (LOOP_INDEXED[k] && LOOP_VAR[k] != "") {
            n = count_matches(code, "[A-Za-z_][A-Za-z0-9_]*[ \t]*\\[[ \t]*" LOOP_VAR[k] "[ \t]*\\]")
            LOOP_SUBS[k] += n
        }
    }
}

function finish_loop(k,    t, fc, sev, nm) {
    if (LOOP_COLD[k]) return
    nm = LOOP_FN[k]
    t = LOOP_TYPE[k]
    if (t != "" && TYPE_FIELD_N[t] >= 3 && LOOP_FIELDS[k] > 0 &&
        LOOP_FIELDS[k] <= int(TYPE_FIELD_N[t] / 2)) {
        sev = is_hot(nm) ? "high" : "medium"
        emit(sev, "DOD01", LOOP_LINE[k],
            sprintf("loop over [%s] touches %d of %d fields; consider SoA/parallel arrays for the hot subset",
                t, LOOP_FIELDS[k], TYPE_FIELD_N[t]),
            "for " LOOP_VAR[k] " in " LOOP_ARR[k], 0)
    }
    if (LOOP_INDEXED[k] && LOOP_SUBS[k] >= 2) {
        sev = is_hot(nm) ? "medium" : "low"
        emit(sev, "DOD11", LOOP_LINE[k],
            sprintf("indexed loop performs %d subscript bounds checks; hoist a buffer pointer/Span and keep one bounds check", LOOP_SUBS[k]),
            "for " LOOP_VAR[k] " in 0..<...", 0)
    }
}

function close_loops_at_depth() {
    while (loopN > 0 && LOOP_OPENED[loopN] && depth <= LOOP_AT[loopN]) {
        finish_loop(loopN)
        loopN--
    }
}

function open_switch(code, line, d,    k, j) {
    swN++
    k = swN
    SW_AT[k] = d
    SW_LINE[k] = line
    SW_FN[k] = fn
    SW_CASES[k] = 0
    SW_COLD[k] = is_cold(fn)
    SW_EXPR[k] = code
    SW_DISPATCH[k] = 0
    for (j = 1; j <= loopN; j++)
        if (LOOP_DISPATCH[j] && LOOP_AT[j] < d) SW_DISPATCH[k] = 1
}

function finish_switch(k,    sev, nm, cases) {
    if (SW_COLD[k]) return
    nm = SW_FN[k]
    cases = SW_CASES[k]
    if (cases < 16) return
    if (nm ~ /^(register|install|make.*Builtins)/ || SW_EXPR[k] ~ /register|builtinTable|Generated/)
        return
    sev = (cases >= 24 && is_hot(nm)) ? "medium" : "low"
    emit(sev, "DOD19", SW_LINE[k],
        sprintf("%d-case switch in %s; consider table/jump-table dispatch or a state machine (hot paths: keep opcode decode contiguous)",
            cases, (nm == "" ? "file scope" : nm)), SW_EXPR[k], 0)
}

function close_switches_at_depth() {
    while (swN > 0 && depth <= SW_AT[swN]) {
        finish_switch(swN)
        swN--
    }
}

# ---------------------------------------------------------------------------
# Precision helpers: distinguish semantic opcode results and one-shot dispatch
# arms from real per-iteration scratch allocation.
# ---------------------------------------------------------------------------
function is_semantic_alloc_fn(f) {
    return f == "exec" || f == "iterStep" || f == "iterStepStackless" ||
           f == "invokeCFfi" || f == "applyClosure" || f == "invokeClosure"
}

function semantic_alloc_class(code) {
    return code ~ /(ArrayObj|ClosureObj|IterObj|MapObj|SetObj)[ \t]*\(/
}

# A semantic allocation escapes when it is returned, stored into a VM register,
# wrapped in .obj/.closureVal, or appended to an outgoing collection. A local
# temporary is followed for a few lines so `let pair = ArrayObj(...)` followed
# by `return (0, .obj(pair))` counts as escaping.
function allocation_escapes(i, code, n,    m, v, j, t, pat) {
    if (code ~ /return[ \t].*(ArrayObj|ClosureObj|IterObj|MapObj|SetObj)[ \t]*\(/)
        return 1
    if (code ~ /r\[[^]]*\][ \t]*=[ \t].*(ArrayObj|ClosureObj|IterObj|MapObj|SetObj)[ \t]*\(/)
        return 1
    if (code ~ /\.(obj|closureVal)\([^)]*(ArrayObj|ClosureObj|IterObj|MapObj|SetObj)[ \t]*\(/)
        return 1
    if (code ~ /\.append[ \t]*\([^)]*(ArrayObj|ClosureObj|IterObj|MapObj|SetObj)[ \t]*\(/)
        return 1
    if (match(code, /(^|[ \t])(var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*/, m)) {
        v = m[3]
        pat = "(^|[^A-Za-z0-9_])" v "([^A-Za-z0-9_]|$)"
        for (j = i + 1; j <= i + 4 && j <= n; j++) {
            t = CODE[j]
            if (t ~ /return/ && t ~ pat) return 1
            if (t ~ ("\\.(obj|closureVal)\\([^)]*" v "([^)]|\\)|$)")) return 1
            if (t ~ ("\\.append\\([^)]*" v "([^)]|\\)|$)")) return 1
        }
    }
    return 0
}

# True when the current line is in a switch arm inside a `while true` /
# `for(;;)` dispatch loop. Such an arm runs for the matching opcode, not once
# per loop iteration; an allocation there is often the semantic opcode result.
function one_shot_dispatch_arm() {
    return (swN > 0 && SW_DISPATCH[swN] && loopN > 0 && LOOP_DISPATCH[loopN])
}

# Compile-time / per-top-level-form context: AST item loops in the compiler,
# and evalSource's top-level form loop. String(decoding:) there is built once
# per declaration/form, not once per runtime iteration.
function compile_time_context(    k) {
    if (fn == "evalSource" && loopN > 0 && LOOP_DISPATCH[loopN]) return 1
    for (k = loopN; k >= 1; k--) {
        if (LOOP_FN[k] ~ /^(compileExpr|compileFunction|compileBindingList|compileExprList|pass2Expand|expandQuasiquote)$/ &&
            (LOOP_ARR[k] ~ /\.items/ || LOOP_INDEXED[k]))
            return 1
    }
    return 0
}

function suppress_semantic_alloc(i, code,    n) {
    n = FILE_N
    if (one_shot_dispatch_arm() && semantic_alloc_class(code)) return 1
    if (is_semantic_alloc_fn(fn) && semantic_alloc_class(code) &&
        allocation_escapes(i, code, n)) return 1
    return 0
}

# Rules that can fire outside any loop, in a non-hot function. Keeping this
# list separate lets the scanner skip ~40 regexes on ordinary cold lines.
function detect_simple(i, raw, code,    sev, m, name) {
    if (code ~ /@unchecked[ \t]+Sendable/)
        emit("info", "DOD24", i,
            "@unchecked Sendable around a type: prove single-owner access or keep the shared state behind one lock/batch boundary",
            trim(code), 0)
    if (code ~ /Optional[ \t]*<[ \t]*Optional/ || code ~ /Optional[ \t]*<.*>[ \t]*\?/)
        emit("low", "DOD08", i,
            "nested Optional adds a second presence check and confusing layout; flatten to a single optional or a sentinel",
            trim(code), 0)
    if (match(code, /\[[A-Za-z0-9_<>?:, ]*\][ \t]*\(repeating:[^)]*count:[ \t]*([0-9]+)/, m)) {
        if (m[1] + 0 <= 64)
            emit("low", "DOD10", i,
                sprintf("%s-element fixed-size buffer in a dynamic array; use InlineArray/tuple/SIMD or withUnsafeTemporaryAllocation", m[1]),
                trim(code), 0)
    }
    if (code ~ /UnsafeMutablePointer<[^>]+>\.allocate[ \t]*\(capacity:[ \t]*[0-9]+\)/) {
        if (match(code, /capacity:[ \t]*([0-9]+)/, m) && m[1] + 0 <= 64)
            emit("low", "DOD10", i,
                "small heap allocation for a fixed-size scratch buffer; use withUnsafeTemporaryAllocation or a stored fixed buffer",
                trim(code), 0)
    }
    if (code ~ /\.sorted[ \t]*[({]/ || code ~ /\.sort[ \t]*[({]/ ||
        code ~ /\.sorted[ \t]*\(by:/ || code ~ /\.sort[ \t]*\(by:/)
        emit("low", "DOD15", i,
            "comparator closure per sort call; sort integer keys (radix/counting) or hoist a static comparator",
            trim(code), 0)
    if (code ~ /Data[ \t]*\(bytes:/ || (code ~ /Array[ \t]*\(/ && code ~ /[Dd]ata/))
        emit("low", "DOD21", i,
            "Data bridge copies the whole buffer; keep one Data view at the boundary or copy directly into the destination",
            trim(code), 0)
    if (fn ~ /^(readForm|readString|readAtom|readNumber|readToken|nextToken|parseNumberToken|skipWhitespace|lex|tokenize)$/ &&
        (code ~ /(^|[^A-Za-z0-9_])String[ \t]*\(/ ||
         code ~ /(^|[^A-Za-z0-9_])Array[ \t]*\(/ ||
         code ~ /\[[^]]*\][ \t]*\(repeating:/ ||
         code ~ /\.append[ \t]*\(/ ||
         code ~ /String[ \t]*\(decoding:/)) {
        emit("high", "DOD25", i,
            "reader/parser allocates String/Array per token or character; work on [UInt8]/UnsafeBufferPointer slices and reuse token buffers",
            trim(code), 0)
    }
    if (code ~ /\.removeFirst[ \t]*\(\)/)
        emit("low", "DODB2", i,
            "removeFirst() is O(n): it shifts the entire buffer. Advance an index head or use a deque",
            trim(code), 0)
    if (code ~ /\.insert[ \t]*\([^)]*at:[ \t]*0[ \t]*\)/)
        emit("medium", "DODB3", i,
            "insert(at: 0) shifts every element; append and reverse, use a deque, or build back-to-front",
            trim(code), 0)
    if (code ~ /\.map[ \t]*[({]/ && code ~ /\.filter[ \t]*[({]/)
        emit("low", "DODB5", i,
            "map+filter chain materializes an intermediate array; fuse into one loop with reserveCapacity",
            trim(code), 0)
}

function detect_line(i, raw, code,    hot, cold, sev, m, t, name, et, ev, subs) {
    cold = is_cold(fn)
    if (cold) return
    hot = is_hot(fn)
    # Compile-time AST/declaration loops and evalSource's top-level form loop
    # run once per form/declaration, not once per runtime iteration. Keep the
    # simple context-free checks but do not report per-iteration costs here.
    if (compile_time_context()) { detect_simple(i, raw, code); return }
    if (loopN == 0 && !hot) { detect_simple(i, raw, code); return }

    # DOD02 pointer chasing / linked traversal.
    if ((loopN > 0 || hot) &&
        (code ~ /(^|[^A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\.(next|prev|previous|left|right|parent|children|child)([^A-Za-z0-9_]|$)/ ||
         code ~ /(^|[^A-Za-z0-9_])(ai_next|nextNode|nextPtr)([^A-Za-z0-9_]|$)/)) {
        sev = hot ? "high" : "medium"
        emit(sev, "DOD02", i,
            "pointer-chasing traversal (next/left/right/children) prevents prefetching and adds one dereference + ARC per hop; use an index-linked arena",
            trim(code), 0)
    }

    # DOD03 per-iteration heap allocation.
    if (loopN > 0) {
        ev = ""
        if (code ~ /(^|[^A-Za-z0-9_])Array[ \t]*\(/ ||
            code ~ /\[[^]]*\][ \t]*\(repeating:/ ||
            code ~ /(^|[^A-Za-z0-9_])(String|Data|Set|Dictionary)[ \t]*\(/ ||
            code ~ /(^|[^A-Za-z0-9_])(Array|Set|Dictionary)<[^>]*>[ \t]*\(/)
            ev = trim(code)
        if (ev == "" && match(code, /(^|[^A-Za-z0-9_])([A-Z][A-Za-z0-9_]*)[ \t]*\(/, m)) {
            et = m[2]
            if (et in TYPE_KIND && TYPE_KIND[et] == "class")
                ev = trim(code)
        }
        if (ev != "") {
            if (code ~ /String[ \t]*\(decoding:/ &&
                (one_shot_dispatch_arm() || compile_time_context()))
                ev = ""
        }
        if (ev != "" && !suppress_semantic_alloc(i, code)) {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD03", i,
                "heap allocation/initialization inside a loop; hoist/reuse a scratch buffer or allocate once with reserveCapacity",
                ev, 0)
        }
    }

    # DOD04 ARC traffic in loops.
    if (loopN > 0 && !(one_shot_dispatch_arm() && is_semantic_alloc_fn(fn))) {
        ev = ""
        if (code ~ /\[[ \t]*(weak|unowned)[ \t]+self[ \t]*\]/ ||
            code ~ /(^|[ \t])(weak|unowned)[ \t]+(var|let)[ \t]/ ||
            code ~ /\{[^}]*self\./ ||
            code ~ /\.obj[ \t]*([),.\]}]|as[?!]|\()/ || code ~ /\.obj$/)
            ev = trim(code)
        if (ev != "") {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD04", i,
                "class reference / self / weak / unowned access in a loop adds ARC retain/release or weak-table traffic; capture once outside and copy to a local",
                ev, 0)
        }
    }

    # DOD05 dictionary/set hashing in loops.
    if (loopN > 0) {
        ev = ""
        if (match(code, /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)[ \t]*\[/, m)) {
            name = m[2]
            if (name in DICT_NAME) ev = trim(code)
        }
        if (ev == "" && code ~ /internLookup[ \t]*\[/) ev = trim(code)
        if (ev == "" && match(code, /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\.contains[ \t]*\(/, m)) {
            name = m[2]
            if (name in DICT_NAME || name in SET_NAME) ev = trim(code)
        }
        if (ev == "") {
            # property-style lookup: foo.index[key], foo.map[key]
            if (match(code, /\.([A-Za-z_][A-Za-z0-9_]*)[ \t]*\[/, m)) {
                name = m[1]
                if (name in DICT_NAME) ev = trim(code)
            }
        }
        if (ev != "") {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD05", i,
                "dictionary/set hashing inside a loop; replace with an integer/symbol-id index or cache the last lookup",
                ev, 0)
        }
    }

    # DOD06 string/UTF-8 churn. Use raw text because interpolation and string
    # concatenation are deliberately removed from CODE.
    if (loopN > 0 && !INCOMMENT[i]) {
        ev = ""
        skipDecoding = (raw ~ /String[ \t]*\(decoding:/ &&
                        (one_shot_dispatch_arm() || compile_time_context()))
        # Error/debug formatting is usually on a cold path even when the
        # enclosing function is hot; do not count it as string churn.
        if (raw ~ /(^|[^A-Za-z0-9_])(fail|fputsStderr|print|debug|warning|error)[ \t]*\(/ ||
            raw ~ /(^|[ \t])failure[ \t]*=/)
            return
        if (!skipDecoding && (raw ~ /\\\(/ ||
            raw ~ /unicodeScalars/ ||
            raw ~ /String[ \t]*\(decoding:/ ||
            raw ~ /Array[ \t]*\([^)]*utf8/ ||
            raw ~ /replacingOccurrences|\.components[ \t]*\(|\.split[ \t]*\(/ ||
            raw ~ /[^+]\+[ \t]*"/))
            ev = trim(raw)
        if (ev != "") {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD06", i,
                "String/UTF-8 construction or scanning inside a loop allocates and re-validates; append bytes into a reusable [UInt8] or format once at the boundary",
                ev, 0)
        }
    }

    # DOD07 boxing/existentials in loops or hot code.
    if (loopN > 0 && !(one_shot_dispatch_arm() && is_semantic_alloc_fn(fn)) &&
        (code ~ /[ \t]as[?][ \t]/ || code ~ /[ \t]as![ \t]/ ||
         code ~ /(^|[^A-Za-z0-9_])AnyObject([^A-Za-z0-9_]|$)/ ||
         code ~ /(^|[^A-Za-z0-9_])Any([^A-Za-z0-9_]|$)/)) {
        sev = hot ? "high" : "medium"
        emit(sev, "DOD07", i,
            "existential cast/boxing inside a loop; use a concrete type or a tagged enum to avoid witness-table dispatch and allocation",
            trim(code), 0)
    } else if (hot && (code ~ /[ \t]as[?][ \t]/ || code ~ /[ \t]as![ \t]/)) {
        emit("low", "DOD07", i,
            "conditional cast on a hot function; hoist the cast or store a type tag beside the payload",
            trim(code), 0)
    }

    # DOD08 nested optionals / optional-heavy hot code.
    if (code ~ /Optional[ \t]*<[ \t]*Optional/ || code ~ /Optional[ \t]*<.*>[ \t]*\?/) {
        emit("low", "DOD08", i,
            "nested Optional adds a second presence check and confusing layout; flatten to a single optional or a sentinel",
            trim(code), 0)
    }

    # DOD09 COW trigger: mutation of a *property* (shared, possibly multiply
    # referenced) inside a loop. Local `out.append` is covered by DODB1; a bare
    # append is not proof of sharing. Dotted/`self.` property mutations are.
    if (loopN > 0 && !(one_shot_dispatch_arm() && is_semantic_alloc_fn(fn))) {
        ev = ""
        if (match(code, /(^|[^A-Za-z0-9_])(self|[A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\.(append|insert)[ \t]*\(/, m)) {
            if (is_coll_prop(m[2], m[3])) ev = trim(code)
        }
        if (ev == "" && match(code, /(^|[^A-Za-z0-9_])(self|[A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)[ \t]*\[[^]]+\][ \t]*=[ \t]*[^=]/, m)) {
            if (is_coll_prop(m[2], m[3])) ev = trim(code)
        }
        if (ev != "") {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD09", i,
                "mutation of a stored Array/Dictionary inside a loop triggers a COW uniqueness check (and copy if shared); mutate one uniquely-owned local and assign once, with reserveCapacity",
                ev, 0)
        }
    }

    # DOD10 small fixed-size dynamic arrays.
    if (match(code, /\[[A-Za-z0-9_<>?:, ]*\][ \t]*\(repeating:[^)]*count:[ \t]*([0-9]+)/, m)) {
        if (m[1] + 0 <= 64)
            emit("low", "DOD10", i,
                sprintf("%s-element fixed-size buffer in a dynamic array; use InlineArray/tuple/SIMD or withUnsafeTemporaryAllocation", m[1]),
                trim(code), 0)
    }
    if (code ~ /UnsafeMutablePointer<[^>]+>\.allocate[ \t]*\(capacity:[ \t]*[0-9]+\)/) {
        if (match(code, /capacity:[ \t]*([0-9]+)/, m) && m[1] + 0 <= 64)
            emit("low", "DOD10", i,
                "small heap allocation for a fixed-size scratch buffer; use withUnsafeTemporaryAllocation or a stored fixed buffer",
                trim(code), 0)
    }

    # DOD11 raw pointer use inside a loop.
    if (loopN > 0 && (code ~ /withUnsafeBufferPointer/ || code ~ /withUnsafeMutableBufferPointer/ ||
                     code ~ /\.baseAddress/ || code ~ /assumingMemoryBound/)) {
        sev = hot ? "medium" : "low"
        emit(sev, "DOD11", i,
            "unsafe pointer/slice view constructed inside the loop; hoist it out and verify the index bounds once",
            trim(code), 0)
    }

    # DOD12 large struct construction in loops/hot code.
    if (loopN > 0 && match(code, /(^|[^A-Za-z0-9_])([A-Z][A-Za-z0-9_]*)[ \t]*\(/, m)) {
        name = m[2]
        if (name in TYPE_WORDS && TYPE_KIND[name] == "struct" && TYPE_WORDS[name] >= 4) {
            sev = hot ? "medium" : "low"
            emit(sev, "DOD12", i,
                sprintf("constructs %s (~%d words) inside a loop; pass inout or reuse one instance", name, TYPE_WORDS[name]),
                trim(code), 0)
        }
    }

    # DOD14 higher-order closure dispatch in loops/hot code.
    if (loopN > 0 && (code ~ /\.map[ \t]*[({]/ || code ~ /\.filter[ \t]*[({]/ ||
                     code ~ /\.reduce[ \t]*\(/ || code ~ /\.forEach[ \t]*\{/ ||
                     code ~ /\.compactMap[ \t]*[({]/ || code ~ /\.flatMap[ \t]*[({]/ ||
                     code ~ /\.first[ \t]*\(where:/ || code ~ /\.contains[ \t]*\(where:/ ||
                     code ~ /\.allSatisfy[ \t]*\{/)) {
        sev = hot ? "high" : "medium"
        emit(sev, "DOD14", i,
            "higher-order closure in a loop inhibits specialization and often allocates a result array; use an explicit for over a buffer",
            trim(code), 0)
    }

    # DOD15 sort/comparator closure.
    if (code ~ /\.sorted[ \t]*[({]/ || code ~ /\.sort[ \t]*[({]/ ||
        code ~ /\.sorted[ \t]*\(by:/ || code ~ /\.sort[ \t]*\(by:/) {
        sev = hot ? "medium" : "low"
        emit(sev, "DOD15", i,
            "comparator closure per sort call; sort integer keys (radix/counting) or hoist a static comparator",
            trim(code), 0)
    }

    # DOD16 repeated count/isEmpty/indices/lazy.
    if (loopN > 0 && (code ~ /(^|[ \t])while[ \t].*\.(count|isEmpty|indices)([^A-Za-z0-9_]|$)/)) {
        sev = hot ? "medium" : "low"
        emit(sev, "DOD16", i,
            "loop condition recomputes .count/.isEmpty/.indices; hoist the bound into a local",
            trim(code), 0)
    }
    if (loopN > 0 && count_matches(code, "\\.(count|isEmpty)") >= 2)
        emit("low", "DOD16", i,
            "multiple count/isEmpty queries in one loop iteration; keep one local bound",
            trim(code), 0)
    if (loopN > 0 && code ~ /\.lazy([^A-Za-z0-9_]|$)/)
        emit("low", "DOD16", i,
            ".lazy chain inside a loop adds closure dispatch per element; materialize once outside",
            trim(code), 0)

    # DOD17 pooling/arena: repeated node/object allocation.
    if (loopN > 0) {
        ev = ""
        if (match(code, /(^|[^A-Za-z0-9_])([A-Z][A-Za-z0-9_]*)[ \t]*\(/, m)) {
            name = m[2]
            if (name in TYPE_KIND && TYPE_KIND[name] == "class" &&
                (name ~ /(Node|Entry|Item|Task|Frame|Box|Obj)$/ || (name in TYPE_CHAINY && TYPE_CHAINY[name])))
                ev = trim(code)
        }
        if (ev == "" && code ~ /UnsafeMutablePointer<[^>]+>\.allocate|UnsafeMutableRawPointer\.allocate/) ev = trim(code)
        if (ev != "" && !suppress_semantic_alloc(i, code)) {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD17", i,
                "same node/object class allocated repeatedly in a loop; use a freelist/arena and index links to amortize allocation + ARC",
                ev, 0)
        }
    }

    # DOD18 nested array access / [AnyObject] in loops.
    if (loopN > 0) {
        if (match(code, /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)[ \t]*\[[^]]+\][ \t]*\[/, m) &&
            (m[2] in NESTED_ARRAY_NAME))
            emit("medium", "DOD18", i,
                "nested-array access chases two heap buffers per element; flatten to [T] with an offset table",
                trim(code), 0)
        if (code ~ /(^|[^A-Za-z0-9_])AnyObject([^A-Za-z0-9_]|$)/)
            emit("medium", "DOD18", i,
                "[AnyObject]/AnyObject storage erases layout and adds retain traffic; use a concrete class or index",
                trim(code), 0)
    }

    # DOD20 independent arithmetic for SIMD/vectorization.
    if (loopN > 0 && LOOP_INDEXED[loopN]) {
        subs = count_matches(code, "\\[[^]]+\\]")
        if (subs >= 2 && code ~ /[+*\/]/)
            emit("low", "DOD20", i,
                "independent per-index arithmetic over parallel buffers; SIMD4/8 or vDSP may vectorize this loop",
                trim(code), 0)
        else if (subs >= 1 && code ~ /(\+=|&=|\|=|\^=)/)
            emit("low", "DOD20", i,
                "per-index reduction; consider unrolling or vDSP if the loop is hot",
                trim(code), 0)
    }

    # DOD21 bulk memcpy / Data bridging. A single withUnsafeBytes at a call
    # boundary is the correct pattern; only per-iteration views are findings.
    if (loopN > 0) {
        if (code ~ /withUnsafeBytes/ || code ~ /withUnsafeMutableBytes/ ||
            code ~ /Data[ \t]*\(bytes:/ || (code ~ /Array[ \t]*\(/ && code ~ /[Dd]ata/)) {
            sev = hot ? "high" : "medium"
            emit(sev, "DOD21", i,
                "Data/unsafe-bytes bridging inside a loop; take one view outside and copy in bulk with copyMemory/memcpy",
                trim(code), 0)
        }
    } else if (code ~ /Data[ \t]*\(bytes:/ || (code ~ /Array[ \t]*\(/ && code ~ /[Dd]ata/)) {
        emit("low", "DOD21", i,
            "Data bridge copies the whole buffer; keep one Data view at the boundary or copy directly into the destination",
            trim(code), 0)
    }

    # DOD22 interning/symbol-name formatting.
    if (loopN > 0 && raw !~ /getenv[ \t]*\(/ &&
        !(one_shot_dispatch_arm() && is_semantic_alloc_fn(fn)) &&
        (code ~ /(^|[^A-Za-z0-9_])intern[ \t]*\(/ || code ~ /(^|[^A-Za-z0-9_])symName[ \t]*\(/)) {
        sev = hot ? "high" : "medium"
        emit(sev, "DOD22", i,
            "interning/name resolution inside a loop; cache the UInt32 symbol id and compare ids",
            trim(code), 0)
    } else if (hot && fn == "formatVal" && code ~ /(^|[^A-Za-z0-9_])symName[ \t]*\(/) {
        emit("medium", "DOD22", i,
            "formatVal resolves symbol names per element; cache names or emit ids in hot diagnostics",
            trim(code), 0)
    }

    # DOD24 locks/atomics/shared state in hot loops.
    if (loopN > 0 && (code ~ /pthread_mutex_(lock|unlock)/ || code ~ /\.lock[ \t]*\(\)/ ||
                     code ~ /\.unlock[ \t]*\(\)/ || code ~ /os_unfair_lock/ ||
                     code ~ /ManagedAtomic|Atomic<|\.atomic/ || code ~ /DispatchQueue[^\n]*\.sync/)) {
        emit("high", "DOD24", i,
            "lock/atomic/shared-state operation inside a loop; batch the update or keep a single-owner thread-local buffer",
            trim(code), 0)
    } else if (hot && (code ~ /pthread_mutex_(lock|unlock)/ || code ~ /\.lock[ \t]*\(\)/)) {
        emit("medium", "DOD24", i,
            "lock on the interpreter path; verify it is not per-instruction and not held across allocation",
            trim(code), 0)
    }

    # DOD25 allocation-free reader/parser. Limit to the reader/tokenizer names;
    # generic `parse*` helpers (TLS options, host:port) allocate once per call,
    # not per character, and would be noise here.
    if (fn ~ /^(readForm|readString|readAtom|readNumber|readToken|nextToken|parseNumberToken|skipWhitespace|lex|tokenize)$/ &&
        (code ~ /(^|[^A-Za-z0-9_])String[ \t]*\(/ ||
         code ~ /(^|[^A-Za-z0-9_])Array[ \t]*\(/ ||
         code ~ /\[[^]]*\][ \t]*\(repeating:/ ||
         code ~ /\.append[ \t]*\(/ ||
         code ~ /String[ \t]*\(decoding:/)) {
        emit("high", "DOD25", i,
            "reader/parser allocates String/Array per token or character; work on [UInt8]/UnsafeBufferPointer slices and reuse token buffers",
            trim(code), 0)
    }

    # Bonus DODB2/DODB3/DODB4/DODB5.
    if (code ~ /\.removeFirst[ \t]*\(\)/) {
        sev = loopN > 0 ? "high" : "low"
        emit(sev, "DODB2", i,
            "removeFirst() is O(n): it shifts the entire buffer. Advance an index head or use a deque",
            trim(code), 0)
    }
    if (code ~ /\.insert[ \t]*\([^)]*at:[ \t]*0[ \t]*\)/) {
        emit("medium", "DODB3", i,
            "insert(at: 0) shifts every element; append and reverse, use a deque, or build back-to-front",
            trim(code), 0)
    }
    if (loopN > 0 && match(code, /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\.contains[ \t]*\(/, m)) {
        name = m[2]
        if (name in ARRAY_NAME)
            emit("low", "DODB4", i,
                "linear contains on an Array inside a loop; use a Set/bitset or sort + binary search",
                trim(code), 0)
    }
    if (code ~ /\.map[ \t]*[({]/ && code ~ /\.filter[ \t]*[({]/) {
        sev = hot ? "medium" : "low"
        emit(sev, "DODB5", i,
            "map+filter chain materializes an intermediate array; fuse into one loop with reserveCapacity",
            trim(code), 0)
    }
}

# ---------------------------------------------------------------------------
# File scan.
# ---------------------------------------------------------------------------
function scan_file(file,    n, i, raw, code, dn, isLoop, m, name) {
    fname = file
    n = load_file(file, RAW)
    if (n <= 0) return
    FILE_N = n
    depth = 0; fn = ""; fnDepth = 0; fnN = 0; FNK = ""
    loopN = 0; swN = 0
    BLOCK = 0; MLSTR = 0
    mask_all(n)
    analyze_types(n)
    collect_decls(n)

    depth = 0; fn = ""; fnDepth = 0; fnN = 0; FNK = ""
    loopN = 0; swN = 0
    BLOCK = 0; MLSTR = 0

    for (i = 1; i <= n; i++) {
        raw = RAW[i]
        code = CODE[i]
        if (trim(code) == "") {
            # Keep line numbers but skip comment/blank lines entirely.
            if (INCOMMENT[i]) continue
            continue
        }

        dn = swift_def_name(code)
        if (dn != "") open_function(dn, depth, i)

        isLoop = 0
        isClosureLoop = 0
        if (code ~ /(^|[ \t])(for|while)[ \t]+/ ||
            code ~ /(^|[ \t])repeat[ \t]*\{/)
            isLoop = 1
        if (code ~ /\.(forEach|map|filter|compactMap|flatMap)[ \t]*\{/) {
            isLoop = 1
            isClosureLoop = 1
        }
        if (isLoop && !isClosureLoop) open_loop(code, i, depth)

        if (code ~ /(^|[ \t])switch[ \t]+/) open_switch(code, i, depth)
        if (code ~ /(^|[ \t])else[ \t]+if[ \t]/ && fn != "") FN_ELSEIF[FNK]++
        if (fn != "") {
            if (code ~ /\.reserveCapacity[ \t]*\(/) FN_RESERVE[FNK] = 1
            # Only appends executed while a loop is active count as growth in
            # a loop; appends before/after the loop in the same function used
            # to create false DODB1 findings.
            if (loopN > 0 && code ~ /\.append[ \t]*\(/) {
                FN_APPEND[FNK]++
                if (FN_APPEND_LINE[FNK] == 0) FN_APPEND_LINE[FNK] = i
            }
        }

        detect_line(i, raw, code)
        # A line that starts a closure (`xs.map {`) is the loop itself, not a
        # body allocation; open it after the line detector runs.
        if (isLoop && isClosureLoop) open_loop(code, i, depth)
        update_loop_evidence(code)

        if (swN > 0 && depth == SW_AT[swN] + 1 &&
            (code ~ /(^|[ \t])case[ \t]/ || code ~ /(^|[ \t])default[ \t]*:/))
            SW_CASES[swN]++

        depth += DELTA[i]
        if (depth < 0) depth = 0

        if (fn != "" && !FN_OPENED[FNK] && depth > fnDepth) FN_OPENED[FNK] = 1
        if (loopN > 0 && !LOOP_OPENED[loopN] && depth > LOOP_AT[loopN])
            LOOP_OPENED[loopN] = 1
        close_loops_at_depth()
        close_switches_at_depth()
        close_functions_at_depth()
    }
}

# ---------------------------------------------------------------------------
# Report.
# ---------------------------------------------------------------------------
function print_report(    i, j, tmp, limit, rank, id, sev) {
    print_findings("Data-oriented design review")

    print "## Pattern summary"
    print ""
    print "| ID | Pattern | Base | N | high | med | low | info |"
    print "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"
    for (i = 1; i <= PD_N; i++) {
        id = PD_ID[i]
        printf "| %s | %s | %s | %d | %d | %d | %d | %d |\n", id, PD_NAME[id], PD_SEV[id],
            RULE_COUNT[id] + 0, RULE_SEV[id SUBSEP "high"] + 0, RULE_SEV[id SUBSEP "medium"] + 0,
            RULE_SEV[id SUBSEP "low"] + 0, RULE_SEV[id SUBSEP "info"] + 0
    }
    print ""
    print "## Top opportunities"
    print ""

    for (i = 1; i <= findings; i++) IDX[i] = i
    for (i = 1; i <= findings; i++)
        for (j = i + 1; j <= findings; j++)
            if (F_SCORE[IDX[j]] > F_SCORE[IDX[i]]) { tmp = IDX[i]; IDX[i] = IDX[j]; IDX[j] = tmp }

    limit = findings < 15 ? findings : 15
    for (rank = 1; rank <= limit; rank++) {
        i = IDX[rank]
        printf "%d. **[%s]** `%s` %s at `%s:%d` — %s\n", rank, F_SEV[i], F_RID[i],
            PD_NAME[F_RID[i]], F_FILE[i], F_LINE[i], F_MSG[i]
    }
    if (findings == 0) print "- None."
    print ""
}

function run_selftest(    i, id, pass, missing) {
    print "# DOD scanner self-test"
    print ""
    print "Fixture: `" selftest_file "`"
    print ""
    pass = 0; missing = 0
    for (i = 1; i <= PD_N; i++) {
        id = PD_ID[i]
        if (RULE_COUNT[id] > 0) {
            pass++
            printf "PASS %-6s %-42s %d finding(s)\n", id, PD_NAME[id], RULE_COUNT[id]
        } else {
            missing++
            printf "FAIL %-6s %-42s 0 findings\n", id, PD_NAME[id]
        }
    }
    print ""
    printf "%d/%d rule ids fired; %d missing\n", pass, PD_N, missing
    return missing
}

# ---------------------------------------------------------------------------
BEGIN {
    init_patterns()
    findings = 0
    waived = 0
    pdfs = 0
    if (selftest != "" && selftest != "0") {
        if (selftest_file == "") selftest_file = "tools/scan/fixtures/dod_sample.swift"
        scan_file(selftest_file)
        print_report()
        missing = run_selftest()
        exit (missing > 0 ? 1 : 0)
    }
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        if (file == "--" || file == "") continue
        if (file !~ /\.swift$/) continue
        scan_file(file)
    }
    print_report()
}
