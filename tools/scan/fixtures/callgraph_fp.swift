// Call-graph precision fixture. Not part of the build.
func fact(_ n: Int) -> Int { return n <= 1 ? 1 : n * fact(n - 1) }

func formatVal(_ v: Int) -> String {
    switch v {
    case 0: return "0"
    case 1: return "1"
    case 2: return "2"
    case 3: return "3"
    case 4: return "4"
    case 5: return "5"
    case 6: return "6"
    case 7: return "7"
    case 8: return "8"
    case 9: return "9"
    case 10: return "10"
    case 11: return "11"
    case 12: return formatVal(v - 1)
    case 13: return "13"
    case 14: return "14"
    default: return "?"
    }
}

func waivedRec(_ n: Int) -> Int { // scan:allow call-cycle fixture is intentionally recursive
    return n <= 0 ? 0 : waivedRec(n - 1)
}
