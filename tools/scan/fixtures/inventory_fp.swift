// Inventory precision fixture. Not part of the build.
func dispatchTable(_ op: Int) -> Int {
    switch op {
    case 0: return 1
    case 1: return 2
    case 2: return 3
    case 3: return 4
    case 4: return 5
    case 5: return 6
    case 6: return 7
    case 7: return 8
    case 8: return 9
    case 9: return 10
    case 10: return 11
    case 11: return 12
    case 12: return 13
    case 13: return 14
    case 14: return 15
    case 15: return 16
    case 16: return 17
    case 17: return 18
    default: return 0
    }
}

func branchy(_ x: Int) -> Int {
    var r = 0
    if x == 0 { r += 1 }
    if x == 1 { r += 1 }
    if x == 2 { r += 1 }
    if x == 3 { r += 1 }
    if x == 4 { r += 1 }
    if x == 5 { r += 1 }
    if x == 6 { r += 1 }
    if x == 7 { r += 1 }
    if x == 8 { r += 1 }
    if x == 9 { r += 1 }
    if x == 10 { r += 1 }
    if x == 11 { r += 1 }
    if x == 12 { r += 1 }
    if x == 13 { r += 1 }
    if x == 14 { r += 1 }
    if x == 15 { r += 1 }
    if x == 16 { r += 1 }
    if x == 17 { r += 1 }
    if x == 18 { r += 1 }
    if x == 19 { r += 1 }
    if x == 20 { r += 1 }
    if x == 21 { r += 1 }
    if x == 22 { r += 1 }
    if x == 23 { r += 1 }
    if x == 24 { r += 1 }
    if x == 25 { r += 1 }
    if x == 26 { r += 1 }
    return r
}
