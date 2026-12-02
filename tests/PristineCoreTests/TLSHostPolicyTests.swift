import Testing
@testable import PristineCore

/// Host normalization policy for TLS SNI, hostname verification, and the
/// safe-mode `:server-name` comparison (N5.2). Unicode names must arrive in
/// IDNA/punycode form; this layer deliberately performs no IDNA conversion.
@Suite("TLS host normalization policy")
struct TLSHostPolicyTests {
    @Test("ASCII names are lowercased")
    func lowercasesASCII() {
        #expect(tlsNormalizeHost("LOCALHOST") == "localhost")
        #expect(tlsNormalizeHost("Example.COM") == "example.com")
    }

    @Test("exactly one trailing dot is removed")
    func stripsOneTrailingDot() {
        #expect(tlsNormalizeHost("localhost.") == "localhost")
        #expect(tlsNormalizeHost("Example.COM.") == "example.com")
        // Two trailing dots are not an absolute DNS name.
        #expect(tlsNormalizeHost("localhost..") == nil)
        #expect(tlsNormalizeHost("example.com...") == nil)
    }

    @Test("empty and dot-only names are rejected")
    func rejectsEmpty() {
        #expect(tlsNormalizeHost("") == nil)
        #expect(tlsNormalizeHost(".") == nil)
        #expect(tlsNormalizeHost("..") == nil)
    }

    @Test("control bytes and spaces are rejected")
    func rejectsControlsAndSpaces() {
        #expect(tlsNormalizeHost("local host") == nil)
        #expect(tlsNormalizeHost("localhost\t") == nil)
        #expect(tlsNormalizeHost("localhost\n") == nil)
        #expect(tlsNormalizeHost("local\u{0}host") == nil)
    }

    @Test("non-ASCII is rejected; IDNA punycode is preserved")
    func rejectsUnicodeRequiresIDNA() {
        #expect(tlsNormalizeHost("bücher.example") == nil)
        #expect(tlsNormalizeHost("xn--bcher-kva.example") == "xn--bcher-kva.example")
        #expect(tlsNormalizeHost("XN--BCHER-KVA.EXAMPLE") == "xn--bcher-kva.example")
    }

    @Test("IP literals are preserved")
    func preservesIPLiterals() {
        #expect(tlsNormalizeHost("127.0.0.1") == "127.0.0.1")
        #expect(tlsNormalizeHost("::1") == "::1")
        #expect(tlsNormalizeHost("2001:DB8::1") == "2001:db8::1")
    }
}
