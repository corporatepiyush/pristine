# TLS interoperability tests. Openssl s_server/s_client are the independent
# peers; gawk owns certificate generation, process lifecycle, and regex/text
# verification. Covers verification failures, hostname/IP SANs, ALPN, TLS
# version floors, mTLS, and a concurrent in-process TLS echo.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") { print "usage: gawk -v bin=... -v tmp=... -f tls.gawk"; exit 2 }
    ossl = ENVIRON["OPENSSL"]
    if (ossl == "") {
        cand = trim(sh_out("brew --prefix openssl@3 2>/dev/null"))
        if (cand != "" && system("test -x " shq(cand "/bin/openssl")) == 0)
            ossl = cand "/bin/openssl"
        else
            ossl = trim(sh_out("command -v openssl 2>/dev/null"))
    }
    if (ossl == "" || system(shq(ossl) " version >/dev/null 2>&1") != 0) {
        print "tls: openssl not found; skipping (set OPENSSL=...)"
        exit 0
    }
    system("mkdir -p " shq(tmp "/tls"))
    tlsdir = tmp "/tls"
    mxdir = tlsdir "/matrix"
    ca = tlsdir "/ca.pem"; cakey = tlsdir "/ca.key"
    srv = tlsdir "/server.pem"; srvkey = tlsdir "/server.key"
    cli = tlsdir "/client.pem"; clikey = tlsdir "/client.key"

    # --- certificates -----------------------------------------------------
    # The CA carries critical basicConstraints and keyUsage so the fixtures
    # satisfy X509_V_FLAG_X509_STRICT (RFC 5280 CA structure). Issued leaves
    # carry an authorityKeyIdentifier for the same reason.
    gen = shq(ossl) " req -x509 -newkey rsa:2048 -nodes -keyout " shq(cakey) \
          " -out " shq(ca) " -days 2 -subj " shq("/CN=Pristine Test CA") \
          " -addext " shq("basicConstraints=critical,CA:TRUE") \
          " -addext " shq("keyUsage=critical,keyCertSign,cRLSign") \
          " -addext " shq("subjectKeyIdentifier=hash") " >/dev/null 2>&1"
    rc = system(gen)
    ok("tls-ca", rc == 0, "rc=" rc)
    write_file(tlsdir "/server.ext", "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    write_file(tlsdir "/client.ext", "extendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    gen = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(srvkey) \
          " -out " shq(tlsdir "/server.csr") " -subj " shq("/CN=localhost") " >/dev/null 2>&1 && " \
          shq(ossl) " x509 -req -in " shq(tlsdir "/server.csr") " -CA " shq(ca) " -CAkey " shq(cakey) \
          " -CAcreateserial -out " shq(srv) " -days 2 -extfile " shq(tlsdir "/server.ext") " >/dev/null 2>&1"
    ok("tls-server-cert", system(gen) == 0)
    gen = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(clikey) \
          " -out " shq(tlsdir "/client.csr") " -subj " shq("/CN=lisp-client") " >/dev/null 2>&1 && " \
          shq(ossl) " x509 -req -in " shq(tlsdir "/client.csr") " -CA " shq(ca) " -CAkey " shq(cakey) \
          " -CAcreateserial -out " shq(cli) " -days 2 -extfile " shq(tlsdir "/client.ext") " >/dev/null 2>&1"
    ok("tls-client-cert", system(gen) == 0)

    # Server-side OCSP stapling builds the expected CertID from the configured
    # issuer chain, so tests that staple use a fullchain :cert file.
    gen = "cat " shq(srv) " " shq(ca) " > " shq(tlsdir "/server-chain.pem")
    ok("tls-server-chain", system(gen) == 0)

    # --- non-blocking handshake timeout ---------------------------------
    prog = \
"(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
"(def port (get info :port))\n" \
"(spawn (fn [] (def c (net/accept (get info :stream))) (sys.time/sleep 1000u64) (sys.io/close c)))\n" \
"(def t0 (sys.time/now-ms))\n" \
"(def bad (is-err? (tls/connect (str \"tls://127.0.0.1:\" (to-str port)) {:insecure true :timeout-ms 150})))\n" \
"(println \"TIMEOUT\" bad (< (- (sys.time/now-ms) t0) 900))\n"
    out = run_lisp(bin, tmp, "tls-timeout", prog, "--trusted")
    ok("tls-timeout-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("tls-timeout", has_line(out, "TIMEOUT true true"), out)

    # --- client against openssl s_server ---------------------------------
    port = pick_port()
    start_server(port, "")
    out = run_lisp(bin, tmp, "tls-client", client_program(ca, port, "{:ca \"" ca "\"}", ""), "--trusted")
    stop_server()
    ok("tls-client-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-client-version", out, "CLIENT TLSv1\\.[23] TLS_[A-Z0-9_]+ 0 \\/CN=localhost")
    ok_match("tls-client-http", out, "HTTP\\/1\\.0 200 ok")
    ok_match("tls-client-closed", out, "CLOSED")

    # --- declarative connect: TLS is an endpoint property ------------------
    port = pick_port()
    start_server(port, "")
    prog = \
"(defn drain [s buf cap]\n" \
"  (loop [off 0u64]\n" \
"    (if (>= off cap) off\n" \
"      (let [k (sys.io/read s buf off (- cap off))]\n" \
"        (if (is-err? k) k (if (= k 0u64) off (recur (+ off k))))))))\n" \
"(def s (connect \"tls://localhost:" port "\" {:ca \"" ca "\" :sni \"localhost\"}))\n" \
"(def req (str->u8 \"GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\"))\n" \
"(io/write-buf s req)\n" \
"(def buf (u8-array 8192u64))\n" \
"(def n (drain s buf 8192u64))\n" \
"(println \"DECL\" (is-err? s) (tls/version s))\n" \
"(println \"BODY\" (u8->str buf n))\n" \
"(sys.io/close s)\n" \
"(println \"DECL-CLOSED\")\n"
    out = run_lisp(bin, tmp, "tls-declarative", prog, "--trusted")
    stop_server()
    ok("tls-declarative-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-declarative-version", out, "DECL false TLSv1\\.[23]")
    ok_match("tls-declarative-http", out, "HTTP\\/1\\.0 200 ok")
    ok_match("tls-declarative-closed", out, "DECL-CLOSED")

    pin = ""
    pincmd = shq(ossl) " x509 -in " shq(srv) " -pubkey -noout 2>/dev/null | " \
             shq(ossl) " pkey -pubin -outform DER 2>/dev/null | " \
             shq(ossl) " dgst -sha256 2>/dev/null"
    pout = sh_out(pincmd)
    if (match(pout, /([0-9a-fA-F]{64})/, pm)) pin = tolower(pm[1])

    port = pick_port()
    start_server(port, "")
    prog = "(def s (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :pin-sha256 \"" pin "\"}))\n" \
           "(println \"PIN\" (tls/version s) (tls/peer-spki-sha256 s))\n" \
           "(tls/close s)\n"
    out = run_lisp(bin, tmp, "tls-pin", prog, "--trusted")
    stop_server()
    ok_match("tls-pin-accept", out, "PIN TLSv1\\.[23] " pin)

    port = pick_port()
    start_server(port, "")
    prog = "(println (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :pin-sha256 \"" sprintf("%064d", 0) "\"})))\n"
    out = run_lisp(bin, tmp, "tls-pin-bad", prog, "--trusted")
    stop_server()
    ok_match("tls-pin-reject", out, "\\(err :tls-pin ")

    port = pick_port()
    start_server(port, "")
    prog = "(println (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :ocsp :hard})))\n"
    out = run_lisp(bin, tmp, "tls-ocsp-hard", prog, "--trusted")
    stop_server()
    ok_match("tls-ocsp-hard-reject", out, "\\(err :tls-ocsp ")

    port = pick_port()
    start_server(port, "")
    prog = "(def s (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :ocsp :soft}))\n" \
           "(println \"OCSP\" (tls/version s))\n" \
           "(tls/close s)\n"
    out = run_lisp(bin, tmp, "tls-ocsp-soft", prog, "--trusted")
    stop_server()
    ok_match("tls-ocsp-soft-absent", out, "OCSP TLSv1\\.[23]")

    port = pick_port()
    start_server(port, "-alpn h2")
    out = run_lisp(bin, tmp, "tls-alpn", client_program(ca, port, "{:ca \"" ca "\" :alpn [\"h2\" \"http/1.1\"]}", ""), "--trusted")
    stop_server()
    ok_match("tls-alpn-client", out, "ALPN h2")

    port = pick_port()
    start_server(port, "")
    out = run_lisp(bin, tmp, "tls-safe",
        client_program(ca, port, "{:ca \"" ca "\"}", ""),
        "--safe --allow-host localhost:" port " --allow-read " shq(tlsdir))
    stop_server()
    ok("tls-safe-allow", has_line(out, "CLOSED"), out)

    port = pick_port()
    start_server(port, "-tls1_2")
    out = run_lisp(bin, tmp, "tls12", client_program(ca, port, "{:ca \"" ca "\"}", ""), "--trusted")
    stop_server()
    ok_match("tls12-ok", out, "CLIENT TLSv1\\.2 ")

    port = pick_port()
    start_server(port, "-tls1_2")
    prog = "(println (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :min-version \"1.3\"})))\n"
    out = run_lisp(bin, tmp, "tls13floor", prog, "--trusted")
    stop_server()
    ok_match("tls13-floor-reject", out, "\\(err :tls-handshake ")

    port = pick_port()
    start_server(port, "")
    prog = "(println (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :server-name \"wrong.example\"})))\n"
    out = run_lisp(bin, tmp, "tls-hostname", prog, "--trusted")
    stop_server()
    ok_match("tls-hostname-reject", out, "\\(err :tls-handshake ")

    port = pick_port()
    start_server(port, "")
    prog = "(println (try-val (tls/connect \"tls://localhost:" port "\" {})))\n"
    out = run_lisp(bin, tmp, "tls-untrusted", prog, "--trusted")
    stop_server()
    ok_match("tls-untrusted-reject", out, "\\(err :tls-handshake ")

    port = pick_port()
    start_server(port, "")
    prog = "(def s (tls/connect \"tls://localhost:" port "\" {:insecure true}))\n" \
           "(println \"INSECURE\" (tls/version s) (tls/verify-result s))\n" \
           "(tls/close s)\n"
    out = run_lisp(bin, tmp, "tls-insecure", prog, "--trusted")
    stop_server()
    ok_match("tls-insecure-explicit", out, "INSECURE TLSv1\\.[23] [0-9]+")

    port = pick_port()
    start_server(port, "")
    prog = "(def s (tls/connect \"tls://127.0.0.1:" port "\" {:ca \"" ca "\"}))\n" \
           "(println \"IP\" (tls/version s) (tls/peer-subject s))\n" \
           "(tls/close s)\n"
    out = run_lisp(bin, tmp, "tls-ip", prog, "--trusted")
    stop_server()
    ok_match("tls-ip-san", out, "IP TLSv1\\.[23] \\/CN=localhost")

    # --- concurrent in-process echo --------------------------------------
    n = 32768
    prog = \
"(defn read-exact [s buf total]\n" \
"  (loop [off 0u64]\n" \
"    (if (= off total) off\n" \
"      (let [k (sys.io/read s buf off (- total off))]\n" \
"        (if (is-err? k) k (recur (+ off k)))))))\n" \
"(defn write-all [s buf total]\n" \
"  (loop [off 0u64]\n" \
"    (if (= off total) off\n" \
"      (let [k (sys.io/write s buf off (- total off))]\n" \
"        (if (is-err? k) k (recur (+ off k)))))))\n" \
"(def n " n "u64)\n" \
"(def info (tls/listen \"tls://127.0.0.1:0\" {:cert \"" srv "\" :key \"" srvkey "\"}))\n" \
"(def port (get info :port))\n" \
"(spawn (fn []\n" \
"  (def c (tls/accept (get info :stream)))\n" \
"  (def buf (u8-array n))\n" \
"  (def got (read-exact c buf n))\n" \
"  (write-all c buf n)\n" \
"  (println \"SERVER\" (tls/version c) got)\n" \
"  (tls/close c)))\n" \
"(def cl (tls/connect (str \"tls://127.0.0.1:\" (to-str port)) {:ca \"" ca "\"}))\n" \
"(def out (u8-array n))\n" \
"(loop [i 0u64] (if (= i n) nil (do (buf-set! out i (% i 251)) (recur (+ i 1u64)))))\n" \
"(def sent (write-all cl out n))\n" \
"(def in (u8-array n))\n" \
"(def got (read-exact cl in n))\n" \
"(def diff (loop [i 0u64 d 0u64]\n" \
"  (if (= i n) d (recur (+ i 1u64) (if (= (get out i) (get in i)) d (+ d 1u64))))))\n" \
"(println \"ECHO\" sent got diff)\n" \
"(tls/close cl)\n"
    out = run_lisp(bin, tmp, "tls-echo", prog, "--trusted")
    ok("tls-echo-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-echo-server", out, "SERVER TLSv1\\.[23] 32768u64")
    ok_match("tls-echo-client", out, "ECHO 32768u64 32768u64 0u64")

    # --- server against openssl s_client ---------------------------------
    port = pick_port()
    server_prog = \
"(def info (tls/listen \"tls://127.0.0.1:" port "\" {:cert \"" srv "\" :key \"" srvkey "\"}))\n" \
"(println \"LISTEN\" (get info :port))\n" \
"(def c (tls/accept (get info :stream)))\n" \
"(println \"ACCEPT\" (is-err? c) (tls/version c) (tls/alpn c) (tls/peer-subject c))\n" \
"(def b (u8-array 4096u64)) (def n (sys.io/read c b 0u64 4096u64))\n" \
"(println \"REQUEST\" n)\n" \
"(def body (str->u8 \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok\"))\n" \
"(sys.io/write c body 0u64 (len body))\n" \
"(tls/close c)\n" \
"(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "tlsserver")
    sleep_ms(500)
    sclient = "(printf 'GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' | " \
              shq(ossl) " s_client -connect 127.0.0.1:" port " -CAfile " shq(ca) " -alpn h2 -quiet 2>&1)"
    out_sc = sh(sclient)
    wait_for_file(tmp "/tlsserver.out", "DONE", 5000)
    out_srv = read_file(tmp "/tlsserver.out")
    kill_pid(lisp_pid)
    ok_match("tls-server-http", out_sc, "HTTP\\/1\\.1 200 OK")
    ok_match("tls-server-accept", out_srv, "ACCEPT false TLSv1\\.[23] h2")
    ok_match("tls-server-request", out_srv, "REQUEST [0-9]+")
    ok_match("tls-server-done", out_srv, "DONE")

    # mTLS: required client certificate succeeds.
    port = pick_port()
    server_prog = \
"(def info (tls/listen \"tls://127.0.0.1:" port "\" " mtls_opts() "))\n" \
"(println \"LISTEN\" (get info :port))\n" \
"(def c (tls/accept (get info :stream)))\n" \
"(println \"MTLS\" (is-err? c) (tls/version c) (tls/peer-subject c))\n" \
"(def req (u8-array 4096u64)) (sys.io/read c req 0u64 4096u64)\n" \
"(def body (str->u8 \"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok\"))\n" \
"(sys.io/write c body 0u64 (len body))\n" \
"(tls/close c)\n" \
"(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "mtls")
    sleep_ms(500)
    sclient = "(printf 'GET / HTTP/1.0\\r\\n\\r\\n' | " shq(ossl) " s_client -connect 127.0.0.1:" port \
              " -CAfile " shq(ca) " -cert " shq(cli) " -key " shq(clikey) " -quiet 2>&1)"
    out_sc = sh(sclient)
    wait_for_file(tmp "/mtls.out", "DONE", 5000)
    out_srv = read_file(tmp "/mtls.out")
    kill_pid(lisp_pid)
    ok_match("mtls-http", out_sc, "HTTP\\/1\\.1 200 OK")
    ok_match("mtls-peer", out_srv, "MTLS false TLSv1\\.[23] \\/CN=lisp-client")

    # mTLS rejection without a client certificate.
    port = pick_port()
    server_prog = \
"(def info (tls/listen \"tls://127.0.0.1:" port "\" " mtls_opts() "))\n" \
"(println \"LISTEN\")\n" \
"(println \"REJECT\" (is-err? (tls/accept (get info :stream))))\n" \
"(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "mtls-reject")
    sleep_ms(500)
    out_sc = sh("(printf 'GET / HTTP/1.0\\r\\n\\r\\n' | " shq(ossl) " s_client -connect 127.0.0.1:" port \
                " -CAfile " shq(ca) " -quiet 2>&1)")
    wait_for_file(tmp "/mtls-reject.out", "DONE", 5000)
    out_srv = read_file(tmp "/mtls-reject.out")
    kill_pid(lisp_pid)
    ok_match("mtls-reject-server", out_srv, "REJECT true")
    ok_match("mtls-reject-client", out_sc, /alert|error|certificate/i)

    # --- revocation fixtures ---------------------------------------------
    # A second CA with an openssl "ca" database so CRLs and OCSP responses can
    # be generated for the same certificates. Kept separate from the interop
    # CA above so the older tests keep their exact fixtures.
    revdir = tlsdir "/rev"
    system("mkdir -p " shq(revdir "/newcerts"))
    revca = revdir "/ca.pem"; revcakey = revdir "/ca.key"
    revsrv = revdir "/good.pem"; revsrvkey = revdir "/good.key"
    revbad = revdir "/revoked.pem"; revbadkey = revdir "/revoked.key"
    revfetch = revdir "/fetch-good.pem"; revfetchkey = revdir "/fetch-good.key"
    revfetchbad = revdir "/fetch-revoked.pem"; revfetchbadkey = revdir "/fetch-revoked.key"
    crl = revdir "/crl.pem"
    ocsp_port = pick_port()
    write_file(revdir "/index.txt", "")
    write_file(revdir "/index.txt.attr", "unique_subject = no\n")
    write_file(revdir "/serial", "1000\n")
    write_file(revdir "/crlnumber", "1000\n")
    write_file(revdir "/ca.cnf", "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\n" \
        "dir = " revdir "\n" \
        "database = $dir/index.txt\n" \
        "new_certs_dir = $dir/newcerts\n" \
        "certificate = $dir/ca.pem\n" \
        "private_key = $dir/ca.key\n" \
        "serial = $dir/serial\n" \
        "crlnumber = $dir/crlnumber\n" \
        "default_md = sha256\n" \
        "default_days = 2\n" \
        "default_crl_days = 2\n" \
        "policy = policy_any\n" \
        "[ policy_any ]\n" \
        "commonName = supplied\n" \
        "[ server_ext ]\n" \
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n" \
        "extendedKeyUsage=serverAuth\n" \
        "basicConstraints=critical,CA:FALSE\n" \
        "keyUsage=critical,digitalSignature,keyEncipherment\n" \
        "authorityKeyIdentifier=keyid\n" \
        "subjectKeyIdentifier=hash\n" \
        "[ ocsp_ext ]\n" \
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n" \
        "extendedKeyUsage=serverAuth\n" \
        "basicConstraints=critical,CA:FALSE\n" \
        "keyUsage=critical,digitalSignature,keyEncipherment\n" \
        "authorityKeyIdentifier=keyid\n" \
        "subjectKeyIdentifier=hash\n" \
        "authorityInfoAccess=OCSP;URI:http://127.0.0.1:" ocsp_port "\n")

    cmd = shq(ossl) " req -x509 -newkey rsa:2048 -nodes -keyout " shq(revcakey) \
          " -out " shq(revca) " -days 2 -subj " shq("/CN=Pristine Revocation CA") \
          " -addext " shq("basicConstraints=critical,CA:TRUE") \
          " -addext " shq("keyUsage=critical,keyCertSign,cRLSign") \
          " -addext " shq("subjectKeyIdentifier=hash") " >/dev/null 2>&1"
    ok("tls-rev-ca", system(cmd) == 0)
    ok("tls-rev-issue-good", issue_cert("good", revsrvkey, "server_ext"))
    ok("tls-rev-issue-revoked", issue_cert("revoked", revbadkey, "server_ext"))
    ok("tls-rev-issue-fetch", issue_cert("fetch-good", revfetchkey, "ocsp_ext"))
    ok("tls-rev-issue-fetch-revoked", issue_cert("fetch-revoked", revfetchbadkey, "ocsp_ext"))

    # Fullchain server files: the load-time CertID check needs the issuer.
    cmd = "cat " shq(revsrv) " " shq(revca) " > " shq(revdir "/good-chain.pem") " && " \
          "cat " shq(revfetch) " " shq(revca) " > " shq(revdir "/fetch-good-chain.pem")
    ok("tls-rev-chain-files", system(cmd) == 0)

    cmd = shq(ossl) " ca -revoke " shq(revbad) " -config " shq(revdir "/ca.cnf") " >/dev/null 2>&1 && " \
          shq(ossl) " ca -revoke " shq(revfetchbad) " -config " shq(revdir "/ca.cnf") " >/dev/null 2>&1 && " \
          shq(ossl) " ca -gencrl -config " shq(revdir "/ca.cnf") " -out " shq(crl) " >/dev/null 2>&1"
    ok("tls-rev-crl-generate", system(cmd) == 0 && file_size(crl) > 0)
    ok("tls-rev-ocsp-good-response", gen_ocsp(revsrv, "good"))
    ok("tls-rev-ocsp-revoked-response", gen_ocsp(revbad, "revoked"))
    ok("tls-rev-ocsp-good-file", file_size(revdir "/good.der") > 0)
    ok("tls-rev-ocsp-revoked-file", file_size(revdir "/revoked.der") > 0)

    # Self-issued leaf: the leaf is its own issuer, so a response can be minted
    # with the leaf as responder signer. The index expiry is a fixed 2049 value
    # to avoid date-format portability across macOS and Linux.
    selfsrv = revdir "/selfsigned.pem"; selfsrvkey = revdir "/selfsigned.key"
    cmd = shq(ossl) " req -x509 -newkey rsa:2048 -nodes -keyout " shq(selfsrvkey) \
          " -out " shq(selfsrv) " -days 2 -subj " shq("/CN=localhost") \
          " -addext " shq("subjectAltName=DNS:localhost,IP:127.0.0.1") \
          " -addext " shq("basicConstraints=critical,CA:FALSE") \
          " -addext " shq("keyUsage=critical,digitalSignature,keyEncipherment") \
          " >/dev/null 2>&1"
    ok("tls-rev-selfsigned-cert", system(cmd) == 0)
    selfserial = trim(sh(shq(ossl) " x509 -in " shq(selfsrv) " -noout -serial"))
    sub(/^serial=/, "", selfserial)
    write_file(revdir "/selfsigned-index.txt",
        "V\t491231235959Z\t\t" selfserial "\tunknown\t/CN=localhost\n")
    cmd = shq(ossl) " ocsp -issuer " shq(selfsrv) " -cert " shq(selfsrv) \
          " -reqout " shq(revdir "/selfsigned.req") " -no_nonce >/dev/null 2>&1 && " \
          shq(ossl) " ocsp -index " shq(revdir "/selfsigned-index.txt") \
          " -CA " shq(selfsrv) " -rsigner " shq(selfsrv) " -rkey " shq(selfsrvkey) \
          " -reqin " shq(revdir "/selfsigned.req") \
          " -respout " shq(revdir "/selfsigned.der") " -ndays 1 >/dev/null 2>&1"
    ok("tls-rev-selfsigned-staple-file",
       system(cmd) == 0 && file_size(revdir "/selfsigned.der") > 0)

    # --- CRL end-to-end ---------------------------------------------------
    port = pick_port()
    start_server_ex(port, revbad, revbadkey, "", "crl-revoked")
    out = run_lisp(bin, tmp, "tls-crl-revoked",
        connect_prog(port, revca, ":crl \"" crl "\""), "--trusted")
    stop_server_ex("crl-revoked")
    ok_match("tls-crl-revoked", out, "\\(err :tls-handshake ")

    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "crl-good")
    out = run_lisp(bin, tmp, "tls-crl-good",
        connect_prog(port, revca, ":crl \"" crl "\""), "--trusted")
    stop_server_ex("crl-good")
    ok_match("tls-crl-good-ok", out, "^OK TLSv1\\.[23]")
    ok_not_match("tls-crl-good-no-warning", RUN_ERR, "warning: TLS revocation")

    port = pick_port()
    start_server_ex(port, revbad, revbadkey, "", "crl-require-revoked")
    out = run_lisp(bin, tmp, "tls-crl-require-revoked",
        connect_prog(port, revca, ":crl \"" crl "\" :require-revocation true"), "--trusted")
    stop_server_ex("crl-require-revoked")
    ok_match("tls-crl-require-revoked", out, "\\(err :tls-handshake ")

    # --- OCSP stapling: positive and negative ----------------------------
    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey,
                    "-status_file " shq(revdir "/good.der"), "ocsp-good")
    out = run_lisp(bin, tmp, "tls-ocsp-staple-good",
        connect_prog(port, revca, ":ocsp :hard :require-revocation true"), "--trusted")
    stop_server_ex("ocsp-good")
    ok_match("tls-ocsp-staple-good-hard", out, "^OK TLSv1\\.[23]")
    ok_not_match("tls-ocsp-staple-good-warn", RUN_ERR, "warning: TLS revocation")

    port = pick_port()
    start_server_ex(port, revbad, revbadkey,
                    "-status_file " shq(revdir "/revoked.der"), "ocsp-revoked")
    out_hard = run_lisp(bin, tmp, "tls-ocsp-staple-revoked-hard",
        connect_prog(port, revca, ":ocsp :hard"), "--trusted")
    out_soft = run_lisp(bin, tmp, "tls-ocsp-staple-revoked-soft",
        connect_prog(port, revca, ":ocsp :soft"), "--trusted")
    stop_server_ex("ocsp-revoked")
    ok_match("tls-ocsp-staple-revoked-hard", out_hard, "\\(err :tls-ocsp .*revoked")
    ok_match("tls-ocsp-staple-revoked-soft", out_soft, "\\(err :tls-ocsp .*revoked")

    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "ocsp-absent")
    out_hard = run_lisp(bin, tmp, "tls-ocsp-absent-hard",
        connect_prog(port, revca, ":ocsp :hard"), "--trusted")
    out_soft = run_lisp(bin, tmp, "tls-ocsp-absent-soft",
        connect_prog(port, revca, ":ocsp :soft"), "--trusted")
    stop_server_ex("ocsp-absent")
    ok_match("tls-ocsp-absent-hard", out_hard, "\\(err :tls-ocsp ")
    ok_match("tls-ocsp-absent-soft", out_soft, "^OK TLSv1\\.[23]")
    ok_match("tls-ocsp-absent-soft-warns", RUN_ERR, "warning: TLS revocation data unavailable")

    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "ocsp-off")
    out = run_lisp(bin, tmp, "tls-ocsp-off-default",
        connect_prog(port, revca, ""), "--trusted")
    stop_server_ex("ocsp-off")
    ok_match("tls-ocsp-off-default-ok", out, "^OK TLSv1\\.[23]")
    ok_not_match("tls-ocsp-off-default-warn", RUN_ERR, "warning: TLS revocation")

    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "ocsp-require-over-soft")
    out = run_lisp(bin, tmp, "tls-ocsp-require-over-soft",
        connect_prog(port, revca, ":ocsp :soft :require-revocation true"), "--trusted")
    stop_server_ex("ocsp-require-over-soft")
    ok_match("tls-ocsp-require-overrides-soft", out, "\\(err :tls-ocsp ")

    # --- OCSP fetching from a local responder ----------------------------
    start_responder(ocsp_port, "ocsp-responder")
    sleep_ms(250)

    # One process, three connections to the same certificate: the response
    # cache must turn the latter two into cache hits.
    port = pick_port()
    prog = cache_program(port, revca)
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-cache")
    out = run_lisp(bin, tmp, "tls-ocsp-fetch-cache", prog, "--trusted")
    stop_server_ex("ocsp-cache")
    ok("tls-ocsp-fetch-cache-conn1", has_line(out, "CONN 1 false"), out)
    ok("tls-ocsp-fetch-cache-conn2", has_line(out, "CONN 2 false"), out)
    ok("tls-ocsp-fetch-cache-conn3", has_line(out, "CONN 3 false"), out)
    ok("tls-ocsp-fetch-cache-requests",
       trim(sh("grep -ci 'received request' " shq(tlsdir "/ocsp-responder.log"))) == "1",
       "log=" read_file(tlsdir "/ocsp-responder.log"))

    port = pick_port()
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-fetch-good")
    out = run_lisp(bin, tmp, "tls-ocsp-fetch-good",
        connect_prog(port, revca, ":ocsp :hard"), "--trusted")
    stop_server_ex("ocsp-fetch-good")
    ok_match("tls-ocsp-fetch-good-hard", out, "^OK TLSv1\\.[23]")
    ok_not_match("tls-ocsp-fetch-good-warn", RUN_ERR, "warning: TLS revocation")

    port = pick_port()
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-fetch-cap")
    out = run_lisp(bin, tmp, "tls-ocsp-fetch-cap",
        connect_prog(port, revca, ":ocsp :hard :ocsp-max-bytes 512"), "--trusted")
    stop_server_ex("ocsp-fetch-cap")
    ok_match("tls-ocsp-fetch-cap", out, "\\(err :tls-ocsp .*cap")

    port = pick_port()
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-fetch-disabled")
    out = run_lisp(bin, tmp, "tls-ocsp-fetch-disabled",
        connect_prog(port, revca, ":ocsp :hard :ocsp-fetch false"), "--trusted")
    stop_server_ex("ocsp-fetch-disabled")
    ok_match("tls-ocsp-fetch-disabled", out, "\\(err :tls-ocsp ")

    port = pick_port()
    start_server_ex(port, revfetchbad, revfetchbadkey, "", "ocsp-fetch-revoked")
    out_hard = run_lisp(bin, tmp, "tls-ocsp-fetch-revoked-hard",
        connect_prog(port, revca, ":ocsp :hard"), "--trusted")
    out_soft = run_lisp(bin, tmp, "tls-ocsp-fetch-revoked-soft",
        connect_prog(port, revca, ":ocsp :soft"), "--trusted")
    stop_server_ex("ocsp-fetch-revoked")
    ok_match("tls-ocsp-fetch-revoked-hard", out_hard, "\\(err :tls-ocsp .*revoked")
    ok_match("tls-ocsp-fetch-revoked-soft", out_soft, "\\(err :tls-ocsp .*revoked")

    # Safe mode must not let a peer certificate's AIA URL bypass --allow-host.
    port = pick_port()
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-safe-fetch")
    out = run_lisp(bin, tmp, "tls-ocsp-safe-fetch",
        connect_prog(port, revca, ":ocsp :hard"),
        "--safe --allow-host localhost:" port " --allow-read " shq(revdir))
    stop_server_ex("ocsp-safe-fetch")
    ok_match("tls-ocsp-safe-fetch-disabled", out, "\\(err :tls-ocsp ")

    stop_responder("ocsp-responder")

    port = pick_port()
    start_server_ex(port, revfetch, revfetchkey, "", "ocsp-fetch-down")
    out_hard = run_lisp(bin, tmp, "tls-ocsp-fetch-down-hard",
        connect_prog(port, revca, ":ocsp :hard"), "--trusted")
    out_soft = run_lisp(bin, tmp, "tls-ocsp-fetch-down-soft",
        connect_prog(port, revca, ":ocsp :soft"), "--trusted")
    stop_server_ex("ocsp-fetch-down")
    ok_match("tls-ocsp-fetch-down-hard", out_hard, "\\(err :tls-ocsp ")
    ok_match("tls-ocsp-fetch-down-soft", out_soft, "^OK TLSv1\\.[23]")
    ok_match("tls-ocsp-fetch-down-soft-warns", RUN_ERR, "warning: TLS revocation data unavailable")

    # --- server-side stapling via openssl s_client -----------------------
    port = pick_port()
    server_prog = \
"(def info (tls/listen \"tls://127.0.0.1:" port "\" {:cert \"" revdir "/good-chain.pem\" :key \"" revsrvkey \
"\" :ocsp-response \"" revdir "/good.der\"}))\n" \
"(println \"LISTEN\" (get info :port))\n" \
"(def c (tls/accept (get info :stream)))\n" \
"(def b (u8-array 4096u64)) (sys.io/read c b 0u64 4096u64)\n" \
"(def body (str->u8 \"HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok\"))\n" \
"(sys.io/write c body 0u64 (len body))\n" \
"(tls/close c)\n" \
"(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "ocsp-staple-server")
    sleep_ms(300)
    out_sc = sh("printf 'GET / HTTP/1.0\\r\\n\\r\\n' | " shq(ossl) " s_client -connect 127.0.0.1:" port \
                " -CAfile " shq(revca) " -status 2>&1")
    wait_for_file(tmp "/ocsp-staple-server.out", "DONE", 5000)
    kill_pid(lisp_pid)
    ok_match("tls-server-staple-status", out_sc, "OCSP Response Status: successful")

    # The same staple must validate end-to-end in a Lisp client: signature
    # against the trusted CA, freshness, and a CertID matching the leaf. The
    # pair is in-process because a separate pristine client process against a
    # pristine listener dies with SIGPIPE on this tree, independent of stapling.
    prog = \
"(def info (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revdir "/good-chain.pem\" :key \"" revsrvkey \
"\" :ocsp-response \"" revdir "/good.der\"}))\n" \
"(def port (get info :port))\n" \
"(spawn (fn [] (def c (tls/accept (get info :stream))) (def b (u8-array 4096u64)) (sys.io/read c b 0u64 4096u64) (def body (str->u8 \"HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok\")) (sys.io/write c body 0u64 (len body)) (tls/close c)))\n" \
"(def cl (try-val (tls/connect (str \"tls://127.0.0.1:\" (to-str port)) {:ca \"" revca "\" :ocsp :hard :require-revocation true})))\n" \
"(println \"STAPLE-CLIENT\" (is-err? cl) (if (is-err? cl) (try-val cl) (tls/version cl)))\n" \
"(if (is-err? cl) nil (tls/close cl))\n"
    out = run_lisp(bin, tmp, "tls-server-staple-lisp-client", prog, "--trusted")
    ok("tls-server-staple-lisp-client-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-server-staple-lisp-client", out, "STAPLE-CLIENT false TLSv1\\.[23]")
    ok_not_match("tls-server-staple-lisp-client-warn", RUN_ERR, "warning: TLS revocation")

    # A self-issued leaf uses itself as the CertID issuer.
    out = run_lisp(bin, tmp, "tls-server-staple-selfsigned",
        "(def info (tls/listen \"tls://127.0.0.1:0\" {:cert \"" selfsrv "\" :key \"" selfsrvkey \
        "\" :ocsp-response \"" revdir "/selfsigned.der\"}))\n" \
        "(println \"SELF-SIGNED\" (get info :port))\n", "--trusted")
    ok("tls-server-staple-selfsigned-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-server-staple-selfsigned", out, "SELF-SIGNED [0-9]+")

    port = pick_port()
    server_prog = \
"(def info (tls/listen \"tls://127.0.0.1:" port "\" {:cert \"" revsrv "\" :key \"" revsrvkey "\"}))\n" \
"(println \"LISTEN\" (get info :port))\n" \
"(def c (tls/accept (get info :stream)))\n" \
"(def b (u8-array 4096u64)) (sys.io/read c b 0u64 4096u64)\n" \
"(def body (str->u8 \"HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok\"))\n" \
"(sys.io/write c body 0u64 (len body))\n" \
"(tls/close c)\n" \
"(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "ocsp-nostaple-server")
    sleep_ms(300)
    out_sc = sh("printf 'GET / HTTP/1.0\\r\\n\\r\\n' | " shq(ossl) " s_client -connect 127.0.0.1:" port \
                " -CAfile " shq(revca) " -status 2>&1")
    wait_for_file(tmp "/ocsp-nostaple-server.out", "DONE", 5000)
    kill_pid(lisp_pid)
    ok_match("tls-server-no-staple", out_sc, "OCSP response: no response sent")

    out = run_lisp(bin, tmp, "tls-ocsp-staple-revoked-file",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revbad "\" :key \"" \
        revbadkey "\" :ocsp-response \"" revdir "/revoked.der\"})))\n", "--trusted")
    ok_match("tls-server-rejects-revoked-staple", out, "\\(err :tls-context .*not good")

    # A fresh, good response for some other certificate must be rejected at
    # context creation. This one is cross-CA: the main test server chain has
    # no relationship to the revocation CA.
    out = run_lisp(bin, tmp, "tls-server-staple-mismatch-ca",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" tlsdir "/server-chain.pem" \
        "\" :key \"" srvkey "\" :ocsp-response \"" revdir "/good.der\"})))\n", "--trusted")
    ok("tls-server-staple-mismatch-ca-clean", RUN_RC == 1 && RUN_ERR == "",
       "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-server-rejects-mismatched-staple", out,
        "\\(err :tls-context .*does not cover the configured certificate")

    # Same issuer, different serial: fetch-good was issued by the revocation
    # CA, but good.der covers only the "good" leaf.
    out = run_lisp(bin, tmp, "tls-server-staple-wrong-serial",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revdir "/fetch-good-chain.pem" \
        "\" :key \"" revfetchkey "\" :ocsp-response \"" revdir "/good.der\"})))\n", "--trusted")
    ok_match("tls-server-rejects-wrong-serial-staple", out,
        "\\(err :tls-context .*does not cover the configured certificate")

    # A leaf-only :cert has no issuer to build the CertID from; fail closed and
    # tell the user to include the issuer chain.
    out = run_lisp(bin, tmp, "tls-server-staple-no-issuer",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revsrv "\" :key \"" \
        revsrvkey "\" :ocsp-response \"" revdir "/good.der\"})))\n", "--trusted")
    ok_match("tls-server-rejects-staple-without-issuer", out,
        "\\(err :tls-context .*issuer of the configured certificate")

    # Malformed files still fail on parse, before coverage is considered.
    write_file(revdir "/garbage.der", "not an OCSP response\n")
    out = run_lisp(bin, tmp, "tls-server-staple-malformed",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revdir "/good-chain.pem" \
        "\" :key \"" revsrvkey "\" :ocsp-response \"" revdir "/garbage.der\"})))\n", "--trusted")
    ok_match("tls-server-rejects-malformed-staple", out,
        "\\(err :tls-context .*malformed OCSP response file")

    # A response for the same leaf from a different issuer is not generated
    # here: openssl cannot mint one without a second CA whose subject matches
    # while its key differs, and faking the CertID would test nothing. The
    # cross-CA case above covers an issuer-name/key-hash mismatch.

    # --- option and safe-mode contracts ----------------------------------
    out = run_lisp(bin, tmp, "tls-require-revocation-source",
        "(println (try-val (tls/connect \"tls://localhost:1\" {:ca \"" revca \
        "\" :require-revocation true})))\n", "--trusted")
    ok_match("tls-require-revocation-needs-source", out, "\\(err :invalid-option ")

    # --- process-wide --require-revocation (N6.1) -----------------------
    # No staple/CRL: the CLI flag must force hard OCSP and fail.
    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "cli-rev-absent")
    out = run_lisp(bin, tmp, "tls-cli-revocation-absent",
        connect_prog(port, revca, ""), "--trusted --require-revocation")
    stop_server_ex("cli-rev-absent")
    ok_match("tls-cli-revocation-absent", out, "\\(err :tls-ocsp ")

    # A good CRL satisfies the flag without forcing OCSP.
    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "cli-rev-crl-good")
    out = run_lisp(bin, tmp, "tls-cli-revocation-crl-good",
        connect_prog(port, revca, ":crl \"" crl "\""), "--trusted --require-revocation")
    stop_server_ex("cli-rev-crl-good")
    ok_match("tls-cli-revocation-crl-good", out, "^OK TLSv1\\.[23]")
    ok_not_match("tls-cli-revocation-crl-good-warn", RUN_ERR, "warning: TLS revocation")

    # A revoked CRL entry still fails under the flag.
    port = pick_port()
    start_server_ex(port, revbad, revbadkey, "", "cli-rev-crl-bad")
    out = run_lisp(bin, tmp, "tls-cli-revocation-crl-bad",
        connect_prog(port, revca, ":crl \"" crl "\""), "--trusted --require-revocation")
    stop_server_ex("cli-rev-crl-bad")
    ok_match("tls-cli-revocation-crl-bad", out, "\\(err :tls-handshake ")

    # The flag upgrades :ocsp :soft to hard when no CRL is supplied.
    port = pick_port()
    start_server_ex(port, revsrv, revsrvkey, "", "cli-rev-soft")
    out = run_lisp(bin, tmp, "tls-cli-revocation-soft",
        connect_prog(port, revca, ":ocsp :soft"), "--trusted --require-revocation")
    stop_server_ex("cli-rev-soft")
    ok_match("tls-cli-revocation-soft-upgraded", out, "\\(err :tls-ocsp ")

    # Server-side client-cert verification needs a CRL under the flag.
    out = run_lisp(bin, tmp, "tls-cli-revocation-server-no-crl",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revsrv \
        "\" :key \"" revsrvkey "\" :ca \"" revca "\" :require-client-cert true})))\n",
        "--trusted --require-revocation")
    ok_match("tls-cli-revocation-server-needs-crl", out, "\\(err :invalid-option ")

    out = run_lisp(bin, tmp, "tls-cli-revocation-server-crl",
        "(def info (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revsrv \
        "\" :key \"" revsrvkey "\" :ca \"" revca "\" :crl \"" crl \
        "\" :require-client-cert true}))\n" \
        "(println \"LISTEN\" (get info :port))\n", "--trusted --require-revocation")
    ok("tls-cli-revocation-server-crl-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("tls-cli-revocation-server-crl", out, "LISTEN [0-9]+")

    out = sh_out(shq(bin) " --help")
    ok_match("tls-cli-revocation-help", out, "--require-revocation")

    out = run_lisp(bin, tmp, "tls-ocsp-response-client",
        "(println (try-val (tls/connect \"tls://localhost:1\" {:ca \"" revca \
        "\" :ocsp-response \"" revdir "/good.der\"})))\n", "--trusted")
    ok_match("tls-ocsp-response-client-rejected", out, "\\(err :invalid-option ")

    out = run_lisp(bin, tmp, "tls-require-revocation-server",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revsrv "\" :key \"" \
        revsrvkey "\" :require-revocation true})))\n", "--trusted")
    ok_match("tls-require-revocation-server-rejected", out, "\\(err :invalid-option ")

    out = run_lisp(bin, tmp, "tls-ocsp-safe-deny",
        "(println (try-val (tls/listen \"tls://127.0.0.1:0\" {:cert \"" revsrv "\" :key \"" \
        revsrvkey "\" :ocsp-response \"/etc/hosts\"})))\n",
        "--safe --allow-read " shq(revdir))
    ok_match("tls-ocsp-safe-path-denied", out, "\\(err :policy-denied ")

    # --- X.509 explicit policy matrix (N5.1-N5.5) ------------------------
    # Every fixture below is generated locally. The matrix exercises the
    # purpose check, X509_V_FLAG_X509_STRICT, chain depth 8, host
    # normalization, NEVER_CHECK_SUBJECT, and NO_PARTIAL_WILDCARDS.
    ok("tls-x509-matrix-ca", mx_ca())
    mxca = mxdir "/ca.pem"; mxcakey = mxdir "/ca.key"
    ok("tls-x509-issue-wrong-eku",
       mx_issue("wrongeku", "localhost", "DNS:localhost", "clientAuth",
                "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-wrong-ku",
       mx_issue("wrongku", "localhost", "DNS:localhost", "serverAuth",
                "dataEncipherment", ""))
    ok("tls-x509-issue-cn-only",
       mx_issue("cnonly", "localhost", "", "serverAuth",
                "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-wildcard",
       mx_issue("wild", "*.example.com", "DNS:*.example.com", "serverAuth",
                "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-partial-wildcard",
       mx_issue("partial", "f*.example.com", "DNS:f*.example.com", "serverAuth",
                "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-trailing-dot",
       mx_issue("tdot", "localhost", "DNS:localhost", "serverAuth",
                "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-idna",
       mx_issue("idna", "xn--bcher-kva.example", "DNS:xn--bcher-kva.example",
                "serverAuth", "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-ip",
       mx_issue("ipboth", "localhost", "DNS:localhost,IP:127.0.0.1,IP:::1",
                "serverAuth", "digitalSignature,keyEncipherment", ""))
    ok("tls-x509-issue-expired",
       mx_issue("expired", "localhost", "DNS:localhost", "serverAuth",
                "digitalSignature,keyEncipherment",
                "-startdate 20200101000000Z -enddate 20200102000000Z"))
    ok("tls-x509-issue-not-yet-valid",
       mx_issue("nyv", "localhost", "DNS:localhost", "serverAuth",
                "digitalSignature,keyEncipherment",
                "-startdate 20350101000000Z -enddate 20350102000000Z"))

    # Issuer with basicConstraints=CA:FALSE between the trusted root and the
    # leaf: the intermediate must be rejected as a CA.
    ok("tls-x509-issue-not-ca",
       mx_ca_cert("notca", "Not A CA", mxca, mxcakey, "CA:FALSE",
                  "digitalSignature,keyEncipherment"))
    ok("tls-x509-issue-leaf-under-not-ca",
       mx_leaf_from("notca-leaf", "leaf.example.com", "DNS:leaf.example.com",
                    mxdir "/notca.pem", mxdir "/notca.key"))

    # pathlen:0 root with a sub-CA underneath it.
    ok("tls-x509-pathlen-root",
       mx_self_ca("plroot", "Pathlen Root", "CA:TRUE,pathlen:0", ""))
    ok("tls-x509-pathlen-sub",
       mx_ca_cert("plsub", "Pathlen Sub CA", mxdir "/plroot.pem",
                  mxdir "/plroot.key", "CA:TRUE", "keyCertSign,cRLSign"))
    ok("tls-x509-pathlen-leaf",
       mx_leaf_from("plleaf", "deep.example.com", "DNS:deep.example.com",
                    mxdir "/plsub.pem", mxdir "/plsub.key"))

    # Name constraints: permitted;DNS:.example.com.
    ok("tls-x509-name-constraints-ca",
       mx_self_ca("ncca", "Constrained CA", "CA:TRUE",
                  "-addext " shq("nameConstraints=critical,permitted;DNS:.example.com")))
    ok("tls-x509-nc-ok",
       mx_leaf_from("ncok", "ok.example.com", "DNS:ok.example.com",
                    mxdir "/ncca.pem", mxdir "/ncca.key"))
    ok("tls-x509-nc-evil",
       mx_leaf_from("ncevil", "evil.test", "DNS:evil.test",
                    mxdir "/ncca.pem", mxdir "/ncca.key"))

    # Depth 8 accepts eight intermediate CAs above the leaf; nine is rejected.
    ok("tls-x509-depth-root", mx_self_ca("depthroot", "Depth Root", "CA:TRUE", ""))
    for (i = 1; i <= 9; i++) {
        prev = (i == 1) ? "depthroot" : "depthca" (i - 1)
        ok("tls-x509-depth-ca-" i,
           mx_ca_cert("depthca" i, "Depth CA " i,
                      mxdir "/" prev ".pem", mxdir "/" prev ".key",
                      "CA:TRUE", "keyCertSign,cRLSign"))
    }
    ok("tls-x509-depth-leaf-8",
       mx_leaf_from("depthleaf8", "deep.example.com", "DNS:deep.example.com",
                    mxdir "/depthca8.pem", mxdir "/depthca8.key"))
    ok("tls-x509-depth-leaf-9",
       mx_leaf_from("depthleaf9", "deep.example.com", "DNS:deep.example.com",
                    mxdir "/depthca9.pem", mxdir "/depthca9.key"))
    depth8chain = mxdir "/depth8-chain.pem"
    depth9chain = mxdir "/depth9-chain.pem"
    cmd = "cat " shq(mxdir "/depthca8.pem")
    for (i = 7; i >= 1; i--) cmd = cmd " " shq(mxdir "/depthca" i ".pem")
    system(cmd " > " shq(depth8chain))
    cmd = "cat " shq(mxdir "/depthca9.pem")
    for (i = 8; i >= 1; i--) cmd = cmd " " shq(mxdir "/depthca" i ".pem")
    system(cmd " > " shq(depth9chain))

    # Positive control: DNS + IPv4 + IPv6 SANs verify as before.
    x509_server_case("tls-x509-ipv4-san-accept", "ipv4", "127.0.0.1",
        mxdir "/ipboth.pem", mxdir "/ipboth.key", "", mxca,
        "tls://127.0.0.1:PORT", "", "ok")
    x509_server_case("tls-x509-ipv6-san-accept", "ipv6", "[::1]",
        mxdir "/ipboth.pem", mxdir "/ipboth.key", "", mxca,
        "tls://[::1]:PORT", "", "ok")

    # Leaf EKU / keyUsage.
    x509_server_case("tls-x509-wrong-eku-reject", "wrongeku", "127.0.0.1",
        mxdir "/wrongeku.pem", mxdir "/wrongeku.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"localhost\"", "reject")
    x509_server_case("tls-x509-wrong-ku-reject", "wrongku", "127.0.0.1",
        mxdir "/wrongku.pem", mxdir "/wrongku.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"localhost\"", "reject")

    # CA structure.
    x509_server_case("tls-x509-ca-false-reject", "notca", "127.0.0.1",
        mxdir "/notca-leaf.pem", mxdir "/notca-leaf.key", mxdir "/notca.pem", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"leaf.example.com\"", "reject")
    x509_server_case("tls-x509-pathlen-reject", "pathlen", "127.0.0.1",
        mxdir "/plleaf.pem", mxdir "/plleaf.key", mxdir "/plsub.pem",
        mxdir "/plroot.pem", "tls://127.0.0.1:PORT",
        ":server-name \"deep.example.com\"", "reject")

    # Name constraints.
    x509_server_case("tls-x509-nc-accept", "ncok", "127.0.0.1",
        mxdir "/ncok.pem", mxdir "/ncok.key", "", mxdir "/ncca.pem",
        "tls://127.0.0.1:PORT", ":server-name \"ok.example.com\"", "ok")
    x509_server_case("tls-x509-nc-reject", "ncevil", "127.0.0.1",
        mxdir "/ncevil.pem", mxdir "/ncevil.key", "", mxdir "/ncca.pem",
        "tls://127.0.0.1:PORT", ":server-name \"evil.test\"", "reject")

    # Validity window (deterministic openssl ca -startdate/-enddate).
    x509_server_case("tls-x509-expired-reject", "expired", "127.0.0.1",
        mxdir "/expired.pem", mxdir "/expired.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"localhost\"", "reject")
    x509_server_case("tls-x509-not-yet-valid-reject", "nyv", "127.0.0.1",
        mxdir "/nyv.pem", mxdir "/nyv.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"localhost\"", "reject")

    # SAN matching.
    x509_server_case("tls-x509-cn-only-reject", "cnonly", "127.0.0.1",
        mxdir "/cnonly.pem", mxdir "/cnonly.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"localhost\"", "reject")
    x509_server_case("tls-x509-wildcard-accept", "wildok", "127.0.0.1",
        mxdir "/wild.pem", mxdir "/wild.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"a.example.com\"", "ok")
    x509_server_case("tls-x509-wildcard-reject", "wildbad", "127.0.0.1",
        mxdir "/wild.pem", mxdir "/wild.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"a.b.example.com\"", "reject")
    x509_server_case("tls-x509-partial-wildcard-reject", "partial", "127.0.0.1",
        mxdir "/partial.pem", mxdir "/partial.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"foo.example.com\"", "reject")
    x509_server_case("tls-x509-trailing-dot-accept", "tdot", "[::]",
        mxdir "/tdot.pem", mxdir "/tdot.key", "", mxca,
        "tls://localhost.:PORT", "", "ok")
    x509_server_case("tls-x509-idna-punycode-accept", "idna", "127.0.0.1",
        mxdir "/idna.pem", mxdir "/idna.key", "", mxca,
        "tls://127.0.0.1:PORT", ":server-name \"xn--bcher-kva.example\"", "ok")

    # Unicode names are rejected before DNS/network: only IDNA/punycode is
    # accepted at this layer.
    out = run_lisp(bin, tmp, "x509-idna-raw-uri",
        "(println (try-val (tls/connect \"tls://bücher.example:1\" {:ca \"" \
        mxca "\"})))\n", "--trusted")
    ok_match("tls-x509-idna-raw-uri-reject", out, "\\(err :invalid-uri ")
    out = run_lisp(bin, tmp, "x509-idna-raw-server-name",
        "(println (try-val (tls/connect \"tls://127.0.0.1:1\" {:ca \"" mxca \
        "\" :server-name \"bücher.example\"})))\n", "--trusted")
    ok_match("tls-x509-idna-raw-server-name-reject", out, "\\(err :invalid-uri ")

    # Chain depth cap.
    x509_server_case("tls-x509-depth-8-accept", "depth8", "127.0.0.1",
        mxdir "/depthleaf8.pem", mxdir "/depthleaf8.key", depth8chain,
        mxdir "/depthroot.pem", "tls://127.0.0.1:PORT",
        ":server-name \"deep.example.com\"", "ok")
    x509_server_case("tls-x509-depth-9-reject", "depth9", "127.0.0.1",
        mxdir "/depthleaf9.pem", mxdir "/depthleaf9.key", depth9chain,
        mxdir "/depthroot.pem", "tls://127.0.0.1:PORT",
        ":server-name \"deep.example.com\"", "reject")

    # Server context purpose: a client certificate with only serverAuth EKU
    # must be rejected by a :require-client-cert listener.
    port = pick_port()
    server_prog = \
        "(def info (tls/listen \"tls://127.0.0.1:" port "\" {:cert \"" \
        mxdir "/ipboth.pem\" :key \"" mxdir "/ipboth.key\" :ca \"" mxca \
        "\" :require-client-cert true}))\n" \
        "(println \"LISTEN\")\n" \
        "(println \"REJECT\" (is-err? (tls/accept (get info :stream))))\n" \
        "(println \"DONE\")\n"
    lisp_pid = start_lisp_bg(server_prog, "x509-mtls-eku")
    sleep_ms(400)
    out_sc = sh("printf 'GET / HTTP/1.0\\r\\n\\r\\n' | " shq(ossl) " s_client -connect 127.0.0.1:" \
                port " -CAfile " shq(mxca) " -cert " shq(mxdir "/tdot.pem") \
                " -key " shq(mxdir "/tdot.key") " -quiet 2>&1")
    wait_for_file(tmp "/x509-mtls-eku.out", "DONE", 5000)
    out_srv = read_file(tmp "/x509-mtls-eku.out")
    kill_pid(lisp_pid)
    ok_match("tls-x509-client-purpose-reject", out_srv, "REJECT true")
    ok_match("tls-x509-client-purpose-alert", out_sc, /alert|error|certificate/i)

    # --- differential checks with openssl verify -------------------------
    # OpenSSL owns chain building and name-constraint enforcement; these
    # assertions pin the same accept/reject outcomes the PRISTINE policy must
    # produce. Divergences are recorded (and documented in docs/X509.md).
    ok("tls-x509-diff-wrong-eku",
       !openssl_verify(mxca, mxdir "/wrongeku.pem", "localhost", ""))
    ok("tls-x509-diff-wrong-ku",
       !openssl_verify(mxca, mxdir "/wrongku.pem", "localhost", ""))
    ok("tls-x509-diff-ca-false",
       !openssl_verify(mxca, mxdir "/notca-leaf.pem", "leaf.example.com",
                       mxdir "/notca.pem"))
    ok("tls-x509-diff-pathlen",
       !openssl_verify(mxdir "/plroot.pem", mxdir "/plleaf.pem",
                       "deep.example.com", mxdir "/plsub.pem"))
    ok("tls-x509-diff-nc-accept",
       openssl_verify(mxdir "/ncca.pem", mxdir "/ncok.pem", "ok.example.com", ""))
    ok("tls-x509-diff-nc-reject",
       !openssl_verify(mxdir "/ncca.pem", mxdir "/ncevil.pem", "evil.test", ""))
    ok("tls-x509-diff-expired",
       !openssl_verify(mxca, mxdir "/expired.pem", "localhost", ""))
    ok("tls-x509-diff-not-yet-valid",
       !openssl_verify(mxca, mxdir "/nyv.pem", "localhost", ""))
    ok("tls-x509-diff-wildcard-accept",
       openssl_verify(mxca, mxdir "/wild.pem", "a.example.com", ""))
    ok("tls-x509-diff-wildcard-reject",
       !openssl_verify(mxca, mxdir "/wild.pem", "a.b.example.com", ""))
    ok("tls-x509-diff-idna",
       openssl_verify(mxca, mxdir "/idna.pem", "xn--bcher-kva.example", ""))
    ok("tls-x509-diff-ipv4",
       openssl_verify_ip(mxca, mxdir "/ipboth.pem", "127.0.0.1"))
    ok("tls-x509-diff-ipv6",
       openssl_verify_ip(mxca, mxdir "/ipboth.pem", "::1"))
    ok("tls-x509-diff-depth-8",
       openssl_verify_depth(mxdir "/depthroot.pem", mxdir "/depthleaf8.pem",
                            "deep.example.com", depth8chain, 8))
    ok("tls-x509-diff-depth-9",
       !openssl_verify_depth(mxdir "/depthroot.pem", mxdir "/depthleaf9.pem",
                             "deep.example.com", depth9chain, 8))
    # Deliberate divergences, printed so the transcript records them:
    # OpenSSL's default X509_check_host allows partial wildcards and may fall
    # back to the subject CN on older versions; PRISTINE rejects both.
    if (openssl_verify(mxca, mxdir "/partial.pem", "foo.example.com", ""))
        print "note: openssl verify accepts partial wildcard foo.example.com (pristine rejects by policy)"
    if (openssl_verify(mxca, mxdir "/cnonly.pem", "localhost", ""))
        print "note: openssl verify accepts CN-only localhost (pristine rejects by policy)"
    if (openssl_verify(mxca, mxdir "/tdot.pem", "localhost.", ""))
        print "note: openssl verify accepts trailing-dot localhost. (pristine normalizes and accepts)"
    else
        print "note: openssl verify rejects trailing-dot localhost. (pristine normalizes and accepts)"

    finish()
}

function mtls_opts() {
    return "{:cert \"" srv "\" :key \"" srvkey "\" :ca \"" ca "\" :require-client-cert true}"
}

function pick_port(    p, tries) {
    srand()
    for (tries = 0; tries < 20; tries++) {
        p = 21000 + int(rand() * 20000)
        if (trim(sh("lsof -ti tcp:" p " 2>/dev/null")) == "") return p
    }
    return 21000 + int(rand() * 20000)
}

function start_server(port, extra,    cmd) {
    cmd = shq(ossl) " s_server -accept " port " -cert " shq(srv) " -key " shq(srvkey) \
          " -CAfile " shq(ca) " -www -quiet " extra " >" shq(tlsdir "/s_server.log") " 2>&1 & echo $! > " shq(tlsdir "/s_server.pid")
    system(cmd)
    sleep_ms(450)
}

function stop_server(    pid) {
    pid = trim(read_file(tlsdir "/s_server.pid"))
    if (pid != "") system("kill " pid " 2>/dev/null")
    system("rm -f " shq(tlsdir "/s_server.pid"))
}

function start_lisp_bg(prog, tag,    file, out, cmd) {
    file = tmp "/" tag ".lisp"
    out = tmp "/" tag ".out"
    write_file(file, prog)
    cmd = shq(bin) " --trusted " shq(file) " >" shq(out) " 2>&1 & echo $! > " shq(tmp "/" tag ".pid")
    system(cmd)
    sleep_ms(60)
    return trim(read_file(tmp "/" tag ".pid"))
}

function kill_pid(pid) {
    if (pid != "") system("kill " pid " 2>/dev/null")
}

function sleep_ms(ms) {
    system("sleep " sprintf("%.3f", ms / 1000.0))
}

function wait_for_file(path, re, timeout_ms,    waited) {
    waited = 0
    while (waited < timeout_ms) {
        if (read_file(path) ~ re) return 1
        sleep_ms(100)
        waited += 100
    }
    return 0
}

function client_program(ca, port, opts, extra,    req) {
    req = "GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n"
    return \
"(defn read-until-eof [s buf cap]\n" \
"  (loop [off 0u64]\n" \
"    (if (>= off cap) off\n" \
"      (let [k (sys.io/read s buf off (- cap off))]\n" \
"        (if (is-err? k) k (if (= k 0u64) off (recur (+ off k))))))))\n" \
"(def s (tls/connect \"tls://localhost:" port "\" " opts "))\n" \
"(println \"CLIENT\" (tls/version s) (tls/cipher s) (tls/verify-result s) (tls/peer-subject s) (tls/alpn s))\n" \
"(println \"ALPN\" (tls/alpn s))\n" \
"(println \"SPKI\" (tls/peer-spki-sha256 s))\n" \
"(def req (str->u8 \"" req "\"))\n" \
"(sys.io/write s req 0u64 (len req))\n" \
"(def buf (u8-array 8192u64))\n" \
"(def n (read-until-eof s buf 8192u64))\n" \
"(println \"BODY\" (u8->str buf n))\n" \
"(tls/close s)\n" \
"(println \"CLOSED\")\n"
}

# --- revocation helpers ---------------------------------------------------

function issue_cert(name, key, ext,    cmd) {
    cmd = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(key) \
          " -out " shq(revdir "/" name ".csr") " -subj " shq("/CN=localhost") " >/dev/null 2>&1 && " \
          shq(ossl) " ca -batch -notext -config " shq(revdir "/ca.cnf") \
          " -in " shq(revdir "/" name ".csr") " -out " shq(revdir "/" name ".pem") \
          " -extensions " ext " -days 2 >/dev/null 2>&1"
    return system(cmd) == 0
}

function gen_ocsp(cert, tag,    cmd) {
    cmd = shq(ossl) " ocsp -issuer " shq(revca) " -cert " shq(cert) \
          " -reqout " shq(revdir "/" tag ".req") " -no_nonce >/dev/null 2>&1 && " \
          shq(ossl) " ocsp -index " shq(revdir "/index.txt") " -CA " shq(revca) \
          " -rsigner " shq(revca) " -rkey " shq(revcakey) \
          " -reqin " shq(revdir "/" tag ".req") \
          " -respout " shq(revdir "/" tag ".der") " -ndays 1 >/dev/null 2>&1"
    return system(cmd) == 0
}

function connect_prog(port, ca, opts,    extra) {
    extra = (opts == "") ? "" : " " opts
    return "(def s (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\"" extra "})))\n" \
           "(if (is-err? s) (println (try-val s)) (do (println \"OK\" (tls/version s)) (tls/close s)))\n"
}

function cache_program(port, ca) {
    return "(defn one [i]\n" \
"  (def s (try-val (tls/connect \"tls://localhost:" port "\" {:ca \"" ca "\" :ocsp :hard})))\n" \
"  (println \"CONN\" i (is-err? s))\n" \
"  (if (is-err? s) nil (tls/close s)))\n" \
"(one 1)\n" \
"(one 2)\n" \
"(one 3)\n"
}

function start_server_ex(port, cert, key, extra, tag,    cmd) {
    cmd = shq(ossl) " s_server -accept " port " -cert " shq(cert) " -key " shq(key) \
          " -www -quiet " extra " >" shq(tlsdir "/s_server_" tag ".log") " 2>&1 & echo $! > " \
          shq(tlsdir "/s_server_" tag ".pid")
    system(cmd)
    sleep_ms(450)
}

function stop_server_ex(tag,    pid) {
    pid = trim(read_file(tlsdir "/s_server_" tag ".pid"))
    if (pid != "") system("kill " pid " 2>/dev/null")
    system("rm -f " shq(tlsdir "/s_server_" tag ".pid"))
}

function start_responder(port, tag,    cmd) {
    cmd = shq(ossl) " ocsp -port " port " -index " shq(revdir "/index.txt") \
          " -CA " shq(revca) " -rsigner " shq(revca) " -rkey " shq(revcakey) \
          " -nmin 5 >" shq(tlsdir "/" tag ".log") " 2>&1 & echo $! > " \
          shq(tlsdir "/" tag ".pid")
    system(cmd)
}

function stop_responder(tag,    pid) {
    pid = trim(read_file(tlsdir "/" tag ".pid"))
    if (pid != "") system("kill " pid " 2>/dev/null")
    system("rm -f " shq(tlsdir "/" tag ".pid"))
}

# --- X.509 policy matrix helpers -----------------------------------------
# One CA database under tmp/tls/matrix issues the leaf fixtures. Additional
# CAs (intermediate, pathlen, name constraints, depth) are signed with
# `openssl x509 -req`; no network access is used.

function mx_ca(    cmd) {
    system("mkdir -p " shq(mxdir "/newcerts"))
    write_file(mxdir "/index.txt", "")
    write_file(mxdir "/index.txt.attr", "unique_subject = no\n")
    write_file(mxdir "/serial", "3000\n")
    write_file(mxdir "/crlnumber", "3000\n")
    write_file(mxdir "/ca.cnf", "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\n" \
        "dir = " mxdir "\n" \
        "database = $dir/index.txt\n" \
        "new_certs_dir = $dir/newcerts\n" \
        "certificate = $dir/ca.pem\n" \
        "private_key = $dir/ca.key\n" \
        "serial = $dir/serial\n" \
        "crlnumber = $dir/crlnumber\n" \
        "default_md = sha256\n" \
        "default_days = 2\n" \
        "default_crl_days = 2\n" \
        "policy = policy_any\n" \
        "unique_subject = no\n" \
        "[ policy_any ]\n" \
        "commonName = supplied\n")
    cmd = shq(ossl) " req -x509 -newkey rsa:2048 -nodes -keyout " shq(mxdir "/ca.key") \
          " -out " shq(mxdir "/ca.pem") " -days 2 -subj " shq("/CN=Pristine Matrix CA") \
          " -addext " shq("basicConstraints=critical,CA:TRUE") \
          " -addext " shq("keyUsage=critical,keyCertSign,cRLSign") \
          " -addext " shq("subjectKeyIdentifier=hash") " >/dev/null 2>&1"
    return system(cmd) == 0
}

# Issue a leaf from the matrix CA database. `dates` is either empty (two
# days) or an explicit `-startdate ... -enddate ...` pair.
function mx_issue(tag, cn, san, eku, ku, dates,    ext, csr, key, pem, cmd) {
    key = mxdir "/" tag ".key"; csr = mxdir "/" tag ".csr"
    pem = mxdir "/" tag ".pem"; ext = mxdir "/" tag ".ext"
    write_file(ext, "[ leaf ]\n" \
        (san == "" ? "" : "subjectAltName=" san "\n") \
        (eku == "" ? "" : "extendedKeyUsage=" eku "\n") \
        "basicConstraints=critical,CA:FALSE\n" \
        (ku == "" ? "" : "keyUsage=critical," ku "\n") \
        "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    if (dates == "") dates = "-days 2"
    cmd = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(key) \
          " -out " shq(csr) " -subj " shq("/CN=" cn) " >/dev/null 2>&1 && " \
          shq(ossl) " ca -batch -notext -config " shq(mxdir "/ca.cnf") \
          " -in " shq(csr) " -out " shq(pem) " -extfile " shq(ext) \
          " -extensions leaf " dates " >/dev/null 2>&1"
    return system(cmd) == 0
}

# Create an intermediate/CA certificate signed by `ca`.
function mx_ca_cert(tag, cn, ca, cakey, basic, ku,    ext, csr, key, pem, cmd) {
    key = mxdir "/" tag ".key"; csr = mxdir "/" tag ".csr"
    pem = mxdir "/" tag ".pem"; ext = mxdir "/" tag ".ext"
    write_file(ext, "[ ca ]\nbasicConstraints=critical," basic "\n" \
        (ku == "" ? "" : "keyUsage=critical," ku "\n") \
        "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    cmd = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(key) \
          " -out " shq(csr) " -subj " shq("/CN=" cn) " >/dev/null 2>&1 && " \
          shq(ossl) " x509 -req -in " shq(csr) " -CA " shq(ca) " -CAkey " shq(cakey) \
          " -CAcreateserial -out " shq(pem) " -days 2 -extfile " shq(ext) \
          " -extensions ca >/dev/null 2>&1"
    return system(cmd) == 0
}

# Self-signed CA. `extras` carries additional -addext arguments.
function mx_self_ca(tag, cn, basic, extras,    cmd) {
    cmd = shq(ossl) " req -x509 -newkey rsa:2048 -nodes -keyout " shq(mxdir "/" tag ".key") \
          " -out " shq(mxdir "/" tag ".pem") " -days 2 -subj " shq("/CN=" cn) \
          " -addext " shq("basicConstraints=critical," basic) \
          " -addext " shq("keyUsage=critical,keyCertSign,cRLSign") \
          " -addext " shq("subjectKeyIdentifier=hash") " " extras " >/dev/null 2>&1"
    return system(cmd) == 0
}

# Issue a server leaf from an arbitrary CA (not the matrix database).
function mx_leaf_from(tag, cn, san, ca, cakey,    ext, csr, key, pem, cmd) {
    key = mxdir "/" tag ".key"; csr = mxdir "/" tag ".csr"
    pem = mxdir "/" tag ".pem"; ext = mxdir "/" tag ".ext"
    write_file(ext, "[ leaf ]\nsubjectAltName=" san "\nextendedKeyUsage=serverAuth\n" \
        "basicConstraints=critical,CA:FALSE\n" \
        "keyUsage=critical,digitalSignature,keyEncipherment\n" \
        "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    cmd = shq(ossl) " req -newkey rsa:2048 -nodes -keyout " shq(key) \
          " -out " shq(csr) " -subj " shq("/CN=" cn) " >/dev/null 2>&1 && " \
          shq(ossl) " x509 -req -in " shq(csr) " -CA " shq(ca) " -CAkey " shq(cakey) \
          " -CAcreateserial -out " shq(pem) " -days 2 -extfile " shq(ext) \
          " -extensions leaf >/dev/null 2>&1"
    return system(cmd) == 0
}

# Start s_server for one fixture, run a PRISTINE client, stop the server.
function x509_server_case(name, tag, bind, cert, key, chain, ca, uri, opts, expect,
                          port, pidfile, cmd, prog, out, pid) {
    port = pick_port()
    gsub(/PORT/, port, uri)
    pidfile = tlsdir "/x509_" tag ".pid"
    cmd = shq(ossl) " s_server -accept " bind ":" port " -cert " shq(cert) \
          " -key " shq(key) (chain == "" ? "" : " -cert_chain " shq(chain)) \
          " -CAfile " shq(ca) " -www -quiet >" shq(tlsdir "/x509_" tag ".log") \
          " 2>&1 & echo $! > " shq(pidfile)
    system(cmd)
    sleep_ms(450)
    prog = "(def s (try-val (tls/connect \"" uri "\" {:ca \"" ca "\"" \
           (opts == "" ? "" : " " opts) "})))\n" \
           "(if (is-err? s) (println (try-val s)) (println \"OK\" (tls/version s)))\n"
    out = run_lisp(bin, tmp, "x509_" tag, prog, "--trusted")
    pid = trim(read_file(pidfile))
    if (pid != "") system("kill " pid " 2>/dev/null")
    system("rm -f " shq(pidfile))
    if (expect == "ok") ok_match(name, out, "^OK TLSv1\\.[23]", out)
    else ok_match(name, out, "\\(err :tls-handshake ", out)
}

function openssl_verify(ca, cert, name, untrusted,    cmd) {
    cmd = shq(ossl) " verify -x509_strict -purpose sslserver -verify_hostname " \
          shq(name) " -CAfile " shq(ca) \
          (untrusted == "" ? "" : " -untrusted " shq(untrusted)) " " shq(cert) \
          " >/dev/null 2>&1"
    return system(cmd) == 0
}

function openssl_verify_ip(ca, cert, ip,    cmd) {
    cmd = shq(ossl) " verify -x509_strict -purpose sslserver -verify_ip " \
          shq(ip) " -CAfile " shq(ca) " " shq(cert) " >/dev/null 2>&1"
    return system(cmd) == 0
}

function openssl_verify_depth(ca, cert, name, untrusted, depth,    cmd) {
    cmd = shq(ossl) " verify -x509_strict -purpose sslserver -verify_depth " depth \
          " -verify_hostname " shq(name) " -CAfile " shq(ca) \
          " -untrusted " shq(untrusted) " " shq(cert) " >/dev/null 2>&1"
    return system(cmd) == 0
}
