//
//  CodecBuiltins.swift
//  Pristine
//
//  System-zlib codecs. All operations are one-shot over u8 ByteBufs; the
//  decompressor grows its output in bounded chunks and enforces an explicit
//  max-output limit *while* inflating, so a compressed bomb cannot allocate
//  without bound when a limit is supplied.
//

import CZlib
import CZstd
import CLz4

private struct CodecFailure: Error {
    let message: String
}

private let codecChunkSize = 64 * 1024
private let zlibAutoWindowBits: Int32 = 15 + 32 // zlib or gzip

private func u8Buffer(_ v: Val) -> ByteBufObj? {
    guard let b = v.obj as? ByteBufObj, b.elemType == .u8 else { return nil }
    return b
}

private func makeByteBuf(_ src: UnsafePointer<UInt8>, _ count: Int) -> ByteBufObj {
    let out = ByteBufObj(elemType: .u8, count: count)
    if count > 0 {
        out.ptr.copyMemory(from: src, byteCount: count)
    }
    return out
}

private func zlibCompress( // scan:allow function-length cold codec implementation; split is a readability follow-up
    _ src: ByteBufObj,
    level: Int32,
    gzip: Bool,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    guard level >= -1 && level <= 9 else {
        return .failure(CodecFailure(message: "compression level must be between -1 and 9"))
    }
    var strm = z_stream()
    let windowBits = gzip ? Int32(15 + 16) : Int32(15)
    let initRC = deflateInit2_(
        &strm, level, Z_DEFLATED, windowBits, 8, Z_DEFAULT_STRATEGY,
        ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)
    )
    guard initRC == Z_OK else {
        return .failure(CodecFailure(message: "deflateInit2 failed (\(initRC))"))
    }
    defer { deflateEnd(&strm) }

    let bound = Int(deflateBound(&strm, uLong(src.len)))
    if let maxOutput, bound > maxOutput {
        return .failure(CodecFailure(message: "compressed output bound \(bound) exceeds max-output \(maxOutput)"))
    }

    var capacity = max(bound, 64)
    var out = UnsafeMutablePointer<UInt8>.allocate(capacity: capacity)
    defer { out.deallocate() }

    var failure: String? = nil
    src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
        strm.next_in = UnsafeMutablePointer(mutating: inPtr)
        strm.avail_in = uInt(src.len)
        strm.next_out = out
        strm.avail_out = uInt(capacity)

        while true {
            let rc = deflate(&strm, Z_FINISH)
            if rc == Z_STREAM_END { break }
            if rc == Z_OK {
                let used = capacity - Int(strm.avail_out)
                let nextCapacity = capacity * 2
                if let maxOutput, nextCapacity > maxOutput {
                    failure = "compressed output exceeds max-output \(maxOutput)"
                    return
                }
                let next = UnsafeMutablePointer<UInt8>.allocate(capacity: nextCapacity) // scan:allow DOD17 zlib output growth allocates one larger scratch buffer; reusing a private pointer is the codec ownership model
                next.moveInitialize(from: out, count: used)
                out.deallocate()
                out = next
                capacity = nextCapacity
                strm.next_out = out.advanced(by: used)
                strm.avail_out = uInt(capacity - used)
                continue
            }
            failure = "deflate failed (\(rc))"
            return
        }
    }
    if let failure { return .failure(CodecFailure(message: failure)) }

    let produced = capacity - Int(strm.avail_out)
    return .success(makeByteBuf(out, produced))
}

private func zlibDecompress( // scan:allow function-length cold codec implementation; split is a readability follow-up
    _ src: ByteBufObj,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    if let maxOutput, maxOutput < 0 {
        return .failure(CodecFailure(message: "max-output must be >= 0"))
    }
    var strm = z_stream()
    let initRC = inflateInit2_(
        &strm, zlibAutoWindowBits, ZLIB_VERSION,
        Int32(MemoryLayout<z_stream>.size)
    )
    guard initRC == Z_OK else {
        return .failure(CodecFailure(message: "inflateInit2 failed (\(initRC))"))
    }
    defer { inflateEnd(&strm) }

    var result: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: codecChunkSize)
    var failure: String? = nil
    var finished = false

    src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
        strm.next_in = UnsafeMutablePointer(mutating: inPtr)
        strm.avail_in = uInt(src.len)

        while true {
            var rc: Int32 = Z_OK
            var produced = 0
            chunk.withUnsafeMutableBufferPointer { outBuf in
                strm.next_out = outBuf.baseAddress
                strm.avail_out = uInt(codecChunkSize)
                rc = inflate(&strm, Z_NO_FLUSH)
                produced = codecChunkSize - Int(strm.avail_out)
            }

            if produced > 0 {
                if let maxOutput, result.count + produced > maxOutput {
                    failure = "decompressed output exceeds max-output \(maxOutput)"
                    return
                }
                result.append(contentsOf: chunk.prefix(produced))
            }

            if rc == Z_STREAM_END {
                finished = true
                return
            }
            if rc == Z_NEED_DICT {
                failure = "compressed stream requires a dictionary"
                return
            }
            if rc != Z_OK && rc != Z_BUF_ERROR {
                failure = strm.msg.map { swiftString(cString: $0) } ?? "inflate failed (\(rc))"
                return
            }
            if produced == 0 {
                failure = strm.avail_in == 0
                    ? "truncated compressed stream"
                    : "inflate made no progress"
                return
            }
        }
    }
    if let failure { return .failure(CodecFailure(message: failure)) }
    if !finished { return .failure(CodecFailure(message: "truncated compressed stream")) }
    return .success(makeByteBuf(result, result.count))
}

private func makeByteBuf(_ bytes: [UInt8], _ count: Int) -> ByteBufObj {
    let out = ByteBufObj(elemType: .u8, count: count)
    if count > 0 {
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                out.ptr.copyMemory(from: base, byteCount: count)
            }
        }
    }
    return out
}

private func zstdCompress(
    _ src: ByteBufObj,
    level: Int32,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    let bound = Int(ZSTD_compressBound(src.len))
    guard bound > 0 else { return .failure(CodecFailure(message: "zstd compression bound overflow")) }
    if let maxOutput, bound > maxOutput {
        return .failure(CodecFailure(message: "compressed output bound \(bound) exceeds max-output \(maxOutput)"))
    }
    let capacity = max(bound, 64)
    var out = [UInt8](repeating: 0, count: capacity)
    let result: Int = out.withUnsafeMutableBytes { outRaw -> Int in
        guard let outPtr = outRaw.baseAddress else { return 0 }
        return src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
            ZSTD_compress(outPtr, capacity, inPtr, src.len, level)
        }
    }
    if ZSTD_isError(result) != 0 {
        return .failure(CodecFailure(message: swiftString(cString: ZSTD_getErrorName(result))))
    }
    return .success(makeByteBuf(out, result))
}

private func zstdDecompress(
    _ src: ByteBufObj,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    if let maxOutput, maxOutput < 0 {
        return .failure(CodecFailure(message: "max-output must be >= 0"))
    }
    guard let stream = ZSTD_createDStream() else {
        return .failure(CodecFailure(message: "ZSTD_createDStream failed"))
    }
    defer { ZSTD_freeDStream(stream) }
    let initRC = ZSTD_initDStream(stream)
    guard ZSTD_isError(initRC) == 0 else {
        return .failure(CodecFailure(message: "ZSTD_initDStream failed"))
    }

    var result: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: codecChunkSize)
    var failure: String? = nil
    var finished = false

    src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
        var input = ZSTD_inBuffer(src: inPtr, size: src.len, pos: 0)
        while true {
            var produced = 0
            var hint: Int = 0
            chunk.withUnsafeMutableBytes { outRaw in // scan:allow DOD21 per-chunk withUnsafeMutableBytes is the C streaming API boundary
                var output = ZSTD_outBuffer(dst: outRaw.baseAddress, size: codecChunkSize, pos: 0)
                hint = ZSTD_decompressStream(stream, &output, &input)
                produced = output.pos
            }
            if ZSTD_isError(hint) != 0 {
                failure = swiftString(cString: ZSTD_getErrorName(hint))
                return
            }
            if produced > 0 {
                if let maxOutput, result.count + produced > maxOutput {
                    failure = "decompressed output exceeds max-output \(maxOutput)"
                    return
                }
                result.append(contentsOf: chunk.prefix(produced))
            }
            if hint == 0 {
                finished = true
                return
            }
            if produced == 0 && input.pos >= input.size {
                failure = "truncated zstd stream"
                return
            }
            if produced == 0 && input.pos < input.size {
                failure = "zstd decompressor made no progress"
                return
            }
        }
    }
    if let failure { return .failure(CodecFailure(message: failure)) }
    if !finished { return .failure(CodecFailure(message: "truncated zstd stream")) }
    return .success(makeByteBuf(result, result.count))
}

private func lz4Compress(
    _ src: ByteBufObj,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    let bound = Int(LZ4F_compressFrameBound(src.len, nil))
    guard bound > 0 else { return .failure(CodecFailure(message: "lz4 compression bound overflow")) }
    if let maxOutput, bound > maxOutput {
        return .failure(CodecFailure(message: "compressed output bound \(bound) exceeds max-output \(maxOutput)"))
    }
    var out = [UInt8](repeating: 0, count: max(bound, 64))
    let outCapacity = out.count
    let result: Int = out.withUnsafeMutableBytes { outRaw -> Int in
        guard let outPtr = outRaw.baseAddress else { return 0 }
        return src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
            LZ4F_compressFrame(outPtr, outCapacity, inPtr, src.len, nil)
        }
    }
    if LZ4F_isError(result) != 0 {
        return .failure(CodecFailure(message: swiftString(cString: LZ4F_getErrorName(result))))
    }
    return .success(makeByteBuf(out, result))
}

private func lz4Decompress( // scan:allow function-length cold codec implementation; split is a readability follow-up
    _ src: ByteBufObj,
    maxOutput: Int?
) -> Result<ByteBufObj, CodecFailure> {
    if let maxOutput, maxOutput < 0 {
        return .failure(CodecFailure(message: "max-output must be >= 0"))
    }
    var context: LZ4F_decompressionContext_t?
    let createRC = LZ4F_createDecompressionContext(&context, UInt32(LZ4F_VERSION))
    guard LZ4F_isError(createRC) == 0, let context else {
        return .failure(CodecFailure(message: "LZ4F_createDecompressionContext failed"))
    }
    defer { LZ4F_freeDecompressionContext(context) }

    var result: [UInt8] = []
    var chunk = [UInt8](repeating: 0, count: codecChunkSize)
    var offset = 0
    var failure: String? = nil
    var finished = false

    while true {
        var produced = 0
        var consumed = 0
        var rc: Int = 1
        src.ptr.withMemoryRebound(to: UInt8.self, capacity: max(src.len, 1)) { inPtr in
            chunk.withUnsafeMutableBytes { outRaw in // scan:allow DOD21 per-chunk withUnsafeMutableBytes is the C streaming API boundary
                var dstSize = codecChunkSize
                var srcSize = src.len - offset
                rc = LZ4F_decompress(
                    context, outRaw.baseAddress, &dstSize,
                    inPtr.advanced(by: offset), &srcSize, nil
                )
                produced = dstSize
                consumed = srcSize
            }
        }
        if LZ4F_isError(rc) != 0 {
            failure = swiftString(cString: LZ4F_getErrorName(rc))
            break
        }
        offset += consumed
        if produced > 0 {
            if let maxOutput, result.count + produced > maxOutput {
                failure = "decompressed output exceeds max-output \(maxOutput)"
                break
            }
            result.append(contentsOf: chunk.prefix(produced))
        }
        if rc == 0 {
            finished = true
            break
        }
        if produced == 0 && consumed == 0 {
            failure = offset >= src.len ? "truncated lz4 frame" : "lz4 decompressor made no progress"
            break
        }
    }
    if let failure { return .failure(CodecFailure(message: failure)) }
    if !finished { return .failure(CodecFailure(message: "truncated lz4 frame")) }
    return .success(makeByteBuf(result, result.count))
}

extension VM {
    func registerCodecBuiltins() {
        registerModule(namespace: "codec", [
            ("deflate", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/deflate expects (u8-buf [, level])"))
                }
                let level = Int32(argc >= 2 ? argv[1].asI64 : 6)
                switch zlibCompress(src, level: level, gzip: false, maxOutput: nil) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("gzip", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/gzip expects (u8-buf [, level])"))
                }
                let level = Int32(argc >= 2 ? argv[1].asI64 : 6)
                switch zlibCompress(src, level: level, gzip: true, maxOutput: nil) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("inflate", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/inflate expects (u8-buf [, max-output])"))
                }
                let limit = argc >= 2 ? Int(argv[1].asI64) : (task.vm.policy.safe ? task.vm.policy.maxDecodedBytes : nil)
                switch zlibDecompress(src, maxOutput: limit) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("gunzip", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/gunzip expects (u8-buf [, max-output])"))
                }
                let limit = argc >= 2 ? Int(argv[1].asI64) : (task.vm.policy.safe ? task.vm.policy.maxDecodedBytes : nil)
                switch zlibDecompress(src, maxOutput: limit) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("zstd", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/zstd expects (u8-buf [, level])"))
                }
                let level = Int32(argc >= 2 ? argv[1].asI64 : 3)
                switch zstdCompress(src, level: level, maxOutput: nil) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("unzstd", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/unzstd expects (u8-buf [, max-output])"))
                }
                let limit = argc >= 2 ? Int(argv[1].asI64) : (task.vm.policy.safe ? task.vm.policy.maxDecodedBytes : nil)
                switch zstdDecompress(src, maxOutput: limit) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("lz4", { task, argc, argv in
                guard argc == 1, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/lz4 expects (u8-buf)"))
                }
                switch lz4Compress(src, maxOutput: nil) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("unlz4", { task, argc, argv in
                guard argc >= 1, argc <= 2, let src = u8Buffer(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "codec/unlz4 expects (u8-buf [, max-output])"))
                }
                let limit = argc >= 2 ? Int(argv[1].asI64) : (task.vm.policy.safe ? task.vm.policy.maxDecodedBytes : nil)
                switch lz4Decompress(src, maxOutput: limit) {
                case .success(let out): return (.done, .obj(out))
                case .failure(let err): return (.done, task.vm.makeErr("codec-error", err.message))
                }
            }),
            ("zlib-version", { _, _, _ in
                let version = swiftString(cString: zlibVersion())
                return (.done, .obj(StrObj(version)))
            })
        ])
    }
}
