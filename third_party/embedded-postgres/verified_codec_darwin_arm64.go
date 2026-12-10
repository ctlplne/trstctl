// SPDX-License-Identifier: MIT
//go:build darwin && arm64 && cgo

package embeddedpostgres

/*
#cgo LDFLAGS: -lcompression
#include <compression.h>

// Each Go buffer is borrowed for this call only. The sizes report how many
// bytes remain after the decoder has advanced its private stream state.
static compression_status decodeXZChunk(compression_stream *stream,
        const uint8_t *src, size_t srcSize, uint8_t *dst, size_t dstSize) {
	stream->src_ptr = srcSize ? src : (const uint8_t *)"";
	stream->src_size = srcSize;
	stream->dst_ptr = dst;
	stream->dst_size = dstSize;
	compression_status status = compression_stream_process(stream, COMPRESSION_STREAM_FINALIZE);
	stream->src_ptr = NULL;
	stream->dst_ptr = NULL;
	return status;
}
*/
import "C"

import (
	"errors"
	"io"
	"unsafe"
)

type postgresXZReader struct {
	stream C.compression_stream
	input  []byte
	done   bool
}

func openPinnedPostgresXZ(archive []byte) (io.ReadCloser, error) {
	r := &postgresXZReader{input: archive}
	if C.compression_stream_init(&r.stream, C.COMPRESSION_STREAM_DECODE, C.COMPRESSION_LZMA) != C.COMPRESSION_STATUS_OK {
		return nil, errors.New("postgres XZ decoder initialization failed")
	}
	return r, nil
}

func (r *postgresXZReader) Read(dst []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	if len(dst) == 0 {
		return 0, nil
	}
	for {
		status := C.decodeXZChunk(&r.stream,
			(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(r.input))), C.size_t(len(r.input)),
			(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(dst))), C.size_t(len(dst)))
		consumed := len(r.input) - int(r.stream.src_size)
		written := len(dst) - int(r.stream.dst_size)
		r.input = r.input[consumed:]
		switch status {
		case C.COMPRESSION_STATUS_END:
			r.done = true
			if len(r.input) != 0 {
				return written, errors.New("trailing data in pinned postgres XZ stream")
			}
			return written, io.EOF
		case C.COMPRESSION_STATUS_OK:
			if written > 0 {
				return written, nil
			}
			if consumed == 0 {
				return 0, io.ErrUnexpectedEOF
			}
		default:
			return 0, errors.New("invalid pinned postgres XZ stream")
		}
	}
}

func (r *postgresXZReader) Close() error {
	r.done = true
	r.input = nil
	if C.compression_stream_destroy(&r.stream) != C.COMPRESSION_STATUS_OK {
		return errors.New("postgres XZ decoder cleanup failed")
	}
	return nil
}
