// SPDX-License-Identifier: BUSL-1.1

package store

// Graph inventory queries stream rows without a count. Growing a single slice
// repeatedly copies all the preceding certificate records. Keep completed
// blocks in place, then copy them once into the caller's ordered result.
const graphRowBlockSize = 256

type graphRows[T any] struct {
	full [][]T
	tail []T
}

func (r *graphRows[T]) add(row T) {
	if len(r.tail) == graphRowBlockSize {
		r.full = append(r.full, r.tail)
		r.tail = make([]T, 0, graphRowBlockSize)
	}
	r.tail = append(r.tail, row)
}

func (r *graphRows[T]) rows() []T {
	if len(r.full) == 0 {
		return r.tail
	}
	result := make([]T, 0, len(r.full)*graphRowBlockSize+len(r.tail))
	for _, block := range r.full {
		result = append(result, block...)
	}
	return append(result, r.tail...)
}
