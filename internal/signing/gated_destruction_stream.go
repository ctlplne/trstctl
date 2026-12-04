// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

const (
	// Frames remain below the signer's existing 1 MiB gRPC receive limit.
	gatedDestroyEvidenceChunkBytes = 128 << 10
	// Public evidence is streamed to an unlinked local file, not held in key
	// process memory. The hard cap and two-stream bulkhead bound disk and CPU.
	gatedDestroyEvidenceMaxBytes = 512 << 20
	// A stream that stalls between frames, or runs past the overall bound, is
	// reaped so a vanished peer cannot hold one of the two stream slots and its
	// spool until the connection dies (C0561).
	gatedDestroyStreamIdleTimeout = 30 * time.Second
	gatedDestroyStreamMaxDuration = 10 * time.Minute
)

// recvBounded receives one frame, failing with DeadlineExceeded when no frame
// arrives within idle or the overall deadline passes. Returning from the
// handler cancels the stream context, which unblocks the abandoned Recv.
func recvBounded(ctx context.Context, stream signerpb.SignerService_GatedDestroyStreamServer, idle time.Duration, deadline time.Time) (*signerpb.GatedDestroyStreamRequest, error) {
	type result struct {
		frame *signerpb.GatedDestroyStreamRequest
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		f, err := stream.Recv()
		ch <- result{f, err}
	}()
	wait := idle
	if remaining := time.Until(deadline); remaining < wait {
		wait = remaining
	}
	if wait <= 0 {
		wait = time.Nanosecond
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.frame, r.err
	case <-timer.C:
		return nil, status.Error(codes.DeadlineExceeded, "gated destruction evidence stream idle or past its deadline")
	case <-ctx.Done():
		return nil, status.Error(codes.Canceled, "gated destruction stream canceled")
	}
}

// GatedDestroyStream receives public evidence in bounded frames. The temporary
// file is unlinked before receiving any bytes, so a crash cannot leave a
// plaintext evidence spool on disk. The signer hashes its exact bytes before
// asking the attached gate to verify them; no key operation precedes the gate.
func (s *Server) GatedDestroyStream(stream signerpb.SignerService_GatedDestroyStreamServer) error {
	if s.gatedDestroyStreams == nil || !s.gatedDestroyStreams.tryAcquire() {
		return status.Error(codes.ResourceExhausted, "gated destruction evidence stream at capacity")
	}
	defer s.gatedDestroyStreams.release()
	ctx := stream.Context()
	idle, maxDur := gatedDestroyStreamIdleTimeout, gatedDestroyStreamMaxDuration
	if s.gatedDestroyIdle > 0 {
		idle = s.gatedDestroyIdle
	}
	if s.gatedDestroyMax > 0 {
		maxDur = s.gatedDestroyMax
	}
	deadline := time.Now().Add(maxDur)
	first, err := recvBounded(ctx, stream, idle, deadline)
	if err != nil {
		if status.Code(err) == codes.DeadlineExceeded {
			return err
		}
		return status.Errorf(codes.InvalidArgument, "missing gated destruction stream header: %v", err)
	}
	if first.GetRequest() == nil || len(first.GetEvidenceChunk()) != 0 || len(first.GetRequest().GetSatisfactionEvidence()) != 0 {
		return status.Error(codes.InvalidArgument, "first frame must contain only command metadata")
	}
	req, err := gatedDestroyRequestFromProto(first.GetRequest())
	if err != nil {
		return err
	}
	spool, err := os.CreateTemp("", "trstctl-gated-destroy-evidence-")
	if err != nil {
		return status.Errorf(codes.Internal, "create bounded evidence spool: %v", err)
	}
	defer func() { _ = spool.Close() }()
	if err := os.Remove(spool.Name()); err != nil {
		return status.Errorf(codes.Internal, "unlink evidence spool: %v", err)
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return status.Error(codes.Canceled, "gated destruction stream canceled")
		}
		frame, err := recvBounded(ctx, stream, idle, deadline)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		chunk := frame.GetEvidenceChunk()
		if frame.GetRequest() != nil || len(chunk) == 0 || len(chunk) > gatedDestroyEvidenceChunkBytes {
			return status.Error(codes.InvalidArgument, "invalid gated destruction evidence frame")
		}
		total += int64(len(chunk))
		if total > gatedDestroyEvidenceMaxBytes {
			return status.Error(codes.ResourceExhausted, "gated destruction evidence exceeds bounded stream limit")
		}
		if _, err := spool.Write(chunk); err != nil {
			return status.Errorf(codes.Internal, "write evidence spool: %v", err)
		}
	}
	if total == 0 {
		return status.Error(codes.InvalidArgument, "missing gated destruction evidence")
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return status.Errorf(codes.Internal, "rewind evidence spool: %v", err)
	}
	digest := crypto.NewSHA256HMACDigest(nil)
	if _, err := io.Copy(digest, spool); err != nil {
		return status.Errorf(codes.Internal, "hash evidence spool: %v", err)
	}
	req.SatisfactionEvidenceDigest = digest.SHA256Sum()
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return status.Errorf(codes.Internal, "rewind verified evidence: %v", err)
	}
	decision, err := s.gatedDestroyWithEvidence(ctx, req, spool, s.destroyGatedKeyHandle, true)
	if err != nil {
		if errors.Is(err, ErrNoGatedDestroyer) {
			return status.Error(codes.Unimplemented, err.Error())
		}
		if status.Code(err) == codes.Unavailable {
			return err
		}
		return status.Errorf(codes.FailedPrecondition, "gated destroy stream: %v", err)
	}
	if err := stream.SendAndClose(&signerpb.GatedDestroyStreamResponse{
		Decision: gatedDestroyDecisionToProto(decision),
	}); err != nil {
		return fmt.Errorf("send gated destruction result: %w", err)
	}
	return nil
}

// Send the existing command fields once and the evidence in fixed frames.
// The client never raises the signer's per-message receive limit.
func (c *Client) gatedDestroyStream(ctx context.Context, req GatedDestroyRequest) (GatedDestroyDecision, error) {
	stream, err := c.svc.GatedDestroyStream(ctx)
	if err != nil {
		return GatedDestroyDecision{}, err
	}
	metadata := req
	metadata.SatisfactionEvidence = nil
	if err := stream.Send(&signerpb.GatedDestroyStreamRequest{Request: gatedDestroyRequestToProto(metadata)}); err != nil {
		return GatedDestroyDecision{}, err
	}
	for offset := 0; offset < len(req.SatisfactionEvidence); offset += gatedDestroyEvidenceChunkBytes {
		end := offset + gatedDestroyEvidenceChunkBytes
		if end > len(req.SatisfactionEvidence) {
			end = len(req.SatisfactionEvidence)
		}
		if err := stream.Send(&signerpb.GatedDestroyStreamRequest{
			EvidenceChunk: req.SatisfactionEvidence[offset:end],
		}); err != nil {
			return GatedDestroyDecision{}, err
		}
	}
	response, err := stream.CloseAndRecv()
	if err != nil {
		return GatedDestroyDecision{}, err
	}
	return gatedDestroyDecisionFromProto(response.GetDecision()), nil
}
