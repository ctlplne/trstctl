// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

const (
	// Frames stay well below the signer's 1 MiB message limit.
	artifactStreamChunkBytes = 128 << 10
	// ArtifactStreamMaxBytes bounds one streamed artifact body. An event is at
	// most 1 MiB, so one audit record and its envelope fit with room to spare.
	ArtifactStreamMaxBytes = 2 << 20
	// A streamed body is held in memory until it is signed, so two at a time.
	artifactStreamSlots       = 2
	artifactStreamIdleTimeout = 30 * time.Second
	artifactStreamMaxDuration = 2 * time.Minute
)

// artifactStreamLimiter returns this server's stream bulkhead.
func (s *Server) artifactStreamLimiter() *limiter {
	s.artifactStreamOnce.Do(func() { s.artifactStreamSlots = newLimiter(artifactStreamSlots) })
	return s.artifactStreamSlots
}

// recvArtifactFrame receives one frame or fails when the peer stalls.
func recvArtifactFrame(ctx context.Context, stream signerpb.SignerService_SignArtifactStreamServer, deadline time.Time) (*signerpb.SignArtifactStreamRequest, error) {
	type result struct {
		frame *signerpb.SignArtifactStreamRequest
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		frame, err := stream.Recv()
		ch <- result{frame, err}
	}()
	wait := artifactStreamIdleTimeout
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
		return nil, status.Error(codes.DeadlineExceeded, "artifact stream idle or past its deadline")
	case <-ctx.Done():
		return nil, status.Error(codes.Canceled, "artifact stream canceled")
	}
}

// SignArtifactStream signs an artifact body that arrives in frames. Admission
// is SignArtifact's: the same kind, authority and key checks run on the whole
// body. The answer leaves the body out of the compact signature.
func (s *Server) SignArtifactStream(stream signerpb.SignerService_SignArtifactStreamServer) error {
	slots := s.artifactStreamLimiter()
	if !slots.tryAcquire() {
		return status.Error(codes.ResourceExhausted, "artifact stream at capacity")
	}
	defer slots.release()
	ctx := stream.Context()
	deadline := time.Now().Add(artifactStreamMaxDuration)
	first, err := recvArtifactFrame(ctx, stream, deadline)
	if err != nil {
		if status.Code(err) == codes.DeadlineExceeded {
			return err
		}
		return status.Errorf(codes.InvalidArgument, "missing artifact stream header: %v", err)
	}
	if first.GetRequest() == nil || len(first.GetPayloadChunk()) != 0 || len(first.GetRequest().GetPayload()) != 0 {
		return status.Error(codes.InvalidArgument, "first frame must contain only the request, with no payload")
	}
	var body bytes.Buffer
	for {
		frame, err := recvArtifactFrame(ctx, stream, deadline)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		chunk := frame.GetPayloadChunk()
		if frame.GetRequest() != nil || len(chunk) == 0 || len(chunk) > artifactStreamChunkBytes {
			return status.Error(codes.InvalidArgument, "invalid artifact payload frame")
		}
		if body.Len()+len(chunk) > ArtifactStreamMaxBytes {
			return status.Error(codes.ResourceExhausted, "artifact exceeds the streamed size limit")
		}
		body.Write(chunk)
	}
	header := first.GetRequest()
	header.Payload = body.Bytes()
	req, err := artifactSignRequestFromProto(header)
	if err != nil {
		return err
	}
	result, err := s.signArtifact(ctx, req)
	if err != nil {
		if errors.Is(err, ErrNoArtifactSigner) {
			return status.Error(codes.Unimplemented, err.Error())
		}
		return status.Errorf(codes.FailedPrecondition, "sign artifact: %v", err)
	}
	detached, err := detachArtifactSignature(result.Signature, req.Payload)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "sign artifact: %v", err)
	}
	result.Signature = detached
	response, err := artifactSignatureToProto(result)
	if err != nil {
		return err
	}
	return stream.SendAndClose(&signerpb.SignArtifactStreamResponse{Result: response})
}

// detachArtifactSignature removes the body from a compact signature over
// payload. Only a kind signed as "<header>.<body>.<signature>" can be streamed.
func detachArtifactSignature(compact, payload []byte) ([]byte, error) {
	parts := strings.Split(string(compact), ".")
	if len(parts) != 3 || parts[1] != base64.RawURLEncoding.EncodeToString(payload) {
		return nil, errors.New("this artifact kind is not signed in a form that can be streamed")
	}
	return []byte(parts[0] + ".." + parts[2]), nil
}

// attachArtifactSignature puts the caller's own body back into a detached
// signature. Whoever uses the result verifies it, which is what proves the
// signer signed this body and no other.
func attachArtifactSignature(detached, payload []byte) ([]byte, error) {
	parts := strings.Split(string(detached), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] != "" || parts[2] == "" {
		return nil, errors.New("signing: the signer's streamed answer is not a detached signature")
	}
	return []byte(parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + parts[2]), nil
}

// signArtifactStream sends a large artifact body in frames.
func (c *Client) signArtifactStream(ctx context.Context, req ArtifactSignRequest) (ArtifactSignature, error) {
	if len(req.Payload) > ArtifactStreamMaxBytes {
		return ArtifactSignature{}, errors.New("signing: the artifact exceeds the streamed size limit")
	}
	stream, err := c.svc.SignArtifactStream(ctx)
	if err != nil {
		return ArtifactSignature{}, err
	}
	header := req
	header.Payload = nil
	if err := stream.Send(&signerpb.SignArtifactStreamRequest{Request: artifactSignRequestToProto(header)}); err != nil {
		return ArtifactSignature{}, err
	}
	for offset := 0; offset < len(req.Payload); offset += artifactStreamChunkBytes {
		end := min(offset+artifactStreamChunkBytes, len(req.Payload))
		if err := stream.Send(&signerpb.SignArtifactStreamRequest{PayloadChunk: req.Payload[offset:end]}); err != nil {
			return ArtifactSignature{}, err
		}
	}
	response, err := stream.CloseAndRecv()
	if err != nil {
		return ArtifactSignature{}, err
	}
	result, err := artifactSignatureFromProto(response.GetResult())
	if err != nil {
		return ArtifactSignature{}, err
	}
	result.Signature, err = attachArtifactSignature(result.Signature, req.Payload)
	return result, err
}
