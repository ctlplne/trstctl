// SPDX-License-Identifier: BUSL-1.1

package windependents

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// taskXMLSegment keeps only a safe XML tag name and a digest of one UTF-16
// segment. Task actions may contain credentials, so no XML value or raw bytes
// survive the native BSTR lease or appear in a diagnostic.
type taskXMLSegment struct {
	tag    string
	digest [32]byte
	bytes  int
}

func taskXMLSegments(raw []byte) []taskXMLSegment {
	const maxSegments = 512
	var segments []taskXMLSegment
	for start := 0; start+1 < len(raw) && len(segments) < maxSegments; start += 2 {
		if raw[start] != '<' || raw[start+1] != 0 {
			continue
		}
		end := start + 2
		for end+1 < len(raw) && (raw[end] != '<' || raw[end+1] != 0) {
			end += 2
		}
		name := make([]byte, 0, 48)
		for pos := start + 2; pos+1 < end && len(name) < 64; pos += 2 {
			if raw[pos+1] != 0 {
				break
			}
			ch := raw[pos]
			if ch == '/' && len(name) == 0 {
				name = append(name, ch)
				continue
			}
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
				(ch >= '0' && ch <= '9') || ch == ':' || ch == '_' || ch == '-' || ch == '.' {
				name = append(name, ch)
				continue
			}
			break
		}
		if len(name) > 0 {
			digestEnd := end
			if name[0] == '/' {
				for close := start + 2; close+1 < end; close += 2 {
					if raw[close] != '>' || raw[close+1] != 0 {
						continue
					}
					whitespace := true
					for pos := close + 2; pos+1 < end; pos += 2 {
						if raw[pos+1] != 0 || (raw[pos] != ' ' && raw[pos] != '\t' && raw[pos] != '\r' && raw[pos] != '\n') {
							whitespace = false
							break
						}
					}
					if whitespace {
						digestEnd = close + 2
					}
					break
				}
			}
			segments = append(segments, taskXMLSegment{tag: string(name), digest: sha256.Sum256(raw[start:digestEnd]), bytes: end - start})
		}
		start = end - 2
	}
	return segments
}

// taskXMLConfigurationDigest binds every task definition segment except the
// registration descriptor that Task Scheduler writes from the separately bound
// object security descriptor. Closing-tag indentation is XML formatting only.
func taskXMLConfigurationDigest(raw []byte) [32]byte {
	segments := taskXMLSegments(raw)
	if len(segments) == 0 || len(segments) == 512 {
		return sha256.Sum256(raw)
	}
	hash := sha256.New()
	inRegistration := false
	for i := 0; i < len(segments); i++ {
		segment := segments[i]
		if segment.tag == "RegistrationInfo" {
			inRegistration = true
		}
		if inRegistration && segment.tag == "SecurityDescriptor" && i+1 < len(segments) &&
			segments[i+1].tag == "/SecurityDescriptor" {
			i++
			continue
		}
		_, _ = hash.Write(segment.digest[:])
		if segment.tag == "/RegistrationInfo" {
			inRegistration = false
		}
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func firstTaskXMLDifference(before, after []taskXMLSegment) string {
	count := min(len(before), len(after))
	for i := range count {
		if before[i].digest != after[i].digest {
			return fmt.Sprintf("segment=%d before_tag=%s after_tag=%s bytes=%d/%d segments=%d/%d before_tags=%s after_tags=%s",
				i, before[i].tag, after[i].tag, before[i].bytes, after[i].bytes, len(before), len(after),
				taskXMLTagNames(before), taskXMLTagNames(after))
		}
	}
	if len(before) != len(after) {
		return fmt.Sprintf("segment=%d segments=%d/%d before_tags=%s after_tags=%s", count, len(before), len(after),
			taskXMLTagNames(before), taskXMLTagNames(after))
	}
	return "same segments"
}

func taskXMLTagNames(segments []taskXMLSegment) string {
	var names strings.Builder
	for _, segment := range segments {
		if names.Len()+len(segment.tag)+1 > 2048 {
			break
		}
		if names.Len() > 0 {
			names.WriteByte('|')
		}
		names.WriteString(segment.tag)
	}
	return names.String()
}
