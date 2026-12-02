// SPDX-License-Identifier: BUSL-1.1
package windependents

import (
	"bytes"
	"encoding/xml"
	"errors"
)

// persistedIISPoolProvider checks the stored credential for one named pool.
// Attribute values stay in the caller's wipeable byte buffer.
func persistedIISPoolProvider(raw []byte, poolName string) (string, error) {
	if !validPoolName(poolName) {
		return "", errors.New("windows pool: invalid native pool name")
	}
	var escaped bytes.Buffer
	if err := xml.EscapeText(&escaped, []byte(poolName)); err != nil {
		return "", err
	}
	var stack [][]byte
	poolDepth, pools, models := -1, 0, 0
	provider := ""
	for offset := 0; offset < len(raw); {
		start := bytes.IndexByte(raw[offset:], '<')
		if start < 0 {
			break
		}
		offset += start
		if bytes.HasPrefix(raw[offset:], []byte("<!--")) {
			end := bytes.Index(raw[offset+4:], []byte("-->"))
			if end < 0 {
				return "", errors.New("windows pool: incomplete native configuration comment")
			}
			offset += 4 + end + 3
			continue
		}
		if bytes.HasPrefix(raw[offset:], []byte("<?")) {
			end := bytes.Index(raw[offset+2:], []byte("?>"))
			if end < 0 {
				return "", errors.New("windows pool: incomplete native configuration declaration")
			}
			offset += 2 + end + 2
			continue
		}
		if bytes.HasPrefix(raw[offset:], []byte("<!")) {
			return "", errors.New("windows pool: unsupported native configuration declaration")
		}
		end := bytes.IndexByte(raw[offset:], '>')
		if end < 0 {
			return "", errors.New("windows pool: incomplete native configuration element")
		}
		body := bytes.TrimSpace(raw[offset+1 : offset+end])
		offset += end + 1
		closing := len(body) > 0 && body[0] == '/'
		if closing {
			body = bytes.TrimSpace(body[1:])
		}
		selfClosing := len(body) > 0 && body[len(body)-1] == '/'
		if selfClosing {
			body = bytes.TrimSpace(body[:len(body)-1])
		}
		nameEnd := bytes.IndexAny(body, " \t\r\n")
		if nameEnd < 0 {
			nameEnd = len(body)
		}
		name := body[:nameEnd]
		if len(name) == 0 {
			return "", errors.New("windows pool: invalid native configuration element")
		}
		if closing {
			if len(stack) == 0 || !bytes.Equal(stack[len(stack)-1], name) {
				return "", errors.New("windows pool: mismatched native configuration element")
			}
			if poolDepth == len(stack)-1 {
				poolDepth = -1
			}
			stack = stack[:len(stack)-1]
			continue
		}
		parent := []byte(nil)
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		if bytes.Equal(name, []byte("add")) && bytes.Equal(parent, []byte("applicationPools")) {
			value, ok, err := iisXMLAttribute(body[nameEnd:], []byte("name"))
			if err != nil {
				return "", err
			}
			if ok && bytes.Equal(value, escaped.Bytes()) {
				pools++
				poolDepth = len(stack)
			}
		}
		if poolDepth >= 0 && len(stack) == poolDepth+1 && bytes.Equal(name, []byte("processModel")) {
			models++
			value, ok, err := iisXMLAttribute(body[nameEnd:], []byte("password"))
			if err != nil {
				return "", err
			}
			if !ok {
				return "", errors.New("windows pool: persisted credential is absent")
			}
			provider = persistedIISPasswordProviderBytes(value)
			if provider == "" {
				return "", errors.New("windows pool: persisted credential is not protected")
			}
		}
		if !selfClosing {
			stack = append(stack, name)
		} else if poolDepth == len(stack) {
			poolDepth = -1
		}
	}
	if len(stack) != 0 || pools != 1 || models != 1 || provider == "" {
		return "", errors.New("windows pool: persisted credential binding is incomplete or ambiguous")
	}
	return provider, nil
}

func iisXMLAttribute(element, wanted []byte) ([]byte, bool, error) {
	var result []byte
	found := false
	for len(element) > 0 {
		element = bytes.TrimLeft(element, " \t\r\n")
		if len(element) == 0 {
			break
		}
		keyEnd := bytes.IndexAny(element, "= \t\r\n")
		if keyEnd <= 0 {
			return nil, false, errors.New("windows pool: invalid native configuration attribute")
		}
		key := element[:keyEnd]
		element = bytes.TrimLeft(element[keyEnd:], " \t\r\n")
		if len(element) < 2 || element[0] != '=' {
			return nil, false, errors.New("windows pool: invalid native configuration attribute assignment")
		}
		element = bytes.TrimLeft(element[1:], " \t\r\n")
		if len(element) == 0 || (element[0] != '"' && element[0] != '\'') {
			return nil, false, errors.New("windows pool: invalid native configuration attribute delimiter")
		}
		quote := element[0]
		element = element[1:]
		end := bytes.IndexByte(element, quote)
		if end < 0 {
			return nil, false, errors.New("windows pool: incomplete native configuration attribute")
		}
		if bytes.Equal(key, wanted) {
			if found {
				return nil, false, errors.New("windows pool: duplicate native configuration attribute")
			}
			result, found = element[:end], true
		}
		element = element[end+1:]
	}
	return result, found, nil
}

func persistedIISPasswordProviderBytes(raw []byte) string {
	for _, provider := range []string{"IISWASOnlyAesProvider", "IISWASOnlyRsaProvider", "IISWASOnlyCngProvider"} {
		prefix := []byte("[enc:" + provider + ":")
		if len(raw) > len(prefix)+len(":enc]") && bytes.HasPrefix(raw, prefix) && bytes.HasSuffix(raw, []byte(":enc]")) {
			return provider
		}
	}
	return ""
}
