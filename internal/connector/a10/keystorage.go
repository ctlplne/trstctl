// SPDX-License-Identifier: BUSL-1.1

package a10

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var _ connector.KeyStorageReader = (*Connector)(nil)

// An A10 names no property for where one key is held. Its client-SSL template
// has hsm-type and template-hsm, which say that the template's keys are in an
// HSM
// (https://documentation.a10networks.com/ACOS-Docs/axapi/702/slb_template_client_ssl.html).
// The hint works in one direction only: a template that sets neither says
// nothing, and is delivered to as before.

// ReadKeyStorage reads whether the client-SSL template named target names an
// HSM. It changes nothing.
func (c *Connector) ReadKeyStorage(ctx context.Context, sb connector.Sandbox, target string) (connector.KeyReading, error) {
	s, done, err := c.open(ctx, sb)
	if err != nil {
		return connector.KeyReading{}, err
	}
	defer done()
	return s.keyStorage(target)
}

func (s *session) keyStorage(template string) (connector.KeyReading, error) {
	reading := connector.KeyReading{Storage: connector.KeyNone, Device: connector.PlainKeyName(s.c.host),
		Binding: connector.PlainKeyName("the client-SSL template " + template)}
	data, err := s.json(http.MethodGet, templatePath+"/"+url.PathEscape(template), nil)
	defer secret.Wipe(data)
	var status *statusError
	switch {
	case isStatus(err, http.StatusNotFound):
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadNotFound
		return reading, nil
	case errors.As(err, &status) && status.code == http.StatusForbidden:
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadForbidden
		return reading, nil
	case err != nil:
		return reading, fmt.Errorf("a10: read client-ssl template %q: %w", template, err)
	}
	var out struct {
		ClientSSL *struct {
			HSMType     string  `json:"hsm-type"`
			TemplateHSM string  `json:"template-hsm"`
			List        []entry `json:"certificate-list"`
		} `json:"client-ssl"`
	}
	if json.Unmarshal(data, &out) != nil || out.ClientSSL == nil {
		reading.Storage, reading.Why = connector.KeyUnknown, connector.KeyReadFailed
		return reading, nil
	}
	if at, err := ours(out.ClientSSL.List, template); err == nil && at >= 0 {
		reading.Object = connector.PlainKeyName(out.ClientSSL.List[at].text("key"))
	}
	switch {
	case out.ClientSSL.HSMType != "" || out.ClientSSL.TemplateHSM != "":
		reading.Storage, reading.Said = connector.KeyHardware, connector.KeyInHardwareHSM
	case len(out.ClientSSL.List) > 0:
		reading.Storage = connector.KeySoftware
	}
	return reading, nil
}

func (s *session) refuseKeyChange(template string, softwareAllowed bool) error {
	reading, err := s.keyStorage(template)
	if err != nil {
		return err
	}
	return connector.CheckKeyStorage(reading, softwareAllowed)
}
