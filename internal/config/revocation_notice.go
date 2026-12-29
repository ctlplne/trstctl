// SPDX-License-Identifier: BUSL-1.1

package config

import "fmt"

// RevocationNotices say, in plain words, which certificates this deployment issues
// without a revocation address and which setting gives them one. They are advice,
// not errors: a closed lab may do without. The server never invents an address,
// because only the operator knows where relying parties reach it.
func (c *Config) RevocationNotices() []string {
	var notices []string
	if c.CA.PublicationBaseURL == "" && len(c.CA.CRLDistributionPoints)+len(c.CA.OCSPServers) == 0 {
		text := "Certificates from the built-in CA name no address for revocation lists or status answers, so a relying party cannot check whether one was revoked. " +
			"Set ca.publication_base_url (environment variable TRSTCTL_CA_PUBLICATION_BASE_URL) to the address where clients reach this server's lists and answers"
		if c.CA.PublicationHTTPAddr != "" {
			text += fmt.Sprintf(". This server already serves them on %s; the setting tells the certificates where", c.CA.PublicationHTTPAddr)
		}
		notices = append(notices, text+". Certificates issued before you set it keep no address, so replace the ones you may need to revoke. "+
			"The configuration guide, under \"Check revocation with standard software\", has the commands.")
	}
	if c.CA.HierarchyRevocationBaseURL == "" {
		notices = append(notices, "Certificates from CAs you create in trstctl name no address for revocation lists or status answers, so a relying party cannot check whether one was revoked. "+
			"Set ca.hierarchy_revocation_base_url (environment variable TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL) to the address where clients reach this server, and restart, before you issue certificates you may need to revoke.")
	}
	return notices
}

// AlertNotices say when warnings will be raised and no channel carries them. A channel
// that a tenant adds in the console is not visible here, so the sentence tells the
// operator where to look instead of claiming that nobody is told.
func (c *Config) AlertNotices() []string {
	n := c.Notifications
	if n.Slack.Enabled || n.Teams.Enabled || n.Email.Enabled || n.SMS.Enabled || n.SIEM.Enabled || n.PagerDuty.Enabled || n.OpsGenie.Enabled {
		return nil
	}
	if c.Lifecycle.AlertBefore == "" {
		return nil
	}
	return []string{fmt.Sprintf("Warnings start %s before a certificate ends (lifecycle.alert_before), but no notification channel is set in the settings, so they appear in the console and reach no one. "+
		"Add a channel in the console under Notifications, or set notifications.email.smtp_addr, notifications.email.from and notifications.email.to. "+
		"To try it in a laboratory, run a mail catcher on this machine, set notifications.email.enabled=true with smtp_addr 127.0.0.1:1025, and read the mail there. "+
		"A channel that a tenant already added in the console needs nothing more.", c.Lifecycle.AlertBefore)}
}
