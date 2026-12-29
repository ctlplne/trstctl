// SPDX-License-Identifier: BUSL-1.1

package enrollmentdiag

import "fmt"

// FailureKind says what went wrong while the server checked a challenge.
type FailureKind string

const (
	// FailureAddressPrivate: the name resolved to a private or loopback address
	// that no listed network covers.
	FailureAddressPrivate FailureKind = "address_private"
	// FailureAddressRefused: the name resolved to an address that is never
	// used, such as link-local, cloud metadata or shared address space.
	FailureAddressRefused FailureKind = "address_refused"
	FailureLookup         FailureKind = "lookup"
	FailureConnect        FailureKind = "connect"
	// FailureStatus: the client's server answered, with a status other than 200.
	FailureStatus FailureKind = "status"
	// FailureResponse: the client's server answered with the wrong content.
	FailureResponse FailureKind = "response"
)

// ChallengeFailure is one failed challenge check, in two voices. The operator
// reads OperatorText and OperatorAction, which may name the address that was
// refused or the error the network returned. The client hears Problem and
// ClientDetail. They say what came back only when it came from a public address,
// which the client could have asked itself. Otherwise one sentence stands for
// every cause: whoever may order certificates must not learn through them which
// internal names exist and which of their ports answer.
type ChallengeFailure struct {
	Challenge string
	Name      string
	Kind      FailureKind
	// Public says that the check reached, or tried to reach, a public address.
	Public bool
	// Port is the port the check connected to, for the connect and lookup texts.
	Port int
	// Observed is what came back when it is safe for the client to hear it,
	// for example "status 404".
	Observed string
	// Address is the refused address; it goes to the operator only.
	Address string
	// Resolver is the DNS server that the operator chose for lookups; empty means
	// the system's.
	Resolver string
	Err      error
}

func (f *ChallengeFailure) Error() string {
	if f.Err != nil {
		return f.Err.Error()
	}
	return "challenge validation failed"
}

func (f *ChallengeFailure) Unwrap() error { return f.Err }

// Problem is the RFC 8555 section 6.7 problem type that fits the failure.
func (f *ChallengeFailure) Problem() string {
	if f.Public && (f.Kind == FailureStatus || f.Kind == FailureResponse) {
		return "incorrectResponse"
	}
	return "connection"
}

// ClientDetail says what the server tried, and what came back from a public address.
func (f *ChallengeFailure) ClientDetail() string {
	if !f.Public {
		return fmt.Sprintf("The server could not complete the %s check of %s. Its administrator finds the reason under Protocols, Enrollment failures.", f.Challenge, f.Name)
	}
	tried := fmt.Sprintf("The server checked %s for %s", f.Challenge, f.Name)
	switch f.Kind {
	case FailureConnect:
		return fmt.Sprintf("%s but could not connect to port %d.", tried, f.Port)
	case FailureStatus:
		return fmt.Sprintf("%s and got %s instead of the key authorization.", tried, f.Observed)
	default:
		return tried + " and the answer did not carry the expected key authorization."
	}
}

// OperatorText is what happened, in full.
func (f *ChallengeFailure) OperatorText() string {
	prefix := fmt.Sprintf("The %s check for %s failed", f.Challenge, f.Name)
	switch f.Kind {
	case FailureAddressPrivate:
		return fmt.Sprintf("%s: the name resolves to %s, a private address that protocols.acme_validation.private_cidrs does not cover (the setting is off by default).", prefix, f.Address)
	case FailureAddressRefused:
		return fmt.Sprintf("%s: the name resolves to %s, an address that validation never connects to.", prefix, f.Address)
	case FailureLookup:
		asked := "the system's DNS server"
		if f.Resolver != "" {
			asked = "the DNS server " + f.Resolver
		}
		return fmt.Sprintf("%s: %s returned no address for the name (%v).", prefix, asked, f.Err)
	case FailureConnect:
		return fmt.Sprintf("%s: the control plane could not connect to port %d (%v).", prefix, f.Port, f.Err)
	case FailureStatus:
		return fmt.Sprintf("%s: the client's server answered with %s.", prefix, f.Observed)
	default:
		return prefix + ": the answer did not carry the expected key authorization."
	}
}

// OperatorAction is what to do next.
func (f *ChallengeFailure) OperatorAction() string {
	switch f.Kind {
	case FailureAddressPrivate:
		return "If the name belongs to your own network, add its network to protocols.acme_validation.private_cidrs and restart the control plane. Names on the public internet need no setting."
	case FailureAddressRefused:
		return "Link-local, cloud metadata and shared address space cannot be allowed. Point the name at a regular address."
	case FailureLookup:
		if f.Resolver != "" {
			return "Check that this DNS server knows the name and answers the control plane. It is set in protocols.acme_validation.resolver."
		}
		return "Check that the name resolves from the machine that runs the control plane. If only your own DNS server knows the name, set protocols.acme_validation.resolver to that server."
	case FailureConnect:
		return fmt.Sprintf("The control plane must reach port %d at the address of the name. Check the firewall and that the client's web server listens there.", f.Port)
	case FailureStatus:
		return "Check that the client's web server serves the challenge path and that the name points at the machine that runs the client."
	default:
		return "Check that the name points at the machine that runs the client, and that no other server answers on that port."
	}
}

// diagnose places the failure in the closed cause set and replaces the cause's
// generic words with this failure's own, so an http-01 row does not advise
// about DNS records.
func (f *ChallengeFailure) diagnose(step Step) Diagnosis {
	cause := CauseChallengeNotVisible
	if f.Kind == FailureStatus || f.Kind == FailureResponse {
		cause = CauseChallengeWrongValue
	}
	d := Diagnose(ProtocolACME, orDefault(step, StepValidation), cause)
	d.Summary = f.OperatorText()
	d.Remediation = f.OperatorAction()
	return d
}
