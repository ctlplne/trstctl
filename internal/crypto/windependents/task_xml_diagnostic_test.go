// SPDX-License-Identifier: BUSL-1.1

package windependents

import (
	"encoding/binary"
	"strings"
	"testing"
)

func taskXMLTestUTF16(text string) []byte {
	raw := make([]byte, 2*len(text))
	for i := range text {
		binary.LittleEndian.PutUint16(raw[i*2:], uint16(text[i]))
	}
	return raw
}

func TestTaskXMLDiagnosticNamesChangedElementWithoutExposingValues(t *testing.T) {
	before := taskXMLSegments(taskXMLTestUTF16(`<Task><RegistrationInfo><Date>old</Date></RegistrationInfo><Actions><Exec><Arguments>private-one</Arguments></Exec></Actions></Task>`))
	after := taskXMLSegments(taskXMLTestUTF16(`<Task><RegistrationInfo><Date>new</Date></RegistrationInfo><Actions><Exec><Arguments>private-two</Arguments></Exec></Actions></Task>`))
	where := firstTaskXMLDifference(before, after)
	if !strings.Contains(where, "Date") || strings.Contains(where, "old") || strings.Contains(where, "new") || strings.Contains(where, "private") {
		t.Fatalf("diagnostic did not safely identify changed element: %q", where)
	}
	added := taskXMLSegments(taskXMLTestUTF16(`<Task><RegistrationInfo><Date>old</Date><Author>user</Author></RegistrationInfo><Actions><Exec><Arguments>private-one</Arguments></Exec></Actions></Task>`))
	where = firstTaskXMLDifference(before, added)
	if !strings.Contains(where, "Author") || strings.Contains(where, "user") {
		t.Fatalf("diagnostic did not safely identify inserted element: %q", where)
	}
}

func TestTaskConfigurationDigestBindsDefinitionAndObjectSecurity(t *testing.T) {
	before := taskXMLTestUTF16("<Task><RegistrationInfo><URI>\\owned</URI>\n</RegistrationInfo><Actions><Exec><Command>worker.exe</Command></Exec></Actions></Task>")
	after := taskXMLTestUTF16("<Task><RegistrationInfo><URI>\\owned</URI>\n    <SecurityDescriptor>D:(A;;FA;;;SY)</SecurityDescriptor>\n</RegistrationInfo><Actions><Exec><Command>worker.exe</Command></Exec></Actions></Task>")
	left := taskXMLConfigurationDigest(before)
	right := taskXMLConfigurationDigest(after)
	if left != right {
		t.Fatal("Task Scheduler registration metadata changed the effective definition digest")
	}
	changedCommand := taskXMLTestUTF16("<Task><RegistrationInfo><URI>\\owned</URI>\n    <SecurityDescriptor>D:(A;;FA;;;SY)</SecurityDescriptor>\n</RegistrationInfo><Actions><Exec><Command>other.exe</Command></Exec></Actions></Task>")
	if taskXMLConfigurationDigest(changedCommand) == left {
		t.Fatal("changed task command retained its configuration digest")
	}
	withDescriptor := nativeConfigurationHash("trstctl/windows-task/config/v2", `\owned`, "S-1-5-18", nil, [][]byte{right[:], []byte("D:(A;;FA;;;SY)")})
	changedDescriptor := nativeConfigurationHash("trstctl/windows-task/config/v2", `\owned`, "S-1-5-18", nil, [][]byte{right[:], []byte("D:(A;;FA;;;BA)")})
	if withDescriptor == changedDescriptor {
		t.Fatal("changed task object security retained its configuration digest")
	}
}
