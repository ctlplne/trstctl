//go:build darwin && cgo

// SPDX-License-Identifier: BUSL-1.1

// Package darwinregiontest provides same-process mapping metadata to Darwin
// tests. Production secret code does not import it. It never reads mapping data.
package darwinregiontest

/*
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>
#include <stdint.h>
#include <string.h>

enum region_state { REGION_ERROR = -1, REGION_ABSENT = 0, REGION_PRESENT = 1 };
struct region_result {
    enum region_state state;
    kern_return_t query_status;
    kern_return_t port_cleanup_status;
    int next_region_beyond_requested_page;
    vm_prot_t protection;
    unsigned short user_wired_count;
};

static struct region_result query_page(uint64_t requested, uint64_t length, uint64_t page) {
    struct region_result out = { .state = REGION_ERROR, .query_status = KERN_INVALID_ARGUMENT,
                                 .port_cleanup_status = KERN_SUCCESS };
    if (page == 0 || page > (1U << 20) || (page & (page - 1)) != 0 ||
        requested == 0 || requested % page != 0 || length != page ||
        requested > UINT64_MAX - length) return out;
    const uint64_t end = requested + length;
    mach_vm_address_t address = (mach_vm_address_t)requested;
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    out.query_status = mach_vm_region(mach_task_self(), &address, &size,
                                      VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                      &count, &object_name);
    // The returned object-name send right is owned by this query. The borrowed
    // mach_task_self() right is never released here.
    if (object_name != MACH_PORT_NULL) {
        out.port_cleanup_status = mach_port_deallocate(mach_task_self(), object_name);
    }
    if (out.port_cleanup_status != KERN_SUCCESS) return out;
    if (out.query_status == KERN_INVALID_ADDRESS || out.query_status == KERN_NO_SPACE) { out.state = REGION_ABSENT; return out; }
    if (out.query_status != KERN_SUCCESS || count != VM_REGION_BASIC_INFO_COUNT_64 ||
        size == 0 || address > UINT64_MAX - size) return out;
    out.protection = info.protection;
    out.user_wired_count = info.user_wired_count;
    // mach_vm_region can return the next region when the requested page is a
    // hole. Success alone is NOT a mapping verdict: check the returned range.
    if (address >= end) {
        out.next_region_beyond_requested_page = 1;
        out.state = REGION_ABSENT;
    } else if (address <= requested && requested - address < size &&
               length <= size - (requested - address)) {
        out.state = REGION_PRESENT;
    }
    // A partial overlap or malformed range stays an error, never an absence.
    return out;
}
*/
import "C"

import (
	"errors"
	"os"
)

// MappedPage reports whether the complete owned page is mapped in this process.
// Unknown status, partial overlap, invalid range, or failed port cleanup is an
// error. It does not inspect permissions, residency bits, or mapping contents.
func MappedPage(address, page uintptr) (bool, error) {
	nativePage := os.Getpagesize()
	if nativePage <= 0 || nativePage > 1<<20 || page != uintptr(nativePage) {
		return false, errors.New("invalid native Darwin mapping page size")
	}
	result := C.query_page(C.uint64_t(address), C.uint64_t(page), C.uint64_t(page))
	if result.state == C.REGION_ERROR {
		return false, errors.New("darwin mapping metadata query failed")
	}
	return result.state == C.REGION_PRESENT, nil
}
