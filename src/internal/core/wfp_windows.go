//go:build windows

package core

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fwpmSessionFlagDynamic uint32 = 0x00000001
	fwpMatchEqual          uint32 = 0
	fwpEmpty               uint32 = 0
	fwpUint8               uint32 = 1
	fwpUint16              uint32 = 2
	fwpUint32              uint32 = 3
	fwpByteBlobType        uint32 = 12 // FWP_BYTE_BLOB_TYPE (11 is FWP_BYTE_ARRAY16_TYPE)
	fwpActionBlock         uint32 = 0x1001
	fwpActionPermit        uint32 = 0x1002
	rpcCAuthnWinNT         uint32 = 10
)

var (
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0          = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0         = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0         = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0           = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppIdFromFileName = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0          = modFwpuclnt.NewProc("FwpmFreeMemory0")

	// Official Windows SDK WFP GUIDs (fwpmu.h / fwpmtypes.h).
	fwpmLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0xe8, 0x16, 0x9b, 0x25, 0x09, 0xfc, 0x34},
	}
	fwpmLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	fwpmConditionIPRemoteAddr = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	fwpmConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	fwpmConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	pixelTunnelWFPSublayerGUID = windows.GUID{
		Data1: 0x9f3b4a11, Data2: 0x7c2e, Data3: 0x4e89,
		Data4: [8]byte{0xab, 0x12, 0x34, 0x56, 0x78, 0x90, 0xef, 0x04},
	}
)

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpByteBlob struct {
	size uint32
	_    uint32
	data *byte
}

type fwpValue0 struct {
	typ uint32
	_   uint32
	val uintptr
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	_                    uint32
	sid                  uintptr
	username             *uint16
	kernelMode           uint32
	_                    uint32
}

type fwpmSublayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint16
	_            [6]byte
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
	_            [6]byte
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	_              uint32
	conditionValue fwpValue0
}

type fwpmAction0 struct {
	typ        uint32
	_          uint32
	filterType windows.GUID
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	_                   uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	_                   uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	context             [16]byte
	reserved            *windows.GUID
	filterId            uint64
	effectiveWeight     fwpValue0
}

func openWFPDNSLeakGuard(selfExePath string) (uintptr, error) {
	if selfExePath == "" {
		return 0, errors.New("empty executable path for WFP AppID")
	}
	if err := modFwpuclnt.Load(); err != nil {
		return 0, err
	}
	namePtr, _ := windows.UTF16PtrFromString("PixelTunnel v4 DNS Guard")
	descPtr, _ := windows.UTF16PtrFromString("Dynamic session preventing SMHNR DNS leaks outside TUN")
	defer runtime.KeepAlive(namePtr)
	defer runtime.KeepAlive(descPtr)

	var session fwpmSession0
	session.displayData = fwpmDisplayData0{name: namePtr, description: descPtr}
	session.flags = fwpmSessionFlagDynamic

	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(rpcCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(&session)
	if r1 != 0 || engine == 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0: 0x%x", r1)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_, _, _ = procFwpmEngineClose0.Call(engine)
		}
	}()

	var sub fwpmSublayer0
	sub.subLayerKey = pixelTunnelWFPSublayerGUID
	sub.displayData = fwpmDisplayData0{name: namePtr, description: descPtr}
	sub.weight = 0xFFFF
	if sr, _, _ := procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&sub)), 0); sr != 0 {
		return 0, fmt.Errorf("FwpmSubLayerAdd0: 0x%x", sr)
	}
	runtime.KeepAlive(&sub)

	exeUTF16, err := windows.UTF16PtrFromString(selfExePath)
	if err != nil {
		return 0, err
	}
	var appIDPtr *fwpByteBlob
	if ar, _, _ := procFwpmGetAppIdFromFileName.Call(uintptr(unsafe.Pointer(exeUTF16)), uintptr(unsafe.Pointer(&appIDPtr))); ar != 0 || appIDPtr == nil {
		return 0, fmt.Errorf("FwpmGetAppIdFromFileName0: 0x%x", ar)
	}
	runtime.KeepAlive(exeUTF16)
	defer func() {
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appIDPtr)))
	}()

	addFilter := func(layer windows.GUID, actionType uint32, weight uint8, conds []fwpmFilterCondition0) error {
		var f fwpmFilter0
		f.displayData = fwpmDisplayData0{name: namePtr, description: descPtr}
		f.layerKey = layer
		f.subLayerKey = pixelTunnelWFPSublayerGUID
		f.weight = fwpValue0{typ: fwpUint8, val: uintptr(weight)}
		f.action = fwpmAction0{typ: actionType}
		if len(conds) > 0 {
			f.numFilterConditions = uint32(len(conds))
			f.filterCondition = &conds[0]
		}
		var fid uint64
		fr, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&fid)))
		runtime.KeepAlive(&f)
		runtime.KeepAlive(conds)
		if fr != 0 {
			return fmt.Errorf("FwpmFilterAdd0: 0x%x", fr)
		}
		return nil
	}

	// Permit PixelTunnel_v4.exe outbound on v4 & v6.
	appCond := []fwpmFilterCondition0{{
		fieldKey:       fwpmConditionALEAppID,
		matchType:      fwpMatchEqual,
		conditionValue: fwpValue0{typ: fwpByteBlobType, val: uintptr(unsafe.Pointer(appIDPtr))},
	}}
	if err := addFilter(fwpmLayerALEAuthConnectV4, fwpActionPermit, 15, appCond); err != nil {
		return 0, err
	}
	if err := addFilter(fwpmLayerALEAuthConnectV6, fwpActionPermit, 15, appCond); err != nil {
		return 0, err
	}

	// Permit TUN DNS endpoint 198.18.0.2:53 (host byte order 0xC6120002).
	tunDNSCond := []fwpmFilterCondition0{
		{
			fieldKey:       fwpmConditionIPRemoteAddr,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint32, val: 0xC6120002},
		},
		{
			fieldKey:       fwpmConditionIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, val: 53},
		},
	}
	if err := addFilter(fwpmLayerALEAuthConnectV4, fwpActionPermit, 14, tunDNSCond); err != nil {
		return 0, err
	}

	// Block other outbound UDP:53, TCP:53, and TCP:853 (DoT) on both v4 and v6.
	for _, spec := range []struct {
		proto uint8
		port  uint16
	}{
		{17, 53},
		{6, 53},
		{6, 853},
	} {
		conds := []fwpmFilterCondition0{
			{
				fieldKey:       fwpmConditionIPProtocol,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{typ: fwpUint8, val: uintptr(spec.proto)},
			},
			{
				fieldKey:       fwpmConditionIPRemotePort,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{typ: fwpUint16, val: uintptr(spec.port)},
			},
		}
		if err := addFilter(fwpmLayerALEAuthConnectV4, fwpActionBlock, 1, conds); err != nil {
			return 0, err
		}
		if err := addFilter(fwpmLayerALEAuthConnectV6, fwpActionBlock, 1, conds); err != nil {
			return 0, err
		}
	}

	cleanup = false
	return engine, nil
}

func closeWFPDNSLeakGuard(engine uintptr) {
	if engine == 0 {
		return
	}
	_, _, _ = procFwpmEngineClose0.Call(engine)
}
