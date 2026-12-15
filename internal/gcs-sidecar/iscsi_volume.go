//go:build windows

package bridge

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iscsiAPI       = windows.NewLazySystemDLL("iscsidsc.dll")
	sessionList    = iscsiAPI.NewProc("GetIScsiSessionListW")
	sessionDevices = iscsiAPI.NewProc("GetDevicesForIScsiSessionW")
	volumeAPI      = windows.NewLazySystemDLL("kernel32.dll")
	iscsiGUID      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type sessionID struct{ Adapter, Specific uint64 }
type sessionInfo struct {
	ID                                    sessionID
	InitiatorName, TargetNode, TargetName *uint16
	ISID                                  [6]byte
	TSID                                  [2]byte
	ConnectionCount                       uint32
	Connections                           uintptr
}
type deviceNumber struct{ Type, Number, Partition uint32 }
type sessionDevice struct {
	InitiatorName  [256]uint16
	TargetName     [224]uint16
	ScsiAddress    [8]byte
	InterfaceType  [16]byte
	InterfaceName  [260]uint16
	LegacyName     [260]uint16
	DeviceNumber   deviceNumber
	DeviceInstance uint32
}

func utf16String(p *uint16) string {
	if p == nil {
		return ""
	}
	var value []uint16
	for i := 0; i < 4096; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if c == 0 {
			return syscall.UTF16ToString(value)
		}
		value = append(value, c)
	}
	return ""
}

func findSession(target string) (sessionInfo, sessionDevice, error) {
	if unsafe.Sizeof(sessionInfo{}) != 64 || unsafe.Sizeof(sessionDevice{}) != 2040 {
		return sessionInfo{}, sessionDevice{}, errors.New("unsupported iSCSI device ABI")
	}
	var size, count uint32
	rc, _, _ := sessionList.Call(uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), 0)
	if rc != 0 && rc != 122 {
		return sessionInfo{}, sessionDevice{}, fmt.Errorf("GetIScsiSessionListW: 0x%08x", rc)
	}
	if size == 0 || size > 16<<20 {
		return sessionInfo{}, sessionDevice{}, errors.New("no connected iSCSI sessions")
	}
	buffer := make([]byte, size)
	rc, _, _ = sessionList.Call(uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&buffer[0])))
	if rc != 0 || uint64(count)*uint64(unsafe.Sizeof(sessionInfo{})) > uint64(len(buffer)) {
		return sessionInfo{}, sessionDevice{}, fmt.Errorf("GetIScsiSessionListW data: status=0x%08x count=%d", rc, count)
	}
	var matches []sessionInfo
	for _, s := range unsafe.Slice((*sessionInfo)(unsafe.Pointer(&buffer[0])), count) {
		if utf16String(s.TargetName) == target && s.ConnectionCount > 0 {
			matches = append(matches, s)
		}
	}
	runtime.KeepAlive(buffer)
	if len(matches) != 1 {
		return sessionInfo{}, sessionDevice{}, fmt.Errorf("expected one connected target session, found %d", len(matches))
	}
	session := matches[0]
	devices := make([]sessionDevice, 64)
	deviceCount := uint32(len(devices))
	rc, _, _ = sessionDevices.Call(uintptr(unsafe.Pointer(&session.ID)), uintptr(unsafe.Pointer(&deviceCount)),
		uintptr(unsafe.Pointer(&devices[0])))
	if rc != 0 || deviceCount != 1 || devices[0].DeviceNumber.Type != 7 ||
		syscall.UTF16ToString(devices[0].TargetName[:]) != target {
		return sessionInfo{}, sessionDevice{}, fmt.Errorf("target must map to one disk: status=0x%08x devices=%d", rc, deviceCount)
	}
	return session, devices[0], nil
}

func openDevice(path string, access uint32) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return syscall.CreateFile(p, access, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil, syscall.OPEN_EXISTING, 0, 0)
}

func enableManageVolume() error {
	api := windows.NewLazySystemDLL("advapi32.dll")
	var token syscall.Handle
	ok, _, err := api.NewProc("OpenProcessToken").Call(^uintptr(0), 0x28, uintptr(unsafe.Pointer(&token)))
	if ok == 0 {
		return fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer func() { _ = syscall.CloseHandle(token) }()
	state := struct {
		Count      uint32
		LUID       [2]uint32
		Attributes uint32
	}{Count: 1, Attributes: 2}
	name, _ := syscall.UTF16PtrFromString("SeManageVolumePrivilege")
	ok, _, err = api.NewProc("LookupPrivilegeValueW").Call(0,
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&state.LUID[0])))
	if ok == 0 {
		return fmt.Errorf("LookupPrivilegeValueW: %w", err)
	}
	ok, _, err = api.NewProc("AdjustTokenPrivileges").Call(uintptr(token), 0,
		uintptr(unsafe.Pointer(&state)), 0, 0, 0)
	if ok == 0 || !errors.Is(err, syscall.Errno(0)) {
		return fmt.Errorf("enable SeManageVolumePrivilege: %w", err)
	}
	return nil
}

func onlineDisk(number uint32, expectedBytes uint64) error {
	h, err := openDevice(fmt.Sprintf(`\\.\PhysicalDrive%d`, number), syscall.GENERIC_READ|syscall.GENERIC_WRITE)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	var length uint64
	var returned uint32
	if err = syscall.DeviceIoControl(h, 0x7405c, nil, 0, (*byte)(unsafe.Pointer(&length)), 8, &returned, nil); err != nil {
		return err
	}
	if length != expectedBytes {
		return fmt.Errorf("refusing disk-state changes: expected %d bytes, got %d", expectedBytes, length)
	}
	attributes := struct {
		Version, Reserved uint32
		Attributes        uint64
	}{Version: 16}
	if err = syscall.DeviceIoControl(h, 0x700f0, nil, 0, (*byte)(unsafe.Pointer(&attributes)),
		uint32(unsafe.Sizeof(attributes)), &returned, nil); err != nil {
		return err
	}
	mask := attributes.Attributes & (3 | 0x40)
	if mask != 0 {
		update := struct {
			Version     uint32
			Persist     uint8
			Reserved    [3]byte
			Value, Mask uint64
			Reserved2   [4]uint32
		}{Version: 40, Mask: mask}
		if err = syscall.DeviceIoControl(h, 0x7c0f4, (*byte)(unsafe.Pointer(&update)), 40, nil, 0, &returned, nil); err != nil {
			return err
		}
	}
	err = syscall.DeviceIoControl(h, 0x70140, nil, 0, nil, 0, &returned, nil)
	if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		if privilegeErr := enableManageVolume(); privilegeErr != nil {
			return privilegeErr
		}
		err = syscall.DeviceIoControl(h, 0x70140, nil, 0, nil, 0, &returned, nil)
	}
	return err
}

func checkVolume(volume string, disk uint32, diskBytes uint64) error {
	h, err := openDevice(strings.TrimSuffix(volume, `\`), 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.CloseHandle(h) }()
	var data [32]byte
	var returned uint32
	if err = syscall.DeviceIoControl(h, 0x560000, nil, 0, &data[0], 32, &returned, nil); err != nil {
		return err
	}
	offset := binary.LittleEndian.Uint64(data[16:24])
	length := binary.LittleEndian.Uint64(data[24:32])
	if returned < 32 || binary.LittleEndian.Uint32(data[0:4]) != 1 ||
		binary.LittleEndian.Uint32(data[8:12]) != disk ||
		length == 0 || offset > diskBytes || length > diskBytes-offset {
		return errors.New("volume does not belong to the expected session-bound disk")
	}
	return nil
}

func fetchExternalKey(ctx context.Context, keyURL *url.URL, clientID, storageIP string) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case keyURL.Hostname() + ":443":
				address = net.JoinHostPort(storageIP, "443")
			case "169.254.169.254:80":
			default:
				return nil, errors.New("unexpected key-service destination")
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, "GET",
		"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F&client_id="+clientID, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Metadata", "true")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("managed-identity transport: %w", err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&token)
	response.Body.Close()
	if response.StatusCode != 200 || decodeErr != nil || token.AccessToken == "" {
		return nil, fmt.Errorf("managed-identity request failed: HTTP %d", response.StatusCode)
	}
	request, err = http.NewRequestWithContext(ctx, "GET", keyURL.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	request.Header.Set("x-ms-version", "2023-11-03")
	response, err = client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("key-blob transport: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("key-blob authorization failed: HTTP %d", response.StatusCode)
	}
	key, err := io.ReadAll(io.LimitReader(response.Body, 33))
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("external key must contain exactly 32 bytes")
	}
	return key, nil
}

//go:uintptrescapes
func fveCall(name string, arguments ...uintptr) error {
	proc := windows.NewLazySystemDLL("fveapi.dll").NewProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	hr, _, _ := proc.Call(arguments...)
	if int32(hr) < 0 {
		return fmt.Errorf("%s: HRESULT 0x%08x", name, uint32(hr))
	}
	return nil
}

func unlockVolume(volume string, key []byte) error {
	path, _ := syscall.UTF16PtrFromString(strings.TrimSuffix(volume, `\`))
	var handle uintptr
	if err := fveCall("FveOpenVolumeW", uintptr(unsafe.Pointer(path)), 1, uintptr(unsafe.Pointer(&handle))); err != nil {
		return err
	}
	defer func() { _ = fveCall("FveCloseVolume", handle) }()
	status := func() (uint32, bool, error) {
		var data [144]byte
		binary.LittleEndian.PutUint32(data[0:4], uint32(len(data)))
		binary.LittleEndian.PutUint32(data[4:8], 10)
		err := fveCall("FveGetStatus", handle, uintptr(unsafe.Pointer(&data[0])))
		return binary.LittleEndian.Uint32(data[12:16]), binary.LittleEndian.Uint64(data[80:88])&(1<<26) != 0, err
	}
	flags, ephemeral, err := status()
	if err != nil {
		return err
	}
	if ephemeral {
		return errors.New("require an already-provisioned persistent BitLocker volume")
	}
	if flags&0x800 != 0 {
		type authElement struct {
			Size, Version, Flags, Type uint32
			Key                        [32]byte
		}
		element := authElement{Size: 48, Version: 1, Flags: 1, Type: 4}
		copy(element.Key[:], key)
		defer clear(element.Key[:])
		elementPointer := &element
		auth := struct {
			Size, Version, Flags, Count uint32
			Elements                    **authElement
			Description                 *uint16
			CreationTime                uint64
			Identifier                  [16]byte
		}{Size: 56, Version: 1, Flags: 0x40000, Count: 1, Elements: &elementPointer}
		if err := fveCall("FveUnlockVolume", handle, uintptr(unsafe.Pointer(&auth))); err != nil {
			return err
		}
	}
	flags, ephemeral, err = status()
	if err != nil {
		return err
	}
	if ephemeral || flags&0x21009 != 0x21009 || flags&0xc00 != 0 {
		return errors.New("require persistent, encrypted, unlocked BitLocker with an external protector")
	}
	return nil
}

func validateISCSIVolume(request iscsiRequest) error {
	keyURL, err := url.Parse(request.KeyURL)
	if !iscsiGUID.MatchString(request.VolumeGUID) || !iscsiGUID.MatchString(request.IdentityClientID) ||
		request.DiskBytes == 0 || request.DiskBytes%512 != 0 || request.Label == "" ||
		net.ParseIP(request.StorageIP).To4() == nil || err != nil ||
		keyURL.Scheme != "https" || keyURL.User != nil ||
		!strings.HasSuffix(strings.ToLower(keyURL.Hostname()), ".blob.core.windows.net") ||
		(keyURL.Port() != "" && keyURL.Port() != "443") || keyURL.RawQuery != "" || keyURL.Fragment != "" {
		return errors.New("require expected volume GUID, disk size, label, identity and private key-blob settings")
	}
	return nil
}

func setupISCSIVolume(ctx context.Context, request iscsiRequest, disk uint32) (string, string, uint32, error) {
	if err := onlineDisk(disk, request.DiskBytes); err != nil {
		return "", "", 0, err
	}
	volume := `\\?\Volume{` + strings.ToLower(request.VolumeGUID) + `}\`
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		err = checkVolume(volume, disk, request.DiskBytes)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return "", "", 0, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err != nil {
		return "", "", 0, err
	}
	keyURL, _ := url.Parse(request.KeyURL)
	key, err := fetchExternalKey(ctx, keyURL, request.IdentityClientID, request.StorageIP)
	if err != nil {
		return "", "", 0, err
	}
	defer clear(key)
	if err = unlockVolume(volume, key); err != nil {
		return "", "", 0, err
	}
	var serial uint32
	var actualLabel, filesystem [260]uint16
	root, _ := syscall.UTF16PtrFromString(volume)
	ok, _, infoErr := volumeAPI.NewProc("GetVolumeInformationW").Call(uintptr(unsafe.Pointer(root)),
		uintptr(unsafe.Pointer(&actualLabel[0])), uintptr(len(actualLabel)), uintptr(unsafe.Pointer(&serial)),
		0, 0, uintptr(unsafe.Pointer(&filesystem[0])), uintptr(len(filesystem)))
	if ok == 0 {
		return "", "", 0, infoErr
	}
	if syscall.UTF16ToString(actualLabel[:]) != request.Label || syscall.UTF16ToString(filesystem[:]) != "NTFS" {
		return "", "", 0, errors.New("unexpected volume label or filesystem")
	}
	if err := ctx.Err(); err != nil {
		return "", "", 0, err
	}
	mount := filepath.Join(iscsiMountRoot, strings.ToLower(request.VolumeGUID)) + `\`
	if err := os.MkdirAll(mount, 0700); err != nil {
		return "", "", 0, err
	}
	mountPointer, _ := syscall.UTF16PtrFromString(mount)
	var existing [260]uint16
	ok, _, _ = volumeAPI.NewProc("GetVolumeNameForVolumeMountPointW").Call(uintptr(unsafe.Pointer(mountPointer)),
		uintptr(unsafe.Pointer(&existing[0])), uintptr(len(existing)))
	if ok != 0 {
		if !strings.EqualFold(syscall.UTF16ToString(existing[:]), volume) {
			return "", "", 0, errors.New("mount directory already exposes another volume")
		}
		return volume, mount, serial, nil
	}
	if err := enableManageVolume(); err != nil {
		return "", "", 0, err
	}
	ok, _, mountErr := volumeAPI.NewProc("SetVolumeMountPointW").Call(
		uintptr(unsafe.Pointer(mountPointer)), uintptr(unsafe.Pointer(root)))
	if ok == 0 {
		return "", "", 0, mountErr
	}
	return volume, mount, serial, nil
}
