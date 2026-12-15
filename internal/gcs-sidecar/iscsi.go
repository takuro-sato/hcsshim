//go:build windows

package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/pkg/annotations"
	oci "github.com/opencontainers/runtime-spec/specs-go"
)

const (
	iscsiPipeName  = "hcsshim-iscsi"
	iscsiMountRoot = `C:\SandboxMounts\iscsi`
)

type iscsiRequest struct {
	Operation        string               `json:"operation"`
	Target           string               `json:"target,omitempty"`
	Portal           string               `json:"portal,omitempty"`
	Port             uint16               `json:"port,omitempty"`
	VolumeGUID       string               `json:"volumeGuid,omitempty"`
	DiskBytes        uint64               `json:"diskBytes,omitempty"`
	Label            string               `json:"label,omitempty"`
	StorageIP        string               `json:"storageIp,omitempty"`
	KeyURL           string               `json:"keyUrl,omitempty"`
	IdentityClientID string               `json:"identityClientId,omitempty"`
	Network          *iscsiNetworkRequest `json:"network,omitempty"`
}

type iscsiResponse struct {
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

type iscsiPipe struct {
	listener net.Listener
	cancel   context.CancelFunc
	mu       sync.Mutex
	active   net.Conn
	closed   bool
}

func (p *iscsiPipe) Close() error {
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.active != nil {
		_ = p.active.Close()
	}
	return p.listener.Close()
}

func prepareISCSIPipe(containerID string, spec *oci.Spec, container *hcsschema.Container) (string, error) {
	value := spec.Annotations[annotations.WCOWISCSI]
	if value == "" || value == "false" {
		return "", nil
	}
	if value != "true" {
		return "", fmt.Errorf("%s must be true or false", annotations.WCOWISCSI)
	}
	if spec.Annotations[annotations.HostProcessContainer] == "true" {
		return "", errors.New("the iSCSI pipe requires an ordinary WCOW container")
	}
	if len(containerID) != 64 || strings.Trim(containerID, "0123456789abcdef") != "" {
		return "", errors.New("the iSCSI pipe requires a full container ID")
	}
	for _, mount := range spec.Mounts {
		if strings.EqualFold(mount.Destination, `\\.\pipe\`+iscsiPipeName) {
			return "", errors.New("the iSCSI pipe destination is reserved")
		}
	}
	for _, pipe := range container.MappedPipes {
		if strings.EqualFold(pipe.ContainerPipeName, iscsiPipeName) {
			return "", errors.New("the iSCSI pipe destination is reserved")
		}
	}
	path := `\\.\pipe\` + iscsiPipeName + "-" + containerID
	spec.Mounts = append(spec.Mounts, oci.Mount{
		Source: path, Destination: `\\.\pipe\` + iscsiPipeName, Type: "npipe",
	})
	container.MappedPipes = append(container.MappedPipes, hcsschema.MappedPipe{
		HostPath: path, ContainerPipeName: iscsiPipeName,
	})
	return path, nil
}

func (h *Host) startISCSIPipe(containerID, path string) (io.Closer, error) {
	listener, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
	})
	if err != nil {
		return nil, fmt.Errorf("create iSCSI pipe: %w", err)
	}
	return serveISCSIPipe(listener, func(ctx context.Context, request iscsiRequest) (any, error) {
		h.iscsiMutex.Lock()
		defer h.iscsiMutex.Unlock()
		if err := h.checkState(); err != nil {
			return nil, err
		}
		result, err := runISCSIRequest(ctx, request)
		if err == nil && request.Operation == "setup" {
			if h.iscsiVolumes == nil {
				h.iscsiVolumes = make(map[string]struct{})
			}
			h.iscsiVolumes[strings.ToLower(request.VolumeGUID)] = struct{}{}
		}
		return result, err
	}), nil
}

func (h *Host) prepareISCSIMappedDirectories(mapped []hcsschema.MappedDirectory) ([]hcsschema.MappedDirectory, error) {
	h.iscsiMutex.Lock()
	defer h.iscsiMutex.Unlock()
	volumes := make([]string, 0, len(h.iscsiVolumes))
	for volume := range h.iscsiVolumes {
		volumes = append(volumes, volume)
	}
	sort.Strings(volumes)
	return iscsiMappedDirectories(mapped, volumes)
}

func iscsiMappedDirectories(mapped []hcsschema.MappedDirectory, volumes []string) ([]hcsschema.MappedDirectory, error) {
	result := append([]hcsschema.MappedDirectory(nil), mapped...)
	for _, parent := range mapped {
		if !strings.EqualFold(filepath.Clean(parent.HostPath), iscsiMountRoot) {
			continue
		}
		for _, volume := range volumes {
			if !iscsiGUID.MatchString(volume) {
				return nil, errors.New("invalid registered iSCSI volume")
			}
			child := hcsschema.MappedDirectory{
				HostPath:      `\\?\Volume{` + volume + `}\`,
				ContainerPath: filepath.Join(parent.ContainerPath, volume),
				ReadOnly:      parent.ReadOnly,
			}
			exists := false
			for _, existing := range result {
				if strings.EqualFold(filepath.Clean(existing.ContainerPath), filepath.Clean(child.ContainerPath)) {
					if !strings.EqualFold(existing.HostPath, child.HostPath) || existing.ReadOnly != child.ReadOnly {
						return nil, errors.New("iSCSI child mapping conflicts with an existing destination")
					}
					exists = true
				}
			}
			if !exists {
				result = append(result, child)
			}
		}
	}
	if len(result) != len(mapped) {
		sort.SliceStable(result, func(i, j int) bool {
			return len(filepath.Clean(result[i].ContainerPath)) < len(filepath.Clean(result[j].ContainerPath))
		})
	}
	return result, nil
}

func serveISCSIPipe(listener net.Listener, handle func(context.Context, iscsiRequest) (any, error)) *iscsiPipe {
	ctx, cancel := context.WithCancel(context.Background())
	server := &iscsiPipe{listener: listener, cancel: cancel}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			if server.closed {
				server.mu.Unlock()
				_ = conn.Close()
				return
			}
			server.active = conn
			server.mu.Unlock()
			serveISCSIRequest(ctx, conn, handle)
			server.mu.Lock()
			server.active = nil
			server.mu.Unlock()
			_ = conn.Close()
		}
	}()
	return server
}

func serveISCSIRequest(parent context.Context, conn net.Conn, handle func(context.Context, iscsiRequest) (any, error)) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	decoder := json.NewDecoder(io.LimitReader(conn, 16384))
	decoder.DisallowUnknownFields()
	var request iscsiRequest
	response := iscsiResponse{}
	if err := decoder.Decode(&request); err != nil {
		response.Error = "invalid iSCSI request"
	} else {
		result, err := handle(ctx, request)
		if err != nil {
			response.Error = err.Error()
		} else {
			response.Result = result
		}
	}
	_ = json.NewEncoder(conn).Encode(response)
}

func iscsiCommand(ctx context.Context, args ...string) (string, uint32, error) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "iscsicli.exe")
	output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			return string(output), uint32(exitError.ExitCode()), nil
		}
		return "", 0, fmt.Errorf("run UVM iSCSI tool: %w", err)
	}
	return string(output), 0, nil
}

func validateISCSIConnection(request iscsiRequest) error {
	if !strings.HasPrefix(request.Target, "iqn.") || len(request.Target) > 223 ||
		strings.ContainsAny(request.Target, "\x00\r\n\t ") ||
		net.ParseIP(request.Portal).To4() == nil || request.Port == 0 {
		return errors.New("require an exact target IQN, IPv4 portal and nonzero port")
	}
	return nil
}

func connectISCSI(ctx context.Context, request iscsiRequest) error {
	port := strconv.Itoa(int(request.Port))
	_, status, err := iscsiCommand(ctx, "AddTarget", request.Target, "*", request.Portal,
		port, "*", "0", "*", "*", "*", "*", "*", "*", "*", "*", "*", "0")
	if err != nil {
		return err
	}
	if status != 0 && status != 0xefff0018 {
		return fmt.Errorf("AddTarget: 0x%08x", status)
	}
	for attempt := 0; attempt < 4; attempt++ {
		_, status, err = iscsiCommand(ctx, "LoginTarget", request.Target, "t", request.Portal,
			port, "*", "-1", "*", "0", "1", "1", "*", "*", "*", "*", "*", "*", "*", "0")
		if err != nil {
			return err
		}
		if status == 0 || status == 0xefff003f || status == 0xefff0016 {
			return nil
		}
		if status != 0xefff0012 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("LoginTarget: 0x%08x", status)
}

func runISCSIRequest(ctx context.Context, request iscsiRequest) (any, error) {
	switch request.Operation {
	case "network":
		if request.Network == nil {
			return nil, errors.New("require iSCSI network configuration")
		}
		return setupISCSINetwork(ctx, *request.Network)
	case "probe":
		output, status, err := iscsiCommand(ctx, "ListInitiators")
		if err != nil {
			return nil, err
		}
		if status != 0 {
			return nil, fmt.Errorf("ListInitiators: 0x%08x", status)
		}
		return map[string]any{"initiators": output, "pid": os.Getpid(), "executionLocation": "uvm"}, nil
	case "connect", "devices", "setup":
		if err := validateISCSIConnection(request); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported iSCSI operation")
	}
	if request.Operation == "setup" {
		if err := validateISCSIVolume(request); err != nil {
			return nil, err
		}
	}
	if request.Operation != "devices" {
		if err := connectISCSI(ctx, request); err != nil {
			return nil, err
		}
	}
	var session sessionInfo
	var device sessionDevice
	var err error
	for attempt := 0; attempt < 30; attempt++ {
		session, device, err = findSession(request.Target)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"target": request.Target, "executionLocation": "uvm",
		"connections": session.ConnectionCount, "diskNumber": device.DeviceNumber.Number,
		"deviceName": fmt.Sprintf(`\\.\PhysicalDrive%d`, device.DeviceNumber.Number),
	}
	if request.Operation == "setup" {
		volume, mount, serial, err := setupISCSIVolume(ctx, request, device.DeviceNumber.Number)
		if err != nil {
			return nil, err
		}
		result["volume"], result["mountPath"], result["volumeSerial"] = volume, mount, serial
		result["persistentBitLockerVerified"] = true
	}
	return result, nil
}
