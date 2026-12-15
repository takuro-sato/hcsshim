//go:build windows

package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/pkg/annotations"
	oci "github.com/opencontainers/runtime-spec/specs-go"
)

func TestISCSIMappedDirectories(t *testing.T) {
	volume := "b913ea6b-e292-4dcd-a4c4-cd90d5c14f59"
	source := `\\?\Volume{` + volume + `}\`
	for _, readOnly := range []bool{false, true} {
		parent := hcsschema.MappedDirectory{HostPath: `c:\sandboxmounts\iscsi\`, ContainerPath: `C:\data`, ReadOnly: readOnly}
		input := []hcsschema.MappedDirectory{parent}
		result, err := iscsiMappedDirectories(input, []string{volume})
		if err != nil {
			t.Fatal(err)
		}
		want := []hcsschema.MappedDirectory{
			parent,
			{HostPath: source, ContainerPath: `C:\data\` + volume, ReadOnly: readOnly},
		}
		if !reflect.DeepEqual(result, want) || len(input) != 1 {
			t.Fatalf("parent/child mappings differ: %+v", result)
		}
		repeated, err := iscsiMappedDirectories(result, []string{volume})
		if err != nil || !reflect.DeepEqual(repeated, want) {
			t.Fatalf("mapping was not idempotent: %+v, %v", repeated, err)
		}
	}
	parent := hcsschema.MappedDirectory{HostPath: iscsiMountRoot, ContainerPath: `C:\data`, ReadOnly: true}
	conflict := hcsschema.MappedDirectory{HostPath: source, ContainerPath: `C:\data\` + volume}
	if _, err := iscsiMappedDirectories([]hcsschema.MappedDirectory{parent, conflict}, []string{volume}); err == nil {
		t.Fatal("writable child bypassed the read-only parent")
	}
	conflict.HostPath, conflict.ReadOnly = `C:\other`, true
	if _, err := iscsiMappedDirectories([]hcsschema.MappedDirectory{parent, conflict}, []string{volume}); err == nil {
		t.Fatal("conflicting child destination accepted")
	}
	parent.HostPath += "-other"
	input := []hcsschema.MappedDirectory{parent}
	result, err := iscsiMappedDirectories(input, []string{volume})
	if err != nil || !reflect.DeepEqual(result, input) {
		t.Fatalf("unrelated directory changed: %+v, %v", result, err)
	}
}

func TestPrepareISCSIPipe(t *testing.T) {
	for _, value := range []string{"", "false", "true", "invalid"} {
		t.Run(value, func(t *testing.T) {
			spec := oci.Spec{Annotations: map[string]string{annotations.WCOWISCSI: value}}
			container := hcsschema.Container{}
			path, err := prepareISCSIPipe(strings.Repeat("a", 64), &spec, &container)
			if value == "invalid" {
				if err == nil {
					t.Fatal("invalid annotation accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if value != "true" {
				if path != "" || len(spec.Mounts) != 0 || len(container.MappedPipes) != 0 {
					t.Fatal("disabled feature changed the container")
				}
				return
			}
			if path == "" || len(spec.Mounts) != 1 || len(container.MappedPipes) != 1 {
				t.Fatal("enabled feature did not add its mapped pipe")
			}
			if spec.Mounts[0].Source != container.MappedPipes[0].HostPath ||
				spec.Mounts[0].Source != path ||
				spec.Mounts[0].Destination != `\\.\pipe\`+container.MappedPipes[0].ContainerPipeName {
				t.Fatal("effective spec and mapped pipe disagree")
			}
		})
	}
	spec := oci.Spec{
		Annotations: map[string]string{annotations.WCOWISCSI: "true"},
		Mounts:      []oci.Mount{{Destination: `\\.\pipe\HCSSHIM-ISCSI`}},
	}
	if _, err := prepareISCSIPipe(strings.Repeat("a", 64), &spec, &hcsschema.Container{}); err == nil {
		t.Fatal("reserved pipe collision accepted")
	}
	spec.Mounts = nil
	spec.Annotations[annotations.HostProcessContainer] = "true"
	if _, err := prepareISCSIPipe(strings.Repeat("a", 64), &spec, &hcsschema.Container{}); err == nil {
		t.Fatal("HostProcess container accepted")
	}
	delete(spec.Annotations, annotations.HostProcessContainer)
	if _, err := prepareISCSIPipe(`..\other`, &spec, &hcsschema.Container{}); err == nil {
		t.Fatal("invalid pipe identity accepted")
	}
}

func TestISCSIRequestProtocol(t *testing.T) {
	for _, message := range []string{
		`{"operation":"probe"}`,
		`{"operation":"probe","command":"cmd.exe"}`,
		`not-json`,
	} {
		t.Run(message, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			called := make(chan iscsiRequest, 1)
			go func() {
				defer server.Close()
				serveISCSIRequest(context.Background(), server, func(_ context.Context, request iscsiRequest) (any, error) {
					called <- request
					return map[string]string{"location": "uvm"}, nil
				})
			}()
			if _, err := io.WriteString(client, message+"\n"); err != nil {
				t.Fatal(err)
			}
			var response iscsiResponse
			if err := json.NewDecoder(client).Decode(&response); err != nil {
				t.Fatal(err)
			}
			if message == `{"operation":"probe"}` {
				if response.Error != "" || response.Result == nil {
					t.Fatalf("valid request failed: %+v", response)
				}
				if request := <-called; request.Operation != "probe" {
					t.Fatalf("unexpected operation: %+v", request)
				}
			} else {
				if response.Error == "" {
					t.Fatal("invalid request accepted")
				}
				select {
				case <-called:
					t.Fatal("invalid request reached the storage handler")
				default:
				}
			}
		})
	}
}

func TestISCSIPipeCloseCancelsRequest(t *testing.T) {
	path := fmt.Sprintf(`\\.\pipe\hcsshim-iscsi-test-%d`, time.Now().UnixNano())
	listener, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	server := serveISCSIPipe(listener, func(ctx context.Context, _ iscsiRequest) (any, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	})
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := json.NewEncoder(client).Encode(iscsiRequest{Operation: "probe"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("request did not reach handler")
	}
	_ = server.Close()
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("closing the pipe did not cancel its active request")
	}
}

func TestISCSIRejectsUnsafeRequests(t *testing.T) {
	for _, request := range []iscsiRequest{
		{Operation: "exec"},
		{Operation: "connect", Target: "iqn.test\x00other", Portal: "10.0.0.1", Port: 3260},
		{Operation: "connect", Target: "iqn.test", Portal: "not-an-address", Port: 3260},
		{Operation: "setup", Target: "iqn.test", Portal: "10.0.0.1", Port: 3260},
	} {
		if _, err := runISCSIRequest(context.Background(), request); err == nil {
			t.Fatalf("unsafe request accepted: %+v", request)
		}
	}
	valid := iscsiRequest{
		VolumeGUID:       "11111111-1111-1111-1111-111111111111",
		IdentityClientID: "22222222-2222-2222-2222-222222222222",
		DiskBytes:        64 << 30,
		Label:            "test",
		StorageIP:        "10.0.0.2",
		KeyURL:           "https://example.blob.core.windows.net/keys/existing",
	}
	if err := validateISCSIVolume(valid); err != nil {
		t.Fatal(err)
	}
	for _, keyURL := range []string{
		"http://example.blob.core.windows.net/keys/existing",
		"https://example.blob.core.windows.net/keys/existing?sig=secret",
		"https://example.blob.core.windows.net.attacker.test/keys/existing",
		"https://user:password@example.blob.core.windows.net/keys/existing",
	} {
		request := valid
		request.KeyURL = keyURL
		if err := validateISCSIVolume(request); err == nil {
			t.Fatalf("unsafe key destination accepted: %s", keyURL)
		}
	}
}
