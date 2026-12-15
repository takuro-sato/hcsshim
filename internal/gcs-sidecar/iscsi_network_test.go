//go:build windows

package bridge

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func iscsiNetworkFixture() (iscsiNetworkRequest, iscsiNetworkOps, map[string]int) {
	request := iscsiNetworkRequest{
		MAC: "00:15:5d:01:02:03", Address: "172.31.97.10", Prefix: 20,
		Gateway: "172.31.96.1", Target: "10.124.0.5", Port: 3260,
	}
	config, _ := validateISCSINetwork(request)
	adapter := iscsiNetworkAdapter{index: 7, name: "UVM", mac: config.mac}
	routes := []iscsiNetworkRoute{{Destination: 0, Mask: 0, InterfaceIndex: 9, Type: 4}}
	calls := map[string]int{}
	ops := iscsiNetworkOps{
		compartment: func() uint32 { return 1 },
		adapters:    func() ([]iscsiNetworkAdapter, error) { return []iscsiNetworkAdapter{adapter}, nil },
		routes:      func() ([]iscsiNetworkRoute, error) { return append([]iscsiNetworkRoute(nil), routes...), nil },
		addAddress: func(config iscsiNetworkConfig, index int) error {
			calls["address"]++
			adapter.addresses = []net.Addr{&net.IPNet{IP: config.address, Mask: net.CIDRMask(config.prefix, 32)}}
			return nil
		},
		addRoute: func(route iscsiNetworkRoute) error {
			calls["route"]++
			routes = append(routes, route)
			return nil
		},
		dial: func(context.Context, iscsiNetworkConfig) (net.IP, error) {
			calls["dial"]++
			return config.address, nil
		},
	}
	return request, ops, calls
}

func TestISCSINetworkValidation(t *testing.T) {
	valid, _, _ := iscsiNetworkFixture()
	for name, modify := range map[string]func(*iscsiNetworkRequest){
		"MAC":          func(r *iscsiNetworkRequest) { r.MAC = "01:15:5d:01:02:03" },
		"address":      func(r *iscsiNetworkRequest) { r.Address = "8.8.8.8" },
		"IPv6":         func(r *iscsiNetworkRequest) { r.Target = "::ffff:10.124.0.5" },
		"gateway":      func(r *iscsiNetworkRequest) { r.Gateway = "192.168.1.1" },
		"subnet":       func(r *iscsiNetworkRequest) { r.Address = "172.31.96.0" },
		"broadcast":    func(r *iscsiNetworkRequest) { r.Address = "172.31.111.255" },
		"prefix":       func(r *iscsiNetworkRequest) { r.Prefix = 0 },
		"self":         func(r *iscsiNetworkRequest) { r.Target = r.Address },
		"loopback":     func(r *iscsiNetworkRequest) { r.Target = "127.0.0.1" },
		"multicast":    func(r *iscsiNetworkRequest) { r.Target = "224.0.0.1" },
		"arbitraryTCP": func(r *iscsiNetworkRequest) { r.Port = 22 },
		"HTTP":         func(r *iscsiNetworkRequest) { r.Port = 80 },
		"IMDSHTTPS":    func(r *iscsiNetworkRequest) { r.Target, r.Port = "169.254.169.254", 443 },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			modify(&request)
			if _, err := setupISCSINetworkWithOps(context.Background(), request, iscsiNetworkOps{}); err == nil {
				t.Fatal("unsafe request reached network configuration")
			}
		})
	}
	for _, destination := range []struct {
		address string
		port    uint16
	}{{"10.124.0.5", 3260}, {"20.209.192.163", 443}, {"169.254.169.254", 80}} {
		request := valid
		request.Target, request.Port = destination.address, destination.port
		if _, err := validateISCSINetwork(request); err != nil {
			t.Fatalf("required storage destination rejected: %v", err)
		}
	}
}

func TestISCSINetworkConfigurationIsIdempotent(t *testing.T) {
	request, ops, calls := iscsiNetworkFixture()
	before, _ := ops.routes()
	for i := 0; i < 2; i++ {
		response, err := setupISCSINetworkWithOps(context.Background(), request, ops)
		if err != nil {
			t.Fatal(err)
		}
		result := response.(map[string]any)
		if result["executionLocation"] != "uvm" || result["address"] != request.Address ||
			result["tcpReachable"] != true {
			t.Fatalf("unexpected network receipt: %+v", result)
		}
	}
	after, _ := ops.routes()
	if calls["address"] != 1 || calls["route"] != 1 || calls["dial"] != 2 ||
		len(after) != len(before)+1 || !reflect.DeepEqual(before, after[:len(before)]) ||
		after[len(before)].Mask != ^uint32(0) {
		t.Fatalf("existing networking changed or repeated setup was not idempotent: %+v %+v", calls, after)
	}
}

func TestISCSINetworkRejectsConflictingState(t *testing.T) {
	for _, kind := range []string{"compartment", "address", "prefix", "route", "duplicateMAC"} {
		t.Run(kind, func(t *testing.T) {
			request, ops, calls := iscsiNetworkFixture()
			adapters, _ := ops.adapters()
			switch kind {
			case "compartment":
				ops.compartment = func() uint32 { return 2 }
			case "address", "prefix":
				address, prefix := "172.31.97.11", 20
				if kind == "prefix" {
					address, prefix = request.Address, 24
				}
				adapters[0].addresses = []net.Addr{&net.IPNet{IP: net.ParseIP(address), Mask: net.CIDRMask(prefix, 32)}}
			case "route":
				ops.routes = func() ([]iscsiNetworkRoute, error) {
					return []iscsiNetworkRoute{{Destination: 0x05007c0a, Mask: ^uint32(0), InterfaceIndex: 99, Type: 4}}, nil
				}
			case "duplicateMAC":
				adapters = append(adapters, adapters[0])
			}
			ops.adapters = func() ([]iscsiNetworkAdapter, error) { return adapters, nil }
			if _, err := setupISCSINetworkWithOps(context.Background(), request, ops); err == nil {
				t.Fatal("conflicting networking accepted")
			}
			if len(calls) != 0 {
				t.Fatalf("conflicting state caused a mutation: %+v", calls)
			}
		})
	}
}

func TestISCSINetworkCancellationAndSourceAddress(t *testing.T) {
	request, ops, calls := iscsiNetworkFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := setupISCSINetworkWithOps(ctx, request, ops); !errors.Is(err, context.Canceled) || len(calls) != 0 {
		t.Fatalf("cancelled setup changed networking: %v %+v", err, calls)
	}
	ops.dial = func(context.Context, iscsiNetworkConfig) (net.IP, error) {
		return net.ParseIP("172.31.97.11"), nil
	}
	if _, err := setupISCSINetworkWithOps(context.Background(), request, ops); err == nil {
		t.Fatal("unexpected TCP source address accepted")
	}
}
