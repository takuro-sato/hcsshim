//go:build windows

package bridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type iscsiNetworkRequest struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
	Prefix  int    `json:"prefix"`
	Gateway string `json:"gateway"`
	Target  string `json:"target"`
	Port    uint16 `json:"port"`
}

type iscsiNetworkConfig struct {
	mac                      net.HardwareAddr
	address, gateway, target net.IP
	prefix                   int
	port                     uint16
}

type iscsiNetworkAdapter struct {
	index     int
	name      string
	mac       net.HardwareAddr
	addresses []net.Addr
}

type iscsiNetworkRoute struct {
	Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age uint32
	NextHopAS, Metric1, Metric2, Metric3, Metric4, Metric5                  uint32
}

type iscsiNetworkOps struct {
	compartment func() uint32
	adapters    func() ([]iscsiNetworkAdapter, error)
	routes      func() ([]iscsiNetworkRoute, error)
	addAddress  func(iscsiNetworkConfig, int) error
	addRoute    func(iscsiNetworkRoute) error
	dial        func(context.Context, iscsiNetworkConfig) (net.IP, error)
}

func validateISCSINetwork(request iscsiNetworkRequest) (iscsiNetworkConfig, error) {
	config := iscsiNetworkConfig{prefix: request.Prefix, port: request.Port}
	var err error
	config.mac, err = net.ParseMAC(request.MAC)
	if err != nil || len(config.mac) != 6 || config.mac[0]&1 != 0 ||
		bytes.Equal(config.mac, make([]byte, 6)) {
		return config, errors.New("require the reserved endpoint's unicast six-byte MAC")
	}
	parse := func(value string) net.IP {
		if strings.Contains(value, ":") {
			return nil
		}
		return net.ParseIP(value).To4()
	}
	config.address, config.gateway, config.target = parse(request.Address), parse(request.Gateway), parse(request.Target)
	if config.address == nil || !config.address.IsPrivate() || config.gateway == nil ||
		!config.gateway.IsPrivate() || config.target == nil || config.prefix < 1 || config.prefix > 30 {
		return config, errors.New("require private IPv4 addressing, gateway, prefix and an IPv4 destination")
	}
	mask := net.CIDRMask(config.prefix, 32)
	network := config.address.Mask(mask)
	broadcast := binary.BigEndian.Uint32(network) | ^binary.BigEndian.Uint32(mask)
	for _, address := range []net.IP{config.address, config.gateway} {
		if !(&net.IPNet{IP: network, Mask: mask}).Contains(address) || address.Equal(network) ||
			binary.BigEndian.Uint32(address) == broadcast {
			return config, errors.New("address and gateway must be usable addresses in the reserved subnet")
		}
	}
	if config.address.Equal(config.gateway) || config.address.Equal(config.target) ||
		config.gateway.Equal(config.target) {
		return config, errors.New("endpoint, gateway and destination must be distinct")
	}
	if config.target.Equal(net.IPv4(169, 254, 169, 254)) {
		if config.port != 80 {
			return config, errors.New("IMDS network setup requires port 80")
		}
	} else if !config.target.IsGlobalUnicast() || config.target.IsLoopback() ||
		(config.port != 3260 && config.port != 443) {
		return config, errors.New("network setup only supports iSCSI, HTTPS and the IMDS endpoint")
	}
	return config, nil
}

func iscsiNetworkAddressPresent(adapter iscsiNetworkAdapter, config iscsiNetworkConfig) (bool, error) {
	present := false
	for _, value := range adapter.addresses {
		address, network, err := net.ParseCIDR(value.String())
		if err != nil || address.To4() == nil || address.IsLinkLocalUnicast() {
			continue
		}
		prefix, _ := network.Mask.Size()
		if !address.Equal(config.address) || prefix != config.prefix {
			return false, errors.New("reserved interface already has conflicting IPv4 configuration")
		}
		present = true
	}
	return present, nil
}

func iscsiNetworkRoutePresent(routes []iscsiNetworkRoute, expected iscsiNetworkRoute) (bool, error) {
	present := false
	for _, route := range routes {
		if route.Destination != expected.Destination || route.Mask != expected.Mask {
			continue
		}
		if route.NextHop != expected.NextHop || route.InterfaceIndex != expected.InterfaceIndex ||
			route.Type != expected.Type {
			return false, errors.New("destination already has a conflicting host route")
		}
		present = true
	}
	return present, nil
}

func waitISCSINetwork(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
		return nil
	}
}

func setupISCSINetworkWithOps(ctx context.Context, request iscsiNetworkRequest, ops iscsiNetworkOps) (any, error) {
	config, err := validateISCSINetwork(request)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ops.compartment() != 1 {
		return nil, errors.New("network setup requires the UVM default compartment")
	}
	var selected *iscsiNetworkAdapter
	for attempt := 0; attempt < 30; attempt++ {
		adapters, err := ops.adapters()
		if err != nil {
			return nil, err
		}
		for i := range adapters {
			if bytes.Equal(adapters[i].mac, config.mac) {
				if selected != nil {
					return nil, errors.New("endpoint MAC matches multiple UVM interfaces")
				}
				selected = &adapters[i]
			}
		}
		if selected != nil {
			break
		}
		if err := waitISCSINetwork(ctx); err != nil {
			return nil, err
		}
	}
	if selected == nil {
		return nil, errors.New("reserved endpoint is absent from the UVM default compartment")
	}
	present, err := iscsiNetworkAddressPresent(*selected, config)
	if err != nil {
		return nil, err
	}
	route := iscsiNetworkRoute{
		Destination: binary.LittleEndian.Uint32(config.target), Mask: ^uint32(0),
		NextHop: binary.LittleEndian.Uint32(config.gateway), InterfaceIndex: uint32(selected.index),
		Type: 4, Protocol: 3, Metric1: 1000,
		Metric2: ^uint32(0), Metric3: ^uint32(0), Metric4: ^uint32(0), Metric5: ^uint32(0),
	}
	routes, err := ops.routes()
	if err != nil {
		return nil, err
	}
	routed, err := iscsiNetworkRoutePresent(routes, route)
	if err != nil {
		return nil, err
	}
	if !present {
		if err := ops.addAddress(config, selected.index); err != nil {
			return nil, err
		}
	}
	if !routed {
		if err := ops.addRoute(route); err != nil {
			return nil, err
		}
	}
	var dialErr error
	for attempt := 0; attempt < 20; attempt++ {
		local, err := ops.dial(ctx, config)
		if err == nil {
			if !local.Equal(config.address) {
				return nil, errors.New("network check used an unexpected source address")
			}
			return map[string]any{
				"executionLocation": "uvm", "pid": os.Getpid(), "compartment": 1,
				"interfaceIndex": selected.index, "interfaceName": selected.name,
				"mac": config.mac.String(), "address": config.address.String(), "prefix": config.prefix,
				"gateway": config.gateway.String(),
				"target":  net.JoinHostPort(config.target.String(), fmt.Sprint(config.port)), "tcpReachable": true,
			}, nil
		}
		dialErr = err
		if err := waitISCSINetwork(ctx); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("UVM destination is not reachable: %w", dialErr)
}

var iscsiNetworkAPI = windows.NewLazySystemDLL("iphlpapi.dll")

func iscsiNetworkAdapters() ([]iscsiNetworkAdapter, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	adapters := make([]iscsiNetworkAdapter, 0, len(interfaces))
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		adapters = append(adapters, iscsiNetworkAdapter{iface.Index, iface.Name, iface.HardwareAddr, addresses})
	}
	return adapters, nil
}

func iscsiNetworkRoutes() ([]iscsiNetworkRoute, error) {
	var size uint32
	query := iscsiNetworkAPI.NewProc("GetIpForwardTable")
	code, _, _ := query.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if code != 122 || size < 4 || size > 16<<20 {
		return nil, fmt.Errorf("GetIpForwardTable size: status=%d size=%d", code, size)
	}
	buffer := make([]byte, size)
	code, _, _ = query.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0)
	count := binary.LittleEndian.Uint32(buffer[:4])
	if code != 0 || uint64(count)*uint64(unsafe.Sizeof(iscsiNetworkRoute{}))+4 > uint64(len(buffer)) {
		return nil, fmt.Errorf("GetIpForwardTable data: status=%d count=%d", code, count)
	}
	if count == 0 {
		return nil, nil
	}
	routes := unsafe.Slice((*iscsiNetworkRoute)(unsafe.Pointer(&buffer[4])), count)
	return append([]iscsiNetworkRoute(nil), routes...), nil
}

func setupISCSINetwork(ctx context.Context, request iscsiNetworkRequest) (any, error) {
	return setupISCSINetworkWithOps(ctx, request, iscsiNetworkOps{
		compartment: func() uint32 {
			value, _, _ := iscsiNetworkAPI.NewProc("GetCurrentThreadCompartmentId").Call()
			return uint32(value)
		},
		adapters: iscsiNetworkAdapters,
		routes:   iscsiNetworkRoutes,
		addAddress: func(config iscsiNetworkConfig, index int) error {
			var addressContext, instance uint32
			code, _, _ := iscsiNetworkAPI.NewProc("AddIPAddress").Call(
				uintptr(binary.LittleEndian.Uint32(config.address)),
				uintptr(binary.LittleEndian.Uint32(net.CIDRMask(config.prefix, 32))),
				uintptr(index), uintptr(unsafe.Pointer(&addressContext)), uintptr(unsafe.Pointer(&instance)))
			if code != 0 {
				return fmt.Errorf("AddIPAddress: %w", syscall.Errno(code))
			}
			return nil
		},
		addRoute: func(route iscsiNetworkRoute) error {
			code, _, _ := iscsiNetworkAPI.NewProc("CreateIpForwardEntry").Call(uintptr(unsafe.Pointer(&route)))
			if code == 5010 {
				routes, err := iscsiNetworkRoutes()
				if err != nil {
					return err
				}
				present, err := iscsiNetworkRoutePresent(routes, route)
				if err == nil && present {
					return nil
				}
			}
			if code != 0 {
				return fmt.Errorf("CreateIpForwardEntry: %w", syscall.Errno(code))
			}
			return nil
		},
		dial: func(ctx context.Context, config iscsiNetworkConfig) (net.IP, error) {
			dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: config.address}}
			conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(config.target.String(), fmt.Sprint(config.port)))
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			return conn.LocalAddr().(*net.TCPAddr).IP, nil
		},
	})
}
