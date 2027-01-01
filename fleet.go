package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

const fleetLimit = 32

type location struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	Role string `json:"role"`
}

// normalizeRole keeps a server's tag to "iran", "abroad" or "" (unset).
func normalizeRole(r string) string {
	switch strings.TrimSpace(r) {
	case "iran":
		return "iran"
	case "abroad":
		return "abroad"
	default:
		return ""
	}
}

type tunnel struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	LocationID string `json:"location_id"`
	SpoofIP    string `json:"spoof_ip"`
	Key        string `json:"key"`
}

type proxy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TunnelID string `json:"tunnel_id"`
	Port     int    `json:"port"`
	Enabled  bool   `json:"enabled"`
}

type acceptCfg struct {
	Enabled bool   `json:"enabled"`
	SpoofIP string `json:"spoof_ip"`
	Key     string `json:"key"`
}

type fleetData struct {
	Core      string     `json:"core"`
	Locations []location `json:"locations"`
	Tunnels   []tunnel   `json:"tunnels"`
	Proxies   []proxy    `json:"proxies"`
	Accept    acceptCfg  `json:"accept"`
}

type tunnelView struct {
	tunnel
	LocationName string `json:"location_name"`
	LocationIP   string `json:"location_ip"`
}

type proxyView struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	TunnelID     string `json:"tunnel_id"`
	TunnelName   string `json:"tunnel_name"`
	LocationName string `json:"location_name"`
	LocationIP   string `json:"location_ip"`
	SpoofIP      string `json:"spoof_ip"`
	Port         int    `json:"port"`
	URL          string `json:"url"`
	Running      bool   `json:"running"`
	Clients      int    `json:"clients"`
	Bytes        int64  `json:"bytes"`
	Error        string `json:"error,omitempty"`
}

type acceptView struct {
	Enabled   bool   `json:"enabled"`
	SpoofIP   string `json:"spoof_ip"`
	Key       string `json:"key"`
	Listening bool   `json:"listening"`
	Peers     int64  `json:"peers"`
	Error     string `json:"error,omitempty"`
}

type fleetView struct {
	SpoofReady bool         `json:"spoof_ready"`
	SpoofError string       `json:"spoof_error,omitempty"`
	Core       string       `json:"core"`
	BytesTotal int64        `json:"bytes_total"`
	NextPort   int          `json:"next_port"`
	Locations  []location   `json:"locations"`
	Tunnels    []tunnelView `json:"tunnels"`
	Proxies    []proxyView  `json:"proxies"`
	Accept     acceptView   `json:"accept"`
}

type liveProxy struct {
	ln      net.Listener
	cancel  context.CancelFunc
	clients atomic.Int32
	bytes   atomic.Int64
}

// countConn counts every byte a proxy client reads or writes, into both the
// per-proxy and the fleet-wide totals, so the dashboard can show traffic and
// derive bandwidth.
type countConn struct {
	net.Conn
	proxy *atomic.Int64
	total *atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.proxy.Add(int64(n))
		c.total.Add(int64(n))
	}
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.proxy.Add(int64(n))
		c.total.Add(int64(n))
	}
	return n, err
}

type fleet struct {
	mu           sync.Mutex
	path         string
	panelPort    int
	data         fleetData
	live         map[string]*liveProxy
	eng          *engine
	dialOverride func(host string, port int) (net.Conn, error)
	problems     map[string]string
	forwardErr   string
	bytesTotal   atomic.Int64
}

func openFleet(dir string, panelPort int) (*fleet, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f := &fleet{
		path:      filepath.Join(dir, "fleet.json"),
		panelPort: panelPort,
		live:      map[string]*liveProxy{},
		problems:  map[string]string{},
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f.data.Accept.Key = newFleetKey()
	} else if err := json.Unmarshal(raw, &f.data); err != nil {
		return nil, err
	}
	if f.data.Locations == nil {
		f.data.Locations = []location{}
	}
	if f.data.Tunnels == nil {
		f.data.Tunnels = []tunnel{}
	}
	if f.data.Proxies == nil {
		f.data.Proxies = []proxy{}
	}
	if !validKey(f.data.Accept.Key) {
		f.data.Accept.Key = newFleetKey()
	}
	f.data.Core = normalizeCore(f.data.Core)
	if err := f.saveLocked(); err != nil {
		return nil, err
	}
	f.eng = newEngine(f.acceptSnap, f.data.Core)
	f.resume()
	return f, nil
}

func (f *fleet) Close() {
	f.mu.Lock()
	lives := make([]*liveProxy, 0, len(f.live))
	for _, live := range f.live {
		lives = append(lives, live)
	}
	f.live = map[string]*liveProxy{}
	f.mu.Unlock()
	for _, live := range lives {
		live.cancel()
		_ = live.ln.Close()
	}
	f.eng.stop()
}

func (f *fleet) resume() {
	f.mu.Lock()
	var ids []string
	for _, item := range f.data.Proxies {
		if item.Enabled {
			ids = append(ids, item.ID)
		}
	}
	f.mu.Unlock()
	for _, id := range ids {
		if err := f.startProxy(id); err != nil {
			f.mu.Lock()
			f.problems[id] = err.Error()
			f.mu.Unlock()
		}
	}
	_ = f.eng.ensure()
}

func (f *fleet) acceptSnap() acceptSnap {
	f.mu.Lock()
	defer f.mu.Unlock()
	return acceptSnap{
		enabled: f.data.Accept.Enabled,
		spoof:   net.ParseIP(f.data.Accept.SpoofIP),
		key:     f.data.Accept.Key,
	}
}

func (f *fleet) snapshot() fleetView {
	f.mu.Lock()
	defer f.mu.Unlock()
	started, startErr := f.eng.pathUp()
	readyErr := spoofReady()
	if startErr != nil {
		readyErr = startErr
	}
	view := fleetView{
		SpoofReady: readyErr == nil,
		Core:       normalizeCore(f.data.Core),
		BytesTotal: f.bytesTotal.Load(),
		NextPort:   f.nextPortLocked(),
		Locations:  append([]location(nil), f.data.Locations...),
		Tunnels:    []tunnelView{},
		Proxies:    []proxyView{},
	}
	if readyErr != nil {
		view.SpoofError = readyErr.Error()
	}
	locName := map[string]location{}
	for _, loc := range f.data.Locations {
		locName[loc.ID] = loc
	}
	tunName := map[string]tunnel{}
	for _, item := range f.data.Tunnels {
		tunName[item.ID] = item
		loc := locName[item.LocationID]
		view.Tunnels = append(view.Tunnels, tunnelView{
			tunnel:       item,
			LocationName: loc.Name,
			LocationIP:   loc.IP,
		})
	}
	for _, item := range f.data.Proxies {
		tun := tunName[item.TunnelID]
		loc := locName[tun.LocationID]
		pv := proxyView{
			ID:           item.ID,
			Name:         item.Name,
			TunnelID:     item.TunnelID,
			TunnelName:   tun.Name,
			LocationName: loc.Name,
			LocationIP:   loc.IP,
			SpoofIP:      tun.SpoofIP,
			Port:         item.Port,
			URL:          fmt.Sprintf("socks://127.0.0.1:%d", item.Port),
			Error:        f.problems[item.ID],
		}
		if live := f.live[item.ID]; live != nil {
			pv.Running = true
			pv.Clients = int(live.clients.Load())
			pv.Bytes = live.bytes.Load()
			if f.forwardErr != "" {
				pv.Error = f.forwardErr
			}
		}
		view.Proxies = append(view.Proxies, pv)
	}
	view.Accept = acceptView{
		Enabled: f.data.Accept.Enabled,
		SpoofIP: f.data.Accept.SpoofIP,
		Key:     f.data.Accept.Key,
		Peers:   f.eng.acceptedCount(),
	}
	if f.data.Accept.Enabled {
		if readyErr != nil {
			view.Accept.Error = readyErr.Error()
		} else if net.ParseIP(f.data.Accept.SpoofIP).To4() == nil || !validKey(f.data.Accept.Key) {
			view.Accept.Error = "برای پذیرش، آی‌پی اسپوف و کلید لازم است"
		} else {
			view.Accept.Listening = started
		}
	}
	return view
}

func (f *fleet) addLocation(name, ip, role string) (location, error) {
	name, err := cleanName(name)
	if err != nil {
		return location{}, err
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || !validTestIP(parsed) {
		return location{}, errInput("آی‌پی لوکیشن معتبر نیست")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.data.Locations) >= fleetLimit {
		return location{}, errInput("حداکثر ۳۲ لوکیشن")
	}
	s := parsed.To4().String()
	for _, loc := range f.data.Locations {
		if loc.IP == s {
			return location{}, errInput("این لوکیشن قبلاً ثبت شده")
		}
	}
	loc := location{ID: newFleetID(), Name: name, IP: s, Role: normalizeRole(role)}
	f.data.Locations = append(f.data.Locations, loc)
	if err := f.saveLocked(); err != nil {
		f.data.Locations = f.data.Locations[:len(f.data.Locations)-1]
		return location{}, err
	}
	return loc, nil
}

func (f *fleet) deleteLocation(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.data.Tunnels {
		if item.LocationID == id {
			return errInput("اول تونل‌های این لوکیشن را حذف کنید")
		}
	}
	next := make([]location, 0, len(f.data.Locations))
	found := false
	for _, loc := range f.data.Locations {
		if loc.ID == id {
			found = true
			continue
		}
		next = append(next, loc)
	}
	if !found {
		return errInput("لوکیشن پیدا نشد")
	}
	prev := f.data.Locations
	f.data.Locations = next
	if err := f.saveLocked(); err != nil {
		f.data.Locations = prev
		return err
	}
	return nil
}

func (f *fleet) addTunnel(name, locationID, spoofIP, key string) (tunnel, error) {
	name, err := cleanName(name)
	if err != nil {
		return tunnel{}, err
	}
	spoof := net.ParseIP(strings.TrimSpace(spoofIP))
	if spoof == nil || !validTestIP(spoof) {
		return tunnel{}, errInput("آی‌پی اسپوف معتبر نیست")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.locationLocked(locationID); !ok {
		return tunnel{}, errInput("لوکیشن را انتخاب کنید")
	}
	if len(f.data.Tunnels) >= fleetLimit {
		return tunnel{}, errInput("حداکثر ۳۲ تونل")
	}
	key = strings.TrimSpace(key)
	if key == "" {
		key = f.data.Accept.Key
	}
	if !validKey(key) {
		return tunnel{}, errInput("کلید تونل باید ۸ تا ۳۲ نویسه باشد و با کلید پذیرش مقصد یکی باشد")
	}
	item := tunnel{
		ID:         newFleetID(),
		Name:       name,
		LocationID: locationID,
		SpoofIP:    spoof.To4().String(),
		Key:        key,
	}
	f.data.Tunnels = append(f.data.Tunnels, item)
	if err := f.saveLocked(); err != nil {
		f.data.Tunnels = f.data.Tunnels[:len(f.data.Tunnels)-1]
		return tunnel{}, err
	}
	return item, nil
}

func (f *fleet) deleteTunnel(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.data.Proxies {
		if item.TunnelID == id {
			return errInput("اول پروکسی‌های این تونل را حذف کنید")
		}
	}
	next := make([]tunnel, 0, len(f.data.Tunnels))
	found := false
	for _, item := range f.data.Tunnels {
		if item.ID == id {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		return errInput("تونل پیدا نشد")
	}
	prev := f.data.Tunnels
	f.data.Tunnels = next
	if err := f.saveLocked(); err != nil {
		f.data.Tunnels = prev
		return err
	}
	return nil
}

func (f *fleet) addProxy(name, tunnelID string, port int) (proxy, error) {
	name, err := cleanName(name)
	if err != nil {
		return proxy{}, err
	}
	if port < 1024 || port > 65535 {
		return proxy{}, errInput("پورت پروکسی باید بین ۱۰۲۴ و ۶۵۵۳۵ باشد")
	}
	if port == f.panelPort {
		return proxy{}, errInput("این پورت خود پنل است")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.tunnelLocked(tunnelID); !ok {
		return proxy{}, errInput("تونل را انتخاب کنید")
	}
	if len(f.data.Proxies) >= fleetLimit {
		return proxy{}, errInput("حداکثر ۳۲ پروکسی")
	}
	for _, item := range f.data.Proxies {
		if item.Port == port {
			return proxy{}, errInput("این پورت برای پروکسی دیگری است")
		}
	}
	item := proxy{ID: newFleetID(), Name: name, TunnelID: tunnelID, Port: port}
	f.data.Proxies = append(f.data.Proxies, item)
	if err := f.saveLocked(); err != nil {
		f.data.Proxies = f.data.Proxies[:len(f.data.Proxies)-1]
		return proxy{}, err
	}
	return item, nil
}

func (f *fleet) deleteProxy(id string) error {
	if err := f.stopProxy(id); err != nil && !errors.As(err, new(inputError)) {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	next := make([]proxy, 0, len(f.data.Proxies))
	found := false
	for _, item := range f.data.Proxies {
		if item.ID == id {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		return errInput("پروکسی پیدا نشد")
	}
	prev := f.data.Proxies
	f.data.Proxies = next
	delete(f.problems, id)
	if err := f.saveLocked(); err != nil {
		f.data.Proxies = prev
		return err
	}
	return nil
}

func (f *fleet) startProxy(id string) error {
	f.mu.Lock()
	item, ok := f.proxyLocked(id)
	if !ok {
		f.mu.Unlock()
		return errInput("پروکسی پیدا نشد")
	}
	if f.live[id] != nil {
		f.mu.Unlock()
		return nil
	}
	if _, ok := f.tunnelLocked(item.TunnelID); !ok {
		f.mu.Unlock()
		return errInput("تونل این پروکسی پیدا نشد")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", item.Port))
	if err != nil {
		f.mu.Unlock()
		return errInput(fmt.Sprintf("پورت %d باز نشد", item.Port))
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.live[id] = &liveProxy{ln: ln, cancel: cancel}
	f.setEnabledLocked(id, true)
	delete(f.problems, id)
	if err := f.saveLocked(); err != nil {
		delete(f.live, id)
		cancel()
		_ = ln.Close()
		f.mu.Unlock()
		return err
	}
	f.mu.Unlock()
	if err := f.eng.ensure(); err != nil {
		f.mu.Lock()
		f.forwardErr = err.Error()
		f.mu.Unlock()
	} else {
		f.mu.Lock()
		f.forwardErr = ""
		f.mu.Unlock()
	}
	go f.acceptLoop(ctx, id, ln)
	return nil
}

func (f *fleet) stopProxy(id string) error {
	f.mu.Lock()
	live := f.live[id]
	if _, ok := f.proxyLocked(id); !ok {
		f.mu.Unlock()
		return errInput("پروکسی پیدا نشد")
	}
	delete(f.live, id)
	f.setEnabledLocked(id, false)
	delete(f.problems, id)
	err := f.saveLocked()
	f.mu.Unlock()
	if live != nil {
		live.cancel()
		_ = live.ln.Close()
	}
	return err
}

// setCore switches the whole server to a transport core. Both ends of a tunnel
// must run the same core, so this is picked per server. Changing it restarts
// the spoof engine: in-flight tunnels drop, new ones use the new core.
func (f *fleet) setCore(core string) error {
	core = strings.TrimSpace(core)
	if !validCore(core) {
		return errInput("نوع هسته نامعتبر است")
	}
	f.mu.Lock()
	if normalizeCore(f.data.Core) == core {
		f.mu.Unlock()
		return nil
	}
	prev := f.data.Core
	f.data.Core = core
	if err := f.saveLocked(); err != nil {
		f.data.Core = prev
		f.mu.Unlock()
		return err
	}
	old := f.eng
	f.eng = newEngine(f.acceptSnap, core)
	f.mu.Unlock()
	old.stop()
	_ = f.eng.ensure()
	return nil
}

func (f *fleet) setAccept(enabled bool, spoofIP, key string) error {
	key = strings.TrimSpace(key)
	if !validKey(key) {
		return errInput("کلید پذیرش باید ۸ تا ۳۲ نویسه باشد")
	}
	spoof := ""
	if strings.TrimSpace(spoofIP) != "" {
		parsed := net.ParseIP(strings.TrimSpace(spoofIP))
		if parsed == nil || !validTestIP(parsed) {
			return errInput("آی‌پی اسپوف پذیرش معتبر نیست")
		}
		spoof = parsed.To4().String()
	}
	if enabled && spoof == "" {
		return errInput("برای روشن کردن پذیرش، آی‌پی اسپوف این سرور را وارد کنید")
	}
	f.mu.Lock()
	prev := f.data.Accept
	f.data.Accept = acceptCfg{Enabled: enabled, SpoofIP: spoof, Key: key}
	if err := f.saveLocked(); err != nil {
		f.data.Accept = prev
		f.mu.Unlock()
		return err
	}
	f.mu.Unlock()
	if enabled {
		_ = f.eng.ensure()
	}
	return nil
}

func (f *fleet) acceptLoop(ctx context.Context, id string, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			conn.Close()
			return
		default:
		}
		f.mu.Lock()
		live := f.live[id]
		f.mu.Unlock()
		if live == nil {
			conn.Close()
			return
		}
		live.clients.Add(1)
		go func() {
			defer live.clients.Add(-1)
			done := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					conn.Close()
				case <-done:
				}
			}()
			counted := &countConn{Conn: conn, proxy: &live.bytes, total: &f.bytesTotal}
			serveSocks(counted, func(host string, port int) (net.Conn, error) {
				remote, err := f.dialTarget(id, host, port)
				f.noteDial(id, err)
				return remote, err
			})
			close(done)
		}()
	}
}

func (f *fleet) noteDial(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.problems[id] = err.Error()
		return
	}
	if f.forwardErr == "" {
		delete(f.problems, id)
	}
}

func (f *fleet) dialTarget(proxyID, host string, port int) (net.Conn, error) {
	if f.dialOverride != nil {
		return f.dialOverride(host, port)
	}
	f.mu.Lock()
	item, ok := f.proxyLocked(proxyID)
	if !ok {
		f.mu.Unlock()
		return nil, errors.New("پروکسی بسته شد")
	}
	tun, ok := f.tunnelLocked(item.TunnelID)
	if !ok {
		f.mu.Unlock()
		return nil, errors.New("تونل پیدا نشد")
	}
	loc, ok := f.locationLocked(tun.LocationID)
	if !ok {
		f.mu.Unlock()
		return nil, errors.New("لوکیشن پیدا نشد")
	}
	spoof := net.ParseIP(tun.SpoofIP)
	dst := net.ParseIP(loc.IP)
	key := tun.Key
	f.mu.Unlock()
	return f.eng.dial(spoof, dst, key, host, port)
}

func (f *fleet) nextPortLocked() int {
	used := map[int]bool{f.panelPort: true}
	for _, item := range f.data.Proxies {
		used[item.Port] = true
	}
	for port := 1080; port < 1300; port++ {
		if !used[port] {
			return port
		}
	}
	return 1080
}

func (f *fleet) locationLocked(id string) (location, bool) {
	for _, loc := range f.data.Locations {
		if loc.ID == id {
			return loc, true
		}
	}
	return location{}, false
}

func (f *fleet) tunnelLocked(id string) (tunnel, bool) {
	for _, item := range f.data.Tunnels {
		if item.ID == id {
			return item, true
		}
	}
	return tunnel{}, false
}

func (f *fleet) proxyLocked(id string) (proxy, bool) {
	for _, item := range f.data.Proxies {
		if item.ID == id {
			return item, true
		}
	}
	return proxy{}, false
}

func (f *fleet) setEnabledLocked(id string, enabled bool) {
	for i := range f.data.Proxies {
		if f.data.Proxies[i].ID == id {
			f.data.Proxies[i].Enabled = enabled
			return
		}
	}
}

func (f *fleet) saveLocked() error {
	raw, err := json.MarshalIndent(f.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	_ = os.Remove(f.path)
	return os.Rename(tmp, f.path)
}

func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	n := 0
	for _, r := range s {
		if r < 32 {
			return "", errInput("نام نامعتبر است")
		}
		n++
	}
	if n < 1 || n > 40 {
		return "", errInput("نام را بین ۱ تا ۴۰ نویسه وارد کنید")
	}
	return s, nil
}

func newFleetID() string {
	var b [4]byte
	_, _ = cryptoRand(b[:])
	return hex.EncodeToString(b[:])
}

func newFleetKey() string {
	var b [8]byte
	_, _ = cryptoRand(b[:])
	return hex.EncodeToString(b[:])
}
