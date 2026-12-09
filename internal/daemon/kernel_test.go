package daemon

import (
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreabedini/clatto/internal/netconf"
)

// fakeKernel models the interface as a set of routes and addresses and
// performs the same steps as netconf, one object at a time, so that a
// failure can be injected part way through.
type fakeKernel struct {
	mu    sync.Mutex
	state map[string]bool
	// failUpdateAfter makes Update fail after that many successful
	// steps; negative disables.
	failUpdateAfter int
	// failReconcile makes Reconcile remove what it should and then fail
	// before adding anything.
	failReconcile bool
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{state: map[string]bool{}, failUpdateAfter: -1}
}

func objects(o netconf.Options) map[string]bool {
	m := map[string]bool{}
	for _, a := range o.Addresses {
		m["addr "+a.String()] = true
	}
	for _, r := range append(slices.Clone(o.Routes4), o.Routes6...) {
		m["route "+r.Prefix.String()] = true
	}
	return m
}

func sorted(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }

func (k *fakeKernel) snapshot() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return sorted(k.state)
}

func (k *fakeKernel) set(f func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f()
}

func (k *fakeKernel) Apply(want netconf.Options, _ *slog.Logger) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for o := range objects(want) {
		k.state[o] = true
	}
	return nil
}

var errInjected = errors.New("injected failure")

func (k *fakeKernel) Update(prev, next netconf.Options, _ *slog.Logger) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	nextObjs := objects(next)
	var steps []func()
	for _, o := range sorted(objects(prev)) {
		if !nextObjs[o] {
			steps = append(steps, func() { delete(k.state, o) })
		}
	}
	for _, o := range sorted(nextObjs) {
		steps = append(steps, func() { k.state[o] = true })
	}
	for i, step := range steps {
		if i == k.failUpdateAfter {
			return errInjected
		}
		step()
	}
	return nil
}

func (k *fakeKernel) Reconcile(possible []netconf.Options, want netconf.Options, _ *slog.Logger) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	wantObjs := objects(want)
	for _, p := range possible {
		for o := range objects(p) {
			if !wantObjs[o] {
				delete(k.state, o)
			}
		}
	}
	if k.failReconcile {
		return errInjected
	}
	for o := range wantObjs {
		k.state[o] = true
	}
	return nil
}

func withKernel(k Kernel) func(*Options) { return func(o *Options) { o.Kernel = k } }

const kernelYAML = `
interface: {name: fake0, sysctl: false}
ipv4_address: 192.0.2.1
ipv6_address: 2001:db8::1
prefix: 64:ff9b::/96
maps:
  - {ipv4: 192.0.2.10, ipv6: 2001:db8::10}
http: {listen: off}
`

var kernelYAML2 = strings.Replace(kernelYAML, "192.0.2.10", "192.0.2.11", 1)

func TestApplyRollsBackFailedUpdate(t *testing.T) {
	k := newFakeKernel()
	d, _, _ := startDaemonWith(t, kernelYAML, withKernel(k))
	before := k.snapshot()

	k.set(func() { k.failUpdateAfter = 1 }) // the old route is gone, the new one not yet added
	err := d.ApplyYAML([]byte(kernelYAML2), "test")
	if err == nil || !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("apply: %v", err)
	}
	if got := k.snapshot(); !slices.Equal(got, before) {
		t.Errorf("kernel state %v, want %v", got, before)
	}
	if st := d.Status(); st.Generation != 1 || !st.Ready || st.Degraded {
		t.Errorf("status %+v", st)
	}

	// The next update starts from the restored state.
	k.set(func() { k.failUpdateAfter = -1 })
	if err := d.ApplyYAML([]byte(kernelYAML2), "test"); err != nil {
		t.Fatal(err)
	}
	if got := k.snapshot(); slices.Contains(got, "route 192.0.2.10/32") || !slices.Contains(got, "route 192.0.2.11/32") {
		t.Errorf("kernel state %v", got)
	}
}

func TestApplyFailedRollbackDegradesAndRecovers(t *testing.T) {
	k := newFakeKernel()
	d, _, _ := startDaemonWith(t, kernelYAML, withKernel(k))
	before := k.snapshot()

	k.set(func() { k.failUpdateAfter = 1; k.failReconcile = true })
	if err := d.ApplyYAML([]byte(kernelYAML2), "test"); !errors.Is(err, errInjected) {
		t.Fatalf("apply: %v", err)
	}
	if st := d.Status(); st.Ready || !st.Degraded || st.Generation != 1 || d.Ready() {
		t.Fatalf("status %+v", st)
	}

	// The periodic retry restores the running configuration.
	k.set(func() { k.failUpdateAfter = -1; k.failReconcile = false })
	deadline := time.Now().Add(2 * time.Second)
	for !d.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := d.Status(); !st.Ready || st.Degraded {
		t.Fatalf("not recovered: %+v", st)
	}
	if got := k.snapshot(); !slices.Equal(got, before) {
		t.Errorf("kernel state %v, want %v", got, before)
	}
}

func TestApplyWhileDegradedReconciles(t *testing.T) {
	k := newFakeKernel()
	// No periodic retry during the test: the reconciliation must come
	// from Apply.
	d, _, _ := startDaemonWith(t, kernelYAML, func(o *Options) {
		o.Kernel = k
		o.MaintainInterval = time.Hour
	})

	k.set(func() { k.failUpdateAfter = 1; k.failReconcile = true })
	if err := d.ApplyYAML([]byte(kernelYAML2), "test"); err == nil {
		t.Fatal("expected failure")
	}
	// Still failing: a further apply stays degraded and changes nothing.
	if err := d.ApplyYAML([]byte(kernelYAML2), "test"); err == nil || !d.Status().Degraded {
		t.Fatalf("apply while failing: %v %+v", err, d.Status())
	}
	k.set(func() { k.failUpdateAfter = -1; k.failReconcile = false })
	if err := d.ApplyYAML([]byte(kernelYAML2), "test"); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(); !st.Ready || st.Degraded || st.Generation != 2 {
		t.Fatalf("status %+v", st)
	}
	want := resolve(t, kernelYAML2)
	if got, exp := k.snapshot(), sorted(objects(d.netconfOptions(want, "fake0"))); !slices.Equal(got, exp) {
		t.Errorf("kernel state %v, want %v", got, exp)
	}
}

// A rejected reload, whatever rejects it, leaves the running pool's lease
// times alone; an accepted one applies them and keeps assignments.
func TestRejectedReloadKeepsPoolPolicy(t *testing.T) {
	poolYAML := kernelYAML + "dynamic_pool: {prefix: 192.0.2.128/25}\n"
	leased := strings.Replace(poolYAML, "{prefix: 192.0.2.128/25}", "{prefix: 192.0.2.128/25, min_lease: 1h, max_lease: 48h}", 1)
	k := newFakeKernel()
	d, dev, _ := startDaemonWith(t, poolYAML, withKernel(k))
	pool := d.Pool()
	min0, max0 := pool.Leases()

	dev.Inject(udp6("2001:db8::77", "64:ff9b::8.8.8.8"))
	var assigned string
	expect(t, dev, func(b []byte) bool {
		assigned = string(b[12:16])
		return b[0]>>4 == 4
	}, "pool assignment")

	check := func(what string) {
		t.Helper()
		if mn, mx := pool.Leases(); mn != min0 || mx != max0 {
			t.Errorf("%s: leases changed to %s/%s", what, mn, mx)
		}
	}
	if err := d.ApplyYAML([]byte(strings.Replace(leased, "192.0.2.1\n", "0.0.0.1\n", 1)), "test"); err == nil {
		t.Fatal("invalid configuration accepted")
	}
	check("invalid configuration")
	if err := d.ApplyYAML([]byte(strings.Replace(leased, "name: fake0", "name: other0", 1)), "test"); err == nil {
		t.Fatal("immutable change accepted")
	}
	check("immutable change")
	k.set(func() { k.failUpdateAfter = 0 })
	if err := d.ApplyYAML([]byte(strings.Replace(leased, "192.0.2.10", "192.0.2.11", 1)), "test"); err == nil {
		t.Fatal("failed interface update accepted")
	}
	check("failed interface update")

	k.set(func() { k.failUpdateAfter = -1 })
	if err := d.ApplyYAML([]byte(leased), "test"); err != nil {
		t.Fatal(err)
	}
	if d.Pool() != pool {
		t.Fatal("pool replaced")
	}
	if mn, mx := pool.Leases(); mn != time.Hour || mx != 48*time.Hour {
		t.Errorf("leases %s/%s after a successful reload", mn, mx)
	}
	dev.Inject(udp6("2001:db8::77", "64:ff9b::8.8.8.8"))
	expect(t, dev, func(b []byte) bool { return string(b[12:16]) == assigned }, "assignment kept")
}
