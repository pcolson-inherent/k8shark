//go:build linux

package ebpf

import (
	"io"
	"log/slog"
	"os"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

func TestTLSObjectsCarryLossLatch(t *testing.T) {
	for _, path := range []string{"tls_bpfel.o", "tls_bpfeb.o"} {
		t.Run(path, func(t *testing.T) {
			spec, err := cebpf.LoadCollectionSpec(path)
			if err != nil {
				t.Fatal(err)
			}
			m := spec.Maps["capture_loss"]
			if m == nil || m.Type != cebpf.Array || m.KeySize != 4 || m.ValueSize != 8 || m.MaxEntries != 1 {
				t.Fatalf("invalid capture-loss latch ABI: %+v", m)
			}
			for name, prog := range spec.Programs {
				if prog.Type != cebpf.Kprobe || name == "kprobe_tcp_sendmsg" || name == "kprobe_tcp_recvmsg" {
					continue
				}
				hasLossLatch := false
				for _, ins := range prog.Instructions {
					if ins.Reference() == "capture_loss" {
						hasLossLatch = true
						break
					}
				}
				if !hasLossLatch {
					t.Errorf("TLS program %s cannot use the loss latch", name)
				}
			}
		})
	}
}

func TestTLSUprobeCollectionLoads(t *testing.T) {
	if os.Getenv("K8SHARK_TEST_BPF_LOAD") != "1" {
		t.Skip("set K8SHARK_TEST_BPF_LOAD=1 for a privileged kernel load")
	}
	spec, err := loadTls()
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		if name == "kprobe_tcp_sendmsg" || name == "kprobe_tcp_recvmsg" {
			delete(spec.Programs, name)
		}
	}
	coll, err := cebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	loss := coll.Maps["capture_loss"]
	s := &linuxSource{cfg: Config{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	s.objs.CaptureLoss = loss
	if s.checkKernelLoss() || s.LossDetected() {
		t.Fatal("fresh collection reported a capture loss")
	}
	if err := loss.Put(uint32(0), uint64(1)); err != nil {
		t.Fatal(err)
	}
	if !s.checkKernelLoss() || !s.LossDetected() {
		t.Fatal("kernel loss latch did not reach user-space")
	}
}
