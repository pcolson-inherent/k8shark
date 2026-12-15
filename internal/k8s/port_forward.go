package k8s

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var forwardingLine = regexp.MustCompile(`^Forwarding from (?:127\.0\.0\.1|\[::1\]):([0-9]+) -> [0-9]+\r?$`)

// PortForward runs kubectl until the forward exits or ctx is canceled.
// onReady receives the local listener port, including when kubectl chose it.
func PortForward(ctx context.Context, namespace, svc string, local int, remote string, onReady func(int)) error {
	cmd := exec.CommandContext(ctx, "kubectl", "port-forward",
		"--namespace", namespace,
		"svc/"+svc, fmt.Sprintf("%d:%s", local, remote))
	output := &forwardOutput{ready: make(chan int, 1)}
	cmd.Stdout = output
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("start kubectl port-forward: %w", err)
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	var err error
	select {
	case err = <-exited:
	case <-ctx.Done():
		err = <-exited
	case port := <-output.ready:
		select {
		case err = <-exited:
		default:
			if ctx.Err() == nil {
				onReady(port)
			}
			err = <-exited
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return fmt.Errorf("kubectl port-forward: %w", err)
	}
	return fmt.Errorf("kubectl port-forward exited unexpectedly")
}

// kubectl prints readiness to stdout after binding a local listener. Preserve
// its output on stderr and recognize the first complete forwarding line.
type forwardOutput struct {
	ready   chan int
	pending string
	bound   bool
}

func (out *forwardOutput) Write(p []byte) (int, error) {
	n, err := os.Stderr.Write(p)
	if !out.bound {
		out.pending += string(p)
		for {
			line, rest, complete := strings.Cut(out.pending, "\n")
			if !complete {
				break
			}
			out.pending = rest
			if match := forwardingLine.FindStringSubmatch(line); match != nil {
				port, parseErr := strconv.Atoi(match[1])
				if parseErr == nil && port > 0 && port <= 65535 {
					out.bound = true
					out.pending = ""
					out.ready <- port
					break
				}
			}
		}
	}
	return n, err
}
