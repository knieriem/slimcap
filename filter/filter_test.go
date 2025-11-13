package filter

import (
	"testing"

	"github.com/fako1024/gotools/link"
	"github.com/stretchr/testify/assert"
	"golang.org/x/net/bpf"
)

func TestBPFFilter(t *testing.T) {
	tests := []struct {
		name     string
		linkType link.Type
	}{
		{"TypeEthernet", link.TypeEthernet},
		{"TypeLoopback", link.TypeLoopback},
		{"TypePPP", link.TypePPP},
		{"TypeGRE", link.TypeGRE},
		{"TypeNone", link.TypeNone},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ff, _ := BPFFilter(&link.Link{Type: tt.linkType})
			if filter := ff(); filter == nil {
				t.Errorf("BPFFilter() returned nil filter")
			}
		})
	}
}

func TestLink_BPFFilter(t *testing.T) {
	wrap := func(f func(snapLen int, ignoreVLANs bool, extraFuncs ...bpf.RawInstruction) []bpf.RawInstruction) BPFFn {
		return func() []bpf.RawInstruction {
			return f(65536, false)
		}
	}
	tests := []struct {
		name     string
		l        link.Type
		wantFunc BPFFn
	}{
		{
			name:     "Test Ethernet link BPF Filter Function",
			l:        link.TypeEthernet,
			wantFunc: wrap(bpfInstructionsLinkTypeEther),
		},
		{
			name:     "Test Loopback link BPF Filter Function",
			l:        link.TypeLoopback,
			wantFunc: wrap(bpfInstructionsLinkTypeLoopback),
		},
		{
			name:     "Test PPP link BPF Filter Function",
			l:        link.TypePPP,
			wantFunc: wrap(bpfInstructionsLinkTypeRaw),
		},
		{
			name:     "Test GRE link BPF Filter Function",
			l:        link.TypeGRE,
			wantFunc: wrap(bpfInstructionsLinkTypeRaw),
		},
		{
			name:     "Test None link BPF Filter Function",
			l:        link.TypeNone,
			wantFunc: wrap(bpfInstructionsLinkTypeRaw),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if gotFunc, _ := BPFFilter(&link.Link{Type: tt.l}, SnapLen(65536), IgnoreVLANs(false)); !assert.ObjectsAreEqual(gotFunc(), tt.wantFunc()) {
				t.Errorf("Link.BPFFilter() = %v, want %v", gotFunc(), tt.wantFunc())
			}
		})
	}
}
