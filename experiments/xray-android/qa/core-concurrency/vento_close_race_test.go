package encoding

import (
	"context"
	"github.com/xtls/xray-core/common/buf"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type closeRacePeer struct {
	ctx     context.Context
	entered chan struct{}
	active  atomic.Bool
	closes  atomic.Int32
}

func (p *closeRacePeer) Context() context.Context { return p.ctx }
func (p *closeRacePeer) SendMsg(any) error        { return io.ErrClosedPipe }
func (p *closeRacePeer) RecvMsg(any) error        { return io.EOF }
func (p *closeRacePeer) CloseSend() error {
	if p.active.Load() {
		panic("CloseSend overlapped Send")
	}
	p.closes.Add(1)
	return nil
}
func (p *closeRacePeer) hold() error {
	p.active.Store(true)
	close(p.entered)
	<-p.ctx.Done()
	p.active.Store(false)
	return p.ctx.Err()
}

type singleRacePeer struct{ *closeRacePeer }

func (p *singleRacePeer) Send(*Hunk) error     { return p.hold() }
func (p *singleRacePeer) Recv() (*Hunk, error) { return nil, io.EOF }

type multiRacePeer struct{ *closeRacePeer }

func (p *multiRacePeer) Send(*MultiHunk) error     { return p.hold() }
func (p *multiRacePeer) Recv() (*MultiHunk, error) { return nil, io.EOF }
func TestVentoCloseJoinsClientSend(t *testing.T) {
	for _, multi := range []bool{false, true} {
		name := "single"
		if multi {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &closeRacePeer{ctx: ctx, entered: make(chan struct{})}
			var write func() error
			var closeStream func() error
			if multi {
				h := NewMultiHunkReadWriter(&multiRacePeer{p}, cancel)
				write = func() error {
					b := buf.New()
					_, _ = b.Write([]byte("x"))
					return h.WriteMultiBuffer(buf.MultiBuffer{b})
				}
				closeStream = h.Close
			} else {
				h := NewHunkReadWriter(&singleRacePeer{p}, cancel)
				write = func() error { _, e := h.Write([]byte("x")); return e }
				closeStream = h.Close
			}
			written := make(chan error, 1)
			go func() { written <- write() }()
			select {
			case <-p.entered:
			case <-time.After(time.Second):
				t.Fatal("send did not enter")
			}
			var wg sync.WaitGroup
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if e := closeStream(); e != nil {
						t.Error(e)
					}
				}()
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("close did not cancel and join send")
			}
			if e := <-written; e == nil {
				t.Fatal("held write succeeded after cancellation")
			}
			if p.closes.Load() != 1 || p.active.Load() {
				t.Fatal("duplicate or unjoined close")
			}
			if e := write(); e != io.ErrClosedPipe {
				t.Fatalf("post-close write: %v", e)
			}
		})
	}
}
