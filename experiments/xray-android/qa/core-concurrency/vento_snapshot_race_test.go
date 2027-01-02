package observatory

import (
	"context"
	"sync"
	"testing"
)

func TestVentoObservationSnapshotIsolated(t *testing.T) {
	o := New(context.Background(), nil, nil, nil)
	defer o.Close()
	o.updateStatusForResult("A", &ProbeResult{Alive: true, Delay: 1})
	r, err := o.GetObservation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	old := r.(*ObservationResult)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			o.updateStatusForResult("A", &ProbeResult{Alive: true, Delay: int64(i)})
			o.updateStatusForResult("B", &ProbeResult{Alive: false})
			o.clearRemovedOutbounds([]string{"A"})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			m, e := o.GetObservation(context.Background())
			if e != nil {
				t.Error(e)
				return
			}
			v := m.(*ObservationResult)
			if len(v.Status) == 0 || v.Status[0].OutboundTag != "A" {
				t.Error("wrong snapshot")
				return
			}
			v.Status[0].OutboundTag = "mutated-by-consumer"
		}
	}()
	wg.Wait()
	if len(old.Status) != 1 || old.Status[0].Delay != 1 || old.Status[0].OutboundTag != "A" {
		t.Fatal("old result changed")
	}
	r, err = o.GetObservation(context.Background())
	if err != nil || r.(*ObservationResult).Status[0].OutboundTag != "A" {
		t.Fatal("mutable result escaped")
	}
}
