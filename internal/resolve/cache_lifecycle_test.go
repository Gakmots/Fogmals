package resolve

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dwebproxy/internal/content"
)

func TestCacheLifecycleLeavesNoCleanupWorkers(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 30 {
		// Positive nanosecond TTLs must not panic or create a zero-interval ticker.
		c, err := NewCached(nil, 2, time.Nanosecond, time.Nanosecond, time.Second, 1)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		c.Close()
	}
	runtime.Gosched()
	if after := runtime.NumGoroutine(); after > before+4 {
		t.Fatalf("cleanup workers survived Close: before=%d after=%d", before, after)
	}
}

func TestCacheClosePurgesEntriesAndRejectsLateResults(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(release) })
	defer stop()
	r := resolverFunc(func(_ context.Context, name string) (content.Target, error) {
		switch name {
		case "missing.sns":
			return content.Target{}, ErrNotFound
		case "late.sns":
			close(entered)
			<-release // Deliberately ignore cancellation to test late writeback.
		}
		return content.Target{Kind: content.IPFS, ID: "root"}, nil
	})
	c, err := NewCached(r, 4, time.Minute, time.Minute, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Resolve(context.Background(), "present.sns"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(context.Background(), "missing.sns"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	c.mu.Lock()
	positive, negative := c.positive.Len(), c.negative.Len()
	c.mu.Unlock()
	if positive != 1 || negative != 1 {
		t.Fatalf("test did not populate both caches: %d/%d", positive, negative)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Resolve(context.Background(), "late.sns"); done <- err }()
	<-entered
	var closers sync.WaitGroup
	for range 8 {
		closers.Add(1)
		go func() { defer closers.Done(); c.Close() }()
	}
	closers.Wait()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("closed request returned %v", err)
	}
	stop()
	deadline := time.Now().Add(time.Second)
	for len(c.slots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(c.slots) != 0 {
		t.Fatal("late shared work did not finish")
	}
	c.mu.Lock()
	positive, negative = c.positive.Len(), c.negative.Len()
	c.mu.Unlock()
	if positive != 0 || negative != 0 {
		t.Fatalf("closed cache retained or regained entries: %d/%d", positive, negative)
	}
	if _, err := c.Resolve(context.Background(), "present.sns"); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed cache served a hit: %v", err)
	}
}

func TestCacheUsesIndependentPositiveAndNegativeTTLs(t *testing.T) {
	var positive, negative atomic.Int32
	c, err := NewCached(resolverFunc(func(_ context.Context, name string) (content.Target, error) {
		if name == "missing.sns" {
			negative.Add(1)
			return content.Target{}, ErrNotFound
		}
		positive.Add(1)
		return content.Target{Kind: content.IPFS, ID: "root"}, nil
	}), 2, time.Minute, 50*time.Millisecond, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		c.Resolve(context.Background(), "present.sns")
		c.Resolve(context.Background(), "missing.sns")
	}
	if positive.Load() != 1 || negative.Load() != 1 {
		t.Fatal("cache hits did not suppress repeated resolutions")
	}
	time.Sleep(60 * time.Millisecond)
	c.Resolve(context.Background(), "present.sns")
	c.Resolve(context.Background(), "missing.sns")
	if positive.Load() != 1 || negative.Load() != 2 {
		t.Fatalf("TTLs interfered: positive=%d negative=%d", positive.Load(), negative.Load())
	}
}

func TestCacheRejectsInvalidConstruction(t *testing.T) {
	for _, tc := range []struct {
		size, concurrent       int
		ttl, negative, timeout time.Duration
	}{
		{0, 1, time.Second, time.Second, time.Second},
		{-1, 1, time.Second, time.Second, time.Second},
		{1, 0, time.Second, time.Second, time.Second},
		{1, 1, 0, time.Second, time.Second},
		{1, 1, time.Second, 0, time.Second},
		{1, 1, time.Second, time.Second, 0},
	} {
		if c, err := NewCached(nil, tc.size, tc.ttl, tc.negative, tc.timeout, tc.concurrent); err == nil || c != nil {
			t.Fatalf("accepted invalid cache settings: %+v", tc)
		}
	}
}
