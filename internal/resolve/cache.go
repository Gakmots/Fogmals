package resolve

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"dwebproxy/internal/content"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/sync/singleflight"
)

type result struct {
	target content.Target
	err    error
}

type cacheEntry struct {
	result
	expires time.Time
}

type Cached struct {
	resolver Resolver
	// One lock makes expiry/removal and shutdown/writeback atomic. The LRU
	// implementation is reused without timers or background cleanup workers.
	mu               sync.Mutex
	positive         *simplelru.LRU[string, cacheEntry]
	negative         *simplelru.LRU[string, cacheEntry]
	ttl, negativeTTL time.Duration
	timeout          time.Duration
	group            singleflight.Group
	root             context.Context
	cancel           context.CancelFunc
	slots            chan struct{}
}

func NewCached(r Resolver, size int, ttl, negativeTTL, timeout time.Duration, maxConcurrent int) (*Cached, error) {
	if ttl <= 0 || negativeTTL <= 0 || timeout <= 0 || maxConcurrent < 1 {
		return nil, fmt.Errorf("cache TTLs, timeout and concurrency must be positive")
	}
	positive, err := simplelru.NewLRU[string, cacheEntry](size, nil)
	if err != nil {
		return nil, err
	}
	negative, err := simplelru.NewLRU[string, cacheEntry](size, nil)
	if err != nil {
		return nil, err
	}
	root, cancel := context.WithCancel(context.Background())
	return &Cached{resolver: r, positive: positive, negative: negative, ttl: ttl, negativeTTL: negativeTTL, timeout: timeout, root: root, cancel: cancel, slots: make(chan struct{}, maxConcurrent)}, nil
}

// Close cancels shared work and releases cached entries. Holding the same lock
// as store prevents a late upstream result from repopulating a closed cache.
func (c *Cached) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancel()
	c.positive.Purge()
	c.negative.Purge()
}

func (c *Cached) lookup(name string) (result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cache := range []*simplelru.LRU[string, cacheEntry]{c.positive, c.negative} {
		if v, ok := cache.Get(name); ok {
			if time.Now().Before(v.expires) {
				return v.result, true
			}
			cache.Remove(name)
		}
	}
	return result{}, false
}

func (c *Cached) store(name string, v result) {
	cache, ttl := c.positive, c.ttl
	if v.err != nil {
		if !errors.Is(v.err, ErrNotFound) {
			return
		}
		cache, ttl = c.negative, c.negativeTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.root.Err() == nil {
		cache.Add(name, cacheEntry{result: v, expires: time.Now().Add(ttl)})
	}
}

func (c *Cached) Resolve(ctx context.Context, name string) (content.Target, error) {
	if err := ctx.Err(); err != nil {
		return content.Target{}, err
	}
	if err := c.root.Err(); err != nil {
		return content.Target{}, err
	}
	n, err := Normalize(name)
	if err != nil {
		return content.Target{}, err
	}
	if v, ok := c.lookup(n); ok {
		return v.target, v.err
	}
	ch := c.group.DoChan(n, func() (any, error) {
		if v, ok := c.lookup(n); ok {
			return v, nil
		}
		// Admission belongs to the work, not to any browser waiter. Reject
		// overload instead of accumulating a queue of detached goroutines.
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		default:
			return nil, ErrBusy
		}
		// Shared work survives an individual waiter but not process shutdown.
		work, cancel := context.WithTimeout(c.root, c.timeout)
		defer cancel()
		if err := work.Err(); err != nil {
			return nil, err
		}
		t, err := c.resolver.Resolve(work, n)
		v := result{t, err}
		c.store(n, v)
		return v, nil
	})
	select {
	case <-ctx.Done():
		return content.Target{}, ctx.Err()
	case <-c.root.Done():
		return content.Target{}, c.root.Err()
	case answer := <-ch:
		if err := c.root.Err(); err != nil {
			return content.Target{}, err
		}
		if answer.Err != nil {
			return content.Target{}, answer.Err
		}
		v := answer.Val.(result)
		return v.target, v.err
	}
}
