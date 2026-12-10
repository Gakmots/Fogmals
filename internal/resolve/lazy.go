package resolve

import (
	"context"
	"sync/atomic"
)

// lazyValue shares successful resolver setup without starting a background
// worker. Waiters can cancel; failed or canceled initialization stays retryable.
type lazyValue[T any] struct {
	value      atomic.Pointer[T]
	gate       chan struct{}
	initialize func(context.Context) (*T, error)
}

func newLazyValue[T any](initialize func(context.Context) (*T, error)) *lazyValue[T] {
	return &lazyValue[T]{gate: make(chan struct{}, 1), initialize: initialize}
}

func (l *lazyValue[T]) get(ctx context.Context) (*T, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if value := l.value.Load(); value != nil {
		return value, nil
	}
	select {
	case l.gate <- struct{}{}:
		defer func() { <-l.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if value := l.value.Load(); value != nil {
		return value, nil
	}
	value, err := l.initialize(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.value.Store(value)
	return value, nil
}
